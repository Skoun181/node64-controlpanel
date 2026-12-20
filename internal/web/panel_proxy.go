package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ipv64net/node64/internal/environment"
	"github.com/ipv64net/node64/internal/secrets"
	"github.com/ipv64net/node64/internal/store"
)

const panelCookie = "__Host-panel"

type panelGrant struct {
	sid, host string
	until     time.Time
}
type panelGateway struct {
	*Server
	mu      sync.Mutex
	pending map[string]panelGrant
}

func (s *Server) PanelHandler() (http.Handler, error) {
	err := s.Store.Migrate(context.Background(), "controlpanel", []store.Migration{{Version: 1, Name: "environments", SQL: "CREATE TABLE panel_nodes(id TEXT PRIMARY KEY,data TEXT NOT NULL)"}})
	if err != nil {
		return nil, err
	}
	g := &panelGateway{Server: s, pending: make(map[string]panelGrant)}
	s.mux.Handle("GET /open/{id}", s.admin(g.open))
	return g, nil
}
func (g *panelGateway) home(r *http.Request) string {
	if g.PanelDirect {
		return "https://" + r.Host
	}
	return "https://" + g.PanelHost
}
func (g *panelGateway) destination(r *http.Request, n panelNode, sid string) string {
	sum := sha256.Sum256([]byte(sid + "." + n.Rev))
	slug := n.ID + "-" + hex.EncodeToString(sum[:12])
	if g.PanelDirect {
		return g.home(r) + "/_node/" + slug
	}
	return "https://" + slug + "." + g.PanelHost
}
func (g *panelGateway) open(w http.ResponseWriter, r *http.Request) {
	sess := currentSession(r)
	n, ok := g.panelGet(r.Context(), r.PathValue("id"))
	if sess == nil || !ok || n.Disabled || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		http.NotFound(w, r)
		return
	}
	g.probe(r.Context(), &n)
	if r.Context().Err() != nil {
		return
	}
	data, _ := json.Marshal(n)
	updated, err := g.Store.Writer().ExecContext(r.Context(), "UPDATE panel_nodes SET data=? WHERE id=? AND json_extract(data,'$.Rev')=?", string(data), n.ID, n.Rev)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	if count, _ := updated.RowsAffected(); count != 1 {
		http.Error(w, g.tr(r, "panel.conflict"), 409)
		return
	}
	host := g.destination(r, n, sess.ID)
	ticket := randomToken(32)
	g.mu.Lock()
	for k, a := range g.pending {
		if time.Now().After(a.until) {
			delete(g.pending, k)
		}
	}
	g.pending[ticket] = panelGrant{sess.ID, host, time.Now().Add(time.Minute)}
	g.mu.Unlock()
	_ = g.Store.SetSetting(r.Context(), "panel.last."+currentUser(r).UID, n.ID)
	g.audit(r, "panel.open", n.ID, "")
	w.Header().Set("Cache-Control", "no-store")
	if g.PanelDirect {
		host += "/_start"
	}
	g.renderEnvOpen(w, r, envOpenData{Name: n.Name, URL: host, Ticket: ticket})
}
func (g *panelGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	root := g.home(r)
	prefix := ""
	selector := r.Host
	if g.PanelDirect {
		if _, err := environment.NormURL(root); err != nil {
			http.Error(w, "Host", 400)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/_node/") {
			slug, _, found := strings.Cut(strings.TrimPrefix(r.URL.Path, "/_node/"), "/")
			if !found || len(slug) != 49 || slug[24] != '-' {
				http.NotFound(w, r)
				return
			}
			selector = slug
			prefix = "/_node/" + slug
			if !strings.HasPrefix(r.URL.EscapedPath(), prefix+"/") {
				http.NotFound(w, r)
				return
			}
			r = r.Clone(r.Context())
			r.URL.Path = strings.TrimPrefix(r.URL.Path, prefix)
			r.URL.RawPath = strings.TrimPrefix(r.URL.RawPath, prefix)
			r.RequestURI = r.URL.RequestURI()
		}
	}
	origin := r.Header.Get("Origin")
	if g.PanelDirect && prefix == "" || r.Host == g.PanelHost || r.URL.Path == "/api/health" && (r.Host == "127.0.0.1:8443" || r.Host == "[::1]:8443") {
		if g.PanelDirect && changes(r.Method) {
			if ref, e := url.Parse(r.Referer()); e == nil && strings.HasPrefix(ref.Path, "/_node/") {
				http.Error(w, "Origin", 403)
				return
			}
		}
		if changes(r.Method) && origin != "" && origin != root {
			http.Error(w, "Origin", 403)
			return
		}
		g.Handler().ServeHTTP(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	id, _, _ := strings.Cut(selector, "-")
	if len(id) != 24 || !g.PanelDirect && !strings.HasSuffix(r.Host, "."+g.PanelHost) {
		http.NotFound(w, r)
		return
	}
	n, ok := g.panelGet(r.Context(), id)
	entry := r.Method == "POST" && r.URL.Path == envEnterPath && origin == root
	scope := "https://" + r.Host + prefix
	var sid string
	if g.PanelDirect {
		entry = r.Method == "POST" && r.URL.Path == "/_start"+envEnterPath && origin == root
		if entry {
			r.URL.Path = envEnterPath
			r.URL.RawPath = ""
			r.RequestURI = envEnterPath
		}
		if c, e := cookie(r, sessionCookie); e == nil {
			sid = c.Value
		}
		if sid == "" || !ok || g.destination(r, n, sid) != scope {
			g.problem(w, r, n, 403, "panel.expired")
			return
		}
		if changes(r.Method) && !entry {
			if ref, e := url.Parse(r.Referer()); e == nil && strings.HasPrefix(ref.Path, "/_node/") && !strings.HasPrefix(ref.Path, prefix+"/") {
				http.Error(w, "Origin", 403)
				return
			}
		}
		isolateCookies(r, selector)
	}
	if entry {
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		ticket := r.PostFormValue("ticket")
		g.mu.Lock()
		a := g.pending[ticket]
		delete(g.pending, ticket)
		g.mu.Unlock()
		if a.host == scope && time.Now().Before(a.until) && (!g.PanelDirect || sid == a.sid) {
			sid = a.sid
		} else {
			sid = ""
		}
	} else if c, e := r.Cookie(panelCookie); !g.PanelDirect && e == nil {
		if secrets.IsEncrypted(c.Value) {
			sid, _ = g.Box.Decrypt(c.Value)
		}
		if !strings.HasPrefix(sid, r.Host+"|") {
			sid = ""
		} else {
			sid = strings.TrimPrefix(sid, r.Host+"|")
		}
	}
	if !ok || n.Disabled || sid == "" || g.destination(r, n, sid) != scope {
		g.problem(w, r, n, 403, "panel.expired")
		return
	}
	ctx := r.Context()
	sess, _ := g.Store.SessionByID(ctx, sid)
	if sess == nil || time.Since(sess.CreatedAt) > sessionMax {
		g.problem(w, r, n, 401, "panel.expired")
		return
	}
	u, _ := g.Store.UserByID(ctx, sess.UserID)
	passed, _ := g.Store.SessionTOTPOK(ctx, sid)
	if u == nil || !passed || u.Disabled || u.MustChange || g.needs2FA(ctx, u) || !store.IsAdmin(g.Store.EffectiveRole(ctx, u)) {
		g.problem(w, r, n, 403, "panel.expired")
		return
	}
	if time.Since(sess.LastSeenAt) > 5*time.Minute {
		_ = g.Store.TouchSession(ctx, sid, time.Now().Add(sessionIdle))
	}
	if n.State == "offline" || n.Problem == "panel.tls" || n.Problem == "panel.compat" {
		g.problem(w, r, n, 503, n.Problem)
		return
	}
	if entry {
		if !g.PanelDirect {
			http.SetCookie(w, &http.Cookie{Name: panelCookie, Value: g.Box.Encrypt(r.Host + "|" + sid), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		}
		if n.Access[u.UID] == "" || hasRemoteSession(r) {
			http.Redirect(w, r, prefix+"/", 303)
			return
		}
		key, err := g.Box.Decrypt(n.Access[u.UID])
		if err != nil {
			g.problem(w, r, n, 403, "panel.auth")
			return
		}
		svc := environment.New(environment.Deps{Store: g.Store, Box: g.Box, Log: g.log, NodeName: func() string { return "Control Panel" }})
		c, cancel := context.WithTimeout(ctx, time.Duration(n.Timeout)*time.Second)
		defer cancel()
		ticket, err := svc.TicketForAccess(c, n.URL, key, u.UID, u.UID, store.RoleAdmin, root+"/environment")
		if err != nil {
			g.problem(w, r, n, 403, "panel.auth")
			return
		}
		body := url.Values{"ticket": {ticket}}.Encode()
		r.Body = io.NopCloser(strings.NewReader(body))
		r.ContentLength = int64(len(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else if (changes(r.Method) || r.Header.Get("Upgrade") != "") && origin != "https://"+r.Host {
		http.Error(w, "Origin", 403)
		return
	}
	if r.URL.Path == "/_scope.js" && g.PanelDirect {
		w.Header().Set("Content-Type", "application/javascript")
		b, _ := staticFS.ReadFile("static/js/panel-scope.js")
		w.Write(b)
		return
	}
	if r.URL.Path == "/_panel.js" {
		w.Header().Set("Content-Type", "application/javascript")
		b, _ := staticFS.ReadFile("static/js/panel.js")
		w.Write(b)
		return
	}
	if changes(r.Method) {
		_ = g.Store.Audit(ctx, store.AuditEntry{Actor: u.Username, Action: "panel." + r.Method, Target: n.ID})
	}
	g.forward(w, r, n, u.Lang, entry, prefix)
}
func hasRemoteSession(r *http.Request) bool { _, err := r.Cookie(sessionCookie); return err == nil }
func (g *panelGateway) problem(w http.ResponseWriter, r *http.Request, n panelNode, status int, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	fmt.Fprintf(w, "<!doctype html><meta charset=utf-8><p>%s · %s</p><a href=\"%s%s\">Environments</a>", template.HTMLEscapeString(n.Name), template.HTMLEscapeString(g.tr(r, msg)), template.HTMLEscapeString(g.home(r)), panelPath)
}
func (g *panelGateway) forward(w http.ResponseWriter, r *http.Request, n panelNode, lang string, entry bool, prefix string) {
	target, err := url.Parse(n.URL)
	t, e := n.transport()
	if e != nil || err != nil {
		g.problem(w, r, n, 502, "panel.tls")
		return
	}
	defer t.CloseIdleConnections()
	t.DialContext = (&net.Dialer{Timeout: time.Duration(n.Timeout) * time.Second}).DialContext
	proxy := httputil.ReverseProxy{Transport: t, ErrorLog: log.New(io.Discard, "", 0), Rewrite: func(p *httputil.ProxyRequest) {
		p.SetURL(target)
		h := p.Out.Header
		for k := range h {
			l := strings.ToLower(k)
			if strings.HasPrefix(l, "x-") && l != "x-csrf-token" && l != "x-requested-with" || l == "authorization" || l == "cookie" || l == "referer" || l == "accept-encoding" {
				h.Del(k)
			}
		}
		for _, c := range r.Cookies() {
			if c.Name != panelCookie {
				p.Out.AddCookie(c)
			}
		}
		if !entry && h.Get("Origin") != "" {
			h.Set("Origin", n.URL)
		}
	}, ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
		if r.Context().Err() != nil {
			return
		}
		_, _ = g.Store.Writer().ExecContext(r.Context(), "UPDATE panel_nodes SET data=json_set(data,'$.State','offline','$.Problem','panel.offline','$.LastError','panel.offline','$.FailedAt',strftime('%Y-%m-%dT%H:%M:%SZ','now')) WHERE id=? AND json_extract(data,'$.Rev')=?", n.ID, n.Rev)
		g.problem(w, r, n, 502, "panel.offline")
	}, ModifyResponse: func(res *http.Response) error {
		h := res.Header
		cookies := res.Cookies()
		h.Del("Set-Cookie")
		for _, c := range cookies {
			if c.Name != panelCookie {
				if prefix != "" {
					c.Name = remoteCookiePrefix(strings.TrimPrefix(prefix, "/_node/")) + c.Name
					c.Path = prefix + "/"
				}
				c.Domain = ""
				c.Secure = true
				h.Add("Set-Cookie", c.String())
			}
		}
		if prefix != "" {
			h.Del("Strict-Transport-Security")
			h.Del("Service-Worker-Allowed")
		}
		h.Del("Clear-Site-Data")
		h.Del("Alt-Svc")
		h.Set("Cache-Control", "no-store")
		if loc, err := res.Location(); err == nil && strings.EqualFold(loc.Host, target.Host) {
			h.Set("Location", "https://"+r.Host+prefix+loc.RequestURI()+fragment(loc))
		}
		script := prefix != "" && (r.URL.Path == "/static/js/app.js" || r.URL.Path == "/static/js/passkey.js") && strings.Contains(h.Get("Content-Type"), "javascript")
		if (!script && !strings.HasPrefix(h.Get("Content-Type"), "text/html")) || h.Get("Content-Disposition") != "" || r.Method == "HEAD" || h.Get("Content-Encoding") != "" {
			return nil
		}
		b, err := io.ReadAll(io.LimitReader(res.Body, 32<<20))
		res.Body.Close()
		if err != nil || len(b) >= 32<<20 {
			return fmt.Errorf("html")
		}
		if script {
			b = scopeScript(b, prefix)
			res.Body = io.NopCloser(bytes.NewReader(b))
			res.ContentLength = int64(len(b))
			h.Del("Content-Length")
			h.Del("ETag")
			return nil
		}
		if prefix != "" {
			b = scopePage(b, prefix)
		}
		var bar bytes.Buffer
		nodes, err := g.panelNodes(r.Context())
		if err != nil {
			return err
		}
		err = panelBar.Execute(&bar, map[string]any{"Nodes": nodes, "Current": n, "Root": g.home(r), "Warn": g.I18n.T(lang, "panel.dirty")})
		if err != nil {
			return err
		}
		marker := []byte(`<div class="ms-auto d-flex align-items-center gap-2">`)
		if bytes.Contains(b, marker) {
			b = bytes.Replace(b, marker, append(bytes.Clone(marker), bar.Bytes()...), 1)
		} else {
			if pos := bytes.Index(b, []byte("<body")); pos >= 0 {
				if end := bytes.IndexByte(b[pos:], '>'); end >= 0 {
					cut := pos + end + 1
					b = append(b[:cut:cut], append(bytes.Clone(bar.Bytes()), b[cut:]...)...)
				}
			}
		}
		b = bytes.Replace(b, []byte("</body>"), []byte(`<script src="`+prefix+`/_panel.js"></script></body>`), 1)
		res.Body = io.NopCloser(bytes.NewReader(b))
		res.ContentLength = int64(len(b))
		h.Del("Content-Length")
		h.Del("ETag")
		return nil
	}}
	proxy.ServeHTTP(w, r)
}

var panelBar = template.Must(template.New("switch").Parse(`<div class="dropdown" id="panel-switch" data-warning="{{.Warn}}" data-root="{{.Root}}">
<button class="btn btn-outline-secondary btn-sm dropdown-toggle text-truncate" style="max-width:28vw" data-bs-toggle="dropdown" title="{{.Current.Name}}"><i class="bi bi-circle-fill text-{{.Current.Color}}"></i> {{.Current.Name}}</button>
<ul class="dropdown-menu dropdown-menu-end">{{range .Nodes}}<li><a class="dropdown-item{{if .Disabled}} disabled{{end}}{{if eq .ID $.Current.ID}} active{{end}}" href="{{$.Root}}/open/{{.ID}}"><i class="bi bi-circle-fill text-{{.Color}}"></i> {{.Name}}</a></li>{{end}}
<li><hr class="dropdown-divider"></li><li><a class="dropdown-item" href="{{.Root}}/settings/environments"><i class="bi bi-hdd-stack"></i> Environments</a></li></ul></div>`))
