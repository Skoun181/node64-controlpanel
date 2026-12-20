package web

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ipv64net/node64/internal/environment"
)

const panelPath = "/settings/environments"

type panelModule struct {
	Name, Version               string
	Available, Enabled, Running bool
}
type panelNode struct {
	ID, Rev, Name, URL                            string
	Description, CA, Key                          string
	Access                                        map[string]string
	State, Problem, Last, Version, Remote, NodeID string
	LastError, FailedAt                           string
	Timeout                                       int
	Disabled, Insecure                            bool
	Modules                                       []panelModule
}

func (n panelNode) Color() string {
	if n.Disabled {
		return "secondary"
	}
	switch n.State {
	case "online":
		return "success"
	case "offline":
		return "danger"
	case "warning":
		return "warning"
	}
	return "secondary"
}
func panelID() string { var b [12]byte; rand.Read(b[:]); return hex.EncodeToString(b[:]) }
func (s *Server) panelNodes(ctx context.Context) ([]panelNode, error) {
	rows, err := s.Store.Reader().QueryContext(ctx, "SELECT data FROM panel_nodes ORDER BY json_extract(data,'$.Name') COLLATE NOCASE,id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []panelNode
	for rows.Next() {
		var raw string
		var n panelNode
		if err = rows.Scan(&raw); err != nil {
			return nil, err
		}
		if err = json.Unmarshal([]byte(raw), &n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}
func (s *Server) panelGet(ctx context.Context, id string) (panelNode, bool) {
	var raw string
	var n panelNode
	err := s.Store.Reader().QueryRowContext(ctx, "SELECT data FROM panel_nodes WHERE id=?", id).Scan(&raw)
	ok := err == nil && json.Unmarshal([]byte(raw), &n) == nil && n.ID == id
	return n, ok
}
func (n panelNode) transport() (*http.Transport, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: n.Insecure}
	if n.CA != "" {
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM([]byte(n.CA)) {
			return nil, errors.New("CA")
		}
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.TLSClientConfig = cfg
	t.DisableCompression = true
	t.ResponseHeaderTimeout = time.Duration(n.Timeout) * time.Second
	t.TLSHandshakeTimeout = t.ResponseHeaderTimeout
	return t, nil
}
func (s *Server) probe(ctx context.Context, n *panelNode) {
	defer func() {
		if n.Problem != "" && n.Problem != "panel.limited" {
			n.LastError = n.Problem
			n.FailedAt = time.Now().UTC().Format(time.RFC3339)
		}
	}()
	n.State = "warning"
	n.Problem = "panel.tls"
	t, err := n.transport()
	if err != nil {
		return
	}
	defer t.CloseIdleConnections()
	path := "/api/health"
	if n.Key != "" {
		path = "/api/status"
	}
	req, err := http.NewRequestWithContext(ctx, "GET", n.URL+path, nil)
	if err != nil {
		return
	}
	if n.Key != "" {
		key, e := s.Box.Decrypt(n.Key)
		if e != nil {
			n.Problem = "panel.auth"
			return
		}
		req.Header.Set("Authorization", "Bearer "+key)
	}
	client := http.Client{Transport: t, Timeout: time.Duration(n.Timeout) * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		var cert *tls.CertificateVerificationError
		if !errors.As(err, &cert) {
			n.State = "offline"
			n.Problem = "panel.offline"
		}
		return
	}
	defer res.Body.Close()
	n.Problem = "panel.compat"
	if res.StatusCode == 401 || res.StatusCode == 403 {
		n.Problem = "panel.auth"
		return
	}
	var data struct {
		Status, Version string
		Node            struct{ ID, Name, Version string }
		Modules         []panelModule
	}
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 2<<20)).Decode(&data) != nil {
		return
	}
	if n.Key != "" {
		if data.Node.Version == "" || data.Node.ID == "" || n.NodeID != "" && n.NodeID != data.Node.ID {
			return
		}
		n.NodeID, n.Remote, n.Version, n.Modules = data.Node.ID, data.Node.Name, data.Node.Version, data.Modules
		n.State = "online"
		n.Problem = ""
	} else {
		if data.Status != "ok" || data.Version == "" {
			return
		}
		n.Version = data.Version
		n.Problem = "panel.limited"
	}
	n.Last = time.Now().UTC().Format(time.RFC3339)
}
func (s *Server) panelRoutes() {
	m := s.mux
	m.Handle("GET /environment", http.RedirectHandler(panelPath, 303))
	m.Handle("GET /settings/account", s.auth(s.settingsAccountPage))
	m.Handle("POST /settings/password", s.auth(s.settingsPassword))
	m.Handle("POST /settings/user", s.auth(s.settingsUser))
	m.Handle("GET /audit", s.admin(s.auditLog))
	m.Handle("GET /settings", s.auth(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, panelPath, 303) }))
	m.Handle("GET /{$}", s.auth(s.panelPage))
	m.Handle("GET "+panelPath, s.auth(s.panelPage))
	m.Handle("POST "+panelPath, s.admin(s.panelPage))
}
func (s *Server) panelPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u := currentUser(r)
	v := s.view(r, "panel.title")
	w.Header().Set("Cache-Control", "no-store")
	def := s.Store.SettingOr(ctx, "panel.default", "")
	last := s.Store.SettingOr(ctx, "panel.last."+u.UID, def)
	if r.URL.Path == "/" && s.isAdmin(r) {
		for _, id := range []string{last, def} {
			if n, ok := s.panelGet(ctx, id); ok && !n.Disabled && n.State != "offline" {
				http.Redirect(w, r, "/open/"+id, 303)
				return
			}
		}
	}
	n := panelNode{Timeout: 10}
	id := r.FormValue("id")
	if id != "" {
		var ok bool
		n, ok = s.panelGet(ctx, id)
		if !ok || !s.isAdmin(r) {
			http.NotFound(w, r)
			return
		}
	}
	if r.Method == "POST" {
		action := r.PostFormValue("action")
		old := n.Rev
		if old != r.PostFormValue("rev") {
			http.Error(w, v.T("panel.conflict"), 409)
			return
		}
		switch action {
		case "delete", "toggle", "default", "check":
			if id == "" {
				http.NotFound(w, r)
				return
			}
			if action == "toggle" {
				n.Disabled = !n.Disabled
			}
			if (action == "check" || action == "toggle") && !n.Disabled {
				s.probe(ctx, &n)
			}
		case "save", "test":
			n.Name = strings.TrimSpace(r.PostFormValue("name"))
			n.Description = r.PostFormValue("description")
			addr := strings.TrimSuffix(strings.TrimSpace(r.PostFormValue("url")), "/")
			target, err := url.Parse(addr)
			n.Timeout, _ = strconv.Atoi(r.PostFormValue("timeout"))
			n.CA = r.PostFormValue("ca")
			n.Insecure = r.PostFormValue("insecure") == "on"
			key := strings.TrimSpace(r.PostFormValue("key"))
			access := strings.TrimSpace(r.PostFormValue("access"))
			if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil || target.Path != "" || addr != "https://"+target.Host || n.Name == "" || n.Timeout < 1 || n.Timeout > 120 || key != "" && !strings.HasPrefix(key, "node64_") || id != "" && addr != n.URL {
				http.Error(w, v.T("panel.invalid"), 400)
				return
			}
			if n.ID == "" {
				n.ID = panelID()
			}
			n.URL = addr
			if r.PostFormValue("clear") == "on" {
				n.Key = ""
				delete(n.Access, u.UID)
				n.Modules = nil
			}
			if key != "" {
				n.Key = s.Box.Encrypt(key)
			}
			if access != "" {
				if _, e := environment.ParseAccessKey(access); e != nil {
					http.Error(w, v.T("panel.invalid"), 400)
					return
				}
				if n.Access == nil {
					n.Access = map[string]string{}
				}
				n.Access[u.UID] = s.Box.Encrypt(access)
			}
			if !n.Disabled {
				s.probe(ctx, &n)
			}
			if action == "test" {
				n.ID = id
				v.Flash = &Flash{Kind: "info", Text: v.T("panel.reenter")}
			}
		default:
			http.Error(w, v.T("panel.invalid"), 400)
			return
		}
		if action != "test" {
			tx, err := s.Store.Writer().BeginTx(ctx, nil)
			if err != nil {
				s.fail(w, r, err)
				return
			}
			defer tx.Rollback()
			if action != "check" && action != "default" {
				n.Rev = panelID()
			}
			raw, _ := json.Marshal(n)
			query := "UPDATE panel_nodes SET data=? WHERE id=? AND json_extract(data,'$.Rev')=?"
			args := []any{string(raw), id, old}
			if id == "" {
				query = "INSERT INTO panel_nodes(data,id) VALUES(?,?)"
				args = []any{string(raw), n.ID}
			}
			if action == "delete" {
				query = "DELETE FROM panel_nodes WHERE id=? AND json_extract(data,'$.Rev')=?"
				args = []any{id, old}
			}
			result, err := tx.ExecContext(ctx, query, args...)
			if err != nil {
				s.fail(w, r, err)
				return
			}
			if count, _ := result.RowsAffected(); count != 1 {
				http.Error(w, v.T("panel.conflict"), 409)
				return
			}
			if err = tx.Commit(); err != nil {
				s.fail(w, r, err)
				return
			}
			if !n.Disabled && (action == "default" || action == "save" && r.PostFormValue("default") == "on") {
				err = s.Store.SetSetting(ctx, "panel.default", n.ID)
			} else if def == n.ID && (action == "delete" || n.Disabled || action == "save") {
				err = s.Store.SetSetting(ctx, "panel.default", "")
			}
			if err != nil {
				s.fail(w, r, err)
				return
			}
			s.audit(r, "panel."+action, n.ID, "")
			http.Redirect(w, r, panelPath, 303)
			return
		}
	}
	if !s.isAdmin(r) {
		s.render(w, r, 200, "panel", v)
		return
	}
	nodes, err := s.panelNodes(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	v.Data = map[string]any{"Nodes": nodes, "Edit": n, "Default": def, "Last": last}
	s.render(w, r, 200, "panel", v)
}
