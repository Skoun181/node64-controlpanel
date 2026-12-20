package web

import (
	"context"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/cdn64"
	"github.com/ipv64net/node64/internal/certs"
	"github.com/ipv64net/node64/internal/dns64"
	"github.com/ipv64net/node64/internal/dyndns"
	"github.com/ipv64net/node64/internal/edge"
	"github.com/ipv64net/node64/internal/healthchecks"
	"github.com/ipv64net/node64/internal/module"
	"github.com/ipv64net/node64/internal/notify"
	"github.com/ipv64net/node64/internal/secrets"
	"github.com/ipv64net/node64/internal/store"
	"github.com/ipv64net/node64/internal/vpn64"
)

func TestPanelIsolation(t *testing.T) {
	ctx := context.Background()
	a := newTestAppDeps(t, func(d *Deps) { d.PanelHost = "panel.example"; d.Box, _ = secrets.New(make([]byte, 32)) })
	gateway, err := a.s.PanelHandler()
	if err != nil {
		t.Fatal(err)
	}
	first := loginAs(t, a, "admin", "panel test password")
	resp, page := a.get(t, panelPath)
	if resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
	csrf := csrfOf(t, page)
	if resp, _ := a.post(t, panelPath, url.Values{"action": {"save"}}); resp.StatusCode != 403 {
		t.Fatal("csrf")
	}
	var remotes []*keyNode
	for i := 1; i <= 5; i++ {
		name := fmt.Sprintf("node-%08d", i)
		b := newKeyNode(t, name, name, -1)
		remotes = append(remotes, b)
		st, log := b.app.store, b.app.s.log
		var mods []module.Module
		switch i {
		case 1, 2:
			mods = append(mods, dns64.New(st, log, t.TempDir(), "test"))
		case 3:
			mods = append(mods, vpn64.New(st, log, a.s.Box))
		case 4:
			ms, _ := notify.Migrations()
			if err := st.Migrate(ctx, "notify", ms); err != nil {
				t.Fatal(err)
			}
			mods = append(mods, healthchecks.New(st, log, nil, notify.NewStore(st, a.s.Box), "test"))
		case 5:
			ms, _ := certs.Migrations()
			if err := st.Migrate(ctx, "certs", ms); err != nil {
				t.Fatal(err)
			}
			cm, err := certs.New(ctx, certs.Deps{Store: st, Box: a.s.Box, Log: log, Version: "test"})
			if err != nil {
				t.Fatal(err)
			}
			ed, err := edge.New(edge.LoadConfig(func(k, d string) string { return d }), cm, nil, log)
			if err != nil {
				t.Fatal(err)
			}
			mods = append(mods, dyndns.New(st, log, a.s.Box, nil, "test"), cdn64.New(st, log, ed, cm, "test"))
		}
		// Nur echte Handler und Migrationen, keine Listener oder Scheduler im Test.
		for _, m := range mods {
			if err := st.Migrate(ctx, m.Info().Name, m.Migrations()); err != nil {
				t.Fatal(err)
			}
			g := b.app.s.guards()
			g.Enabled = func(h http.Handler) http.Handler { return h }
			m.Routes(b.app.s.mux, g)
		}
		u := loginAs(t, b.app, "admin", "node test password")
		b.app.store.SetSetting(ctx, SettingNodeID, name)
		b.app.store.SetSetting(ctx, SettingNodeName, name)
		key, _, err := b.app.store.NewAPIKey(ctx, u.ID, "panel")
		if err != nil {
			t.Fatal(err)
		}
		ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.tls.Certificate().Raw}))
		form := url.Values{"action": {"save"}, "_csrf": {csrf}, "url": {b.tls.URL}, "ca": {ca}, "name": {name}, "key": {key}, "timeout": {"5"}}
		if i == 1 {
			_, p := b.app.get(t, "/environment/access")
			_, p = b.app.post(t, "/environment/access", url.Values{"_csrf": {csrfOf(t, p)}, "name": {"panel"}, "user": {u.UID}})
			access := envKeyRe.FindString(p)
			if access == "" {
				t.Fatal("access")
			}
			form.Set("access", access)
			bad := panelNode{URL: b.tls.URL, Timeout: 3}
			a.s.probe(ctx, &bad)
			if bad.Problem != "panel.tls" {
				t.Fatal("untrusted CA", bad.Problem)
			}
			bad.CA = ca
			bad.Key = a.s.Box.Encrypt("node64_wrong")
			a.s.probe(ctx, &bad)
			if bad.Problem != "panel.auth" {
				t.Fatal("wrong key", bad.Problem)
			}
		}
		if resp, _ := a.post(t, panelPath, form); resp.StatusCode != 303 {
			t.Fatal("save", resp.StatusCode)
		}
		resp, page = a.get(t, panelPath)
		if resp.StatusCode != 200 || strings.Contains(page, key) || envKeyRe.MatchString(page) {
			t.Fatal("render", resp.StatusCode)
		}
	}
	nodes, err := a.s.panelNodes(ctx)
	if err != nil || len(nodes) != 5 {
		t.Fatal(err, len(nodes))
	}
	type tab struct {
		host   string
		cookie *http.Cookie
	}
	var tabs []tab
	for _, n := range nodes {
		if n.State != "online" || n.Remote != n.Name {
			t.Fatal(n.Name, n.State, n.Problem)
		}
		resp, page = a.get(t, "/open/"+n.ID)
		ticket := envTicketRe2.FindStringSubmatch(page)
		host := regexp.MustCompile(`https://([^/]+)/environment/enter`).FindStringSubmatch(page)
		if len(host) != 2 || len(ticket) != 2 {
			t.Fatal("open", resp.StatusCode)
		}
		enter := func() *httptest.ResponseRecorder {
			r := httptest.NewRequest("POST", "https://"+host[1]+envEnterPath, strings.NewReader(url.Values{"ticket": {ticket[1]}}.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Origin", "https://panel.example")
			w := httptest.NewRecorder()
			gateway.ServeHTTP(w, r)
			return w
		}
		w := enter()
		if len(n.Access) > 0 {
			if w.Code != 200 || !strings.Contains(w.Body.String(), `name="step"`) {
				t.Fatal("E2", w.Code)
			}
		} else if w.Code != 303 {
			t.Fatal(w.Code)
		}
		if enter().Code != 403 {
			t.Fatal("replay")
		}
		var grant *http.Cookie
		for _, c := range w.Result().Cookies() {
			if c.Name == panelCookie {
				grant = c
			}
		}
		if grant == nil {
			t.Fatal("grant")
		}
		tabs = append(tabs, tab{host[1], grant})
	}
	check := func(i, j int, method, path string) int {
		r := httptest.NewRequest(method, "https://"+tabs[i].host+path, nil)
		r.AddCookie(tabs[j].cookie)
		w := httptest.NewRecorder()
		gateway.ServeHTTP(w, r)
		if path == "/login" && w.Code == 200 && (!strings.Contains(w.Body.String(), "panel-switch") || !strings.Contains(w.Body.String(), nodes[i].Name)) {
			t.Fatal("switch")
		}
		return w.Code
	}
	for i := range tabs {
		if check(i, i, "GET", "/login") != 200 || check(i, (i+1)%5, "GET", "/login") != 403 || check(i, i, "POST", "/settings/node") != 403 {
			t.Fatal("isolation", i)
		}
	}
	second := *a
	second.client = browser(t)
	other := loginAs(t, &second, "other", "another test password")
	if res, _ := second.get(t, "/open/"+nodes[1].ID); res.StatusCode != 200 {
		t.Fatal("second login", res.StatusCode)
	}
	if a.store.SettingOr(ctx, "panel.last."+first.UID, "") != nodes[4].ID || a.store.SettingOr(ctx, "panel.last."+other.UID, "") != nodes[1].ID {
		t.Fatal("user selection")
	}
	if err := a.store.UpdateUserAdmin(ctx, other.ID, store.UserAdmin{Role: store.RoleRead}); err != nil {
		t.Fatal(err)
	}
	if res, _ := second.get(t, "/open/"+nodes[0].ID); res.StatusCode != 403 {
		t.Fatal("read-only access", res.StatusCode)
	}
	started := make(chan struct{})
	done := make(chan int, 1)
	remotes[0].app.s.mux.HandleFunc("GET /slow", func(w http.ResponseWriter, r *http.Request) { close(started); <-r.Context().Done() })
	slow, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	go func() {
		r := httptest.NewRequest("GET", "https://"+tabs[0].host+"/slow", nil).WithContext(slow)
		r.AddCookie(tabs[0].cookie)
		w := httptest.NewRecorder()
		gateway.ServeHTTP(w, r)
		done <- w.Body.Len()
	}()
	select {
	case <-started:
	case <-slow.Done():
		t.Fatal("slow request")
	}
	a.get(t, "/open/"+nodes[1].ID)
	cancel()
	if <-done != 0 || check(1, 1, "GET", "/login") != 200 {
		t.Fatal("tab switch")
	}
	call := func(index int, method, path, body string, want int) string {
		t.Helper()
		b := remotes[index-1]
		var tb tab
		for k, n := range nodes {
			if n.URL == b.tls.URL {
				tb = tabs[k]
			}
		}
		addr, _ := url.Parse(b.app.srv.URL)
		r := httptest.NewRequest(method, "https://"+tb.host+path, strings.NewReader(body))
		r.AddCookie(tb.cookie)
		r.Header.Set("Origin", "https://"+tb.host)
		r.Header.Set("Content-Type", "application/json")
		for _, c := range b.app.client.Jar.Cookies(addr) {
			if c.Name == sessionCookie+"_h" {
				c.Name = sessionCookie
				r.AddCookie(c)
			}
			if c.Name == csrfCookie+"_h" {
				r.Header.Set("X-CSRF-Token", c.Value)
			}
		}
		w := httptest.NewRecorder()
		gateway.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s: %d %s", path, w.Code, truncate(w.Body.String(), 160))
		}
		return w.Body.String()
	}
	call(1, "POST", "/api/dns64/records", `{"name":"panel.test","type":"A","value":"192.0.2.3","ttl":300}`, 201)
	for _, idx := range []int{1, 2} {
		if strings.Contains(call(idx, "GET", "/api/dns64/records", "", 200), "panel.test") != (idx == 1) {
			t.Fatal("DNS leak")
		}
	}
	call(3, "PUT", "/api/vpn64/settings", `{"endpoint":"vpn.example.test"}`, 200)
	call(4, "POST", "/api/checks", `{"name":"Local","type":"http","target":"https://example.test/","interval_seconds":60,"retries":1,"stabilize":3,"params":{"accept_status":"200-299"}}`, 201)
	call(5, "PUT", "/api/dyndns/settings", `{"interval_minutes":10,"notify_ip":false}`, 200)
	call(5, "POST", "/api/cdn64/hosts", `{"names":["panel.test"],"scheme":"http","target_host":"192.0.2.1","target_port":80,"enabled":false}`, 201)
	call(5, "PUT", "/api/cdn64/hosts/1", `{"target_port":8081}`, 200)
	for _, b := range remotes {
		if b.tls.URL == nodes[0].URL {
			b.tls.Close()
		}
	}
	if check(0, 0, "GET", "/login") != 502 || check(1, 1, "GET", "/login") != 200 {
		t.Fatal("outage")
	}
	n := nodes[1]
	if resp, _ := a.post(t, panelPath, url.Values{"_csrf": {csrf}, "id": {n.ID}, "rev": {n.Rev}, "action": {"delete"}}); resp.StatusCode != 303 || check(1, 1, "GET", "/login") != 403 {
		t.Fatal("delete")
	}
	for _, b := range remotes {
		if b.tls.URL == n.URL && b.app.store.SettingOr(ctx, SettingNodeName, "") != n.Name {
			t.Fatal("remote modified")
		}
	}
}
