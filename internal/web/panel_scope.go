package web

import (
	"bytes"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/html"
)

func fragment(u *url.URL) string {
	if u.Fragment == "" {
		return ""
	}
	return "#" + u.EscapedFragment()
}

func remoteCookiePrefix(slug string) string { return "__Secure-n64-" + slug + "-" }

// Zentrale Cookies und Cookies anderer Nodes duerfen den Proxy nie verlassen.
func isolateCookies(r *http.Request, slug string) {
	cookies := r.Cookies()
	r.Header.Del("Cookie")
	prefix := remoteCookiePrefix(slug)
	for _, c := range cookies {
		if name, ok := strings.CutPrefix(c.Name, prefix); ok && name != "" {
			c.Name = name
			r.AddCookie(c)
		}
	}
}

// Nur URL-Attribute umschreiben. Formulardaten und Skriptinhalte unveraendert lassen.
func scopePage(page []byte, prefix string) []byte {
	z := html.NewTokenizer(bytes.NewReader(page))
	var out bytes.Buffer
	injected := false
	for {
		kind := z.Next()
		if kind == html.ErrorToken {
			return out.Bytes()
		}
		if kind != html.StartTagToken && kind != html.SelfClosingTagToken {
			out.Write(z.Raw())
			continue
		}
		raw := bytes.Clone(z.Raw())
		tok := z.Token()
		changed := false
		for i, a := range tok.Attr {
			switch a.Key {
			case "href", "src", "action", "formaction", "poster", "data-to":
				if strings.HasPrefix(a.Val, "/") && !strings.HasPrefix(a.Val, "//") {
					tok.Attr[i].Val = prefix + a.Val
					changed = true
				}
			}
		}
		if changed {
			out.WriteString(tok.String())
		} else {
			out.Write(raw)
		}
		if !injected && tok.Data == "head" {
			out.WriteString(`<script src="` + prefix + `/_scope.js"></script>`)
			injected = true
		}
	}
}

// Direkte location-Zuweisungen und die Nur-Lesen-Pruefung im Original nutzen Root-Pfade.
func scopeScript(b []byte, base string) []byte {
	return []byte(strings.NewReplacer(
		`location.assign("/settings/account")`, `location.assign("`+base+`/settings/account")`,
		`location.href = j.redirect || "/";`, `location.href = window.node64ScopedURL(j.redirect || "/");`,
		`location.href = link;`, `location.href = window.node64ScopedURL(link);`,
		`own.test(act)`, `own.test(act.startsWith("`+base+`/") ? act.slice(`+strconv.Itoa(len(base))+`) : act)`,
	).Replace(string(b)))
}
