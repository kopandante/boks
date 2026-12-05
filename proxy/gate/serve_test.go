package gate

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	_ "github.com/caddyserver/caddy/v2/modules/caddyhttp/reverseproxy"
	_ "github.com/caddyserver/caddy/v2/modules/logging"
)

// withLog is r with the access log's extra fields, as Caddy's server gives every request.
func withLog(r *http.Request) (*http.Request, *caddyhttp.ExtraLogFields) {
	extra := new(caddyhttp.ExtraLogFields)
	return r.WithContext(context.WithValue(r.Context(), caddyhttp.ExtraLogFieldsCtxKey, extra)), extra
}

// fields are the string fields the handler added to the access log. ExtraLogFields has no reader, and
// its list is unexported: read by reflection, which reads a string without exporting it.
func fields(extra *caddyhttp.ExtraLogFields) map[string]any {
	out := map[string]any{}
	list := reflect.ValueOf(extra).Elem().FieldByName("fields")
	for i := range list.Len() {
		f := list.Index(i)
		out[f.FieldByName("Key").String()] = f.FieldByName("String").String()
	}
	return out
}

// The verdict goes into the access log, in log and enforce alike; the response carries none of it (R11).
func TestVerdictInAccessLog(t *testing.T) {
	for _, mode := range []string{"log", "enforce"} {
		h := enforcing(t, &Handler{Name: "koreaautotrade", App: "koreaautotrade"}, time.Now())
		h.Mode = mode
		r, extra := withLog(request("GET", "/api/encar/catalog", visitor))
		r.AddCookie(&http.Cookie{Name: cookieName, Value: h.sign("", "")})
		w := serve(t, h, r)
		got := fields(extra)
		want := map[string]any{"gate_group": "koreaautotrade", "gate_mode": mode, "gate_verdict": "deny", "gate_reason": "no_ip"}
		for k, v := range want {
			if got[k] != v {
				t.Errorf("%s: %s = %v, want %v (%v)", mode, k, got[k], v, got)
			}
		}
		for k := range w.Header() {
			if strings.Contains(strings.ToLower(k), "gate") {
				t.Errorf("%s: the response names the gate: %s", mode, k)
			}
		}
	}
	// A page is nothing for the journal to record.
	h := enforcing(t, &Handler{}, time.Now())
	r, extra := withLog(request("GET", "/catalog", visitor))
	serve(t, h, r)
	if got := fields(extra); len(got) != 0 {
		t.Errorf("page: %v", got)
	}
}

// The handler failing is a pass while the sites still check (site_gate on), and 503 once the proxy is
// the only gate (off) — owner's decision 2. Either way the journal says so.
func TestFailure(t *testing.T) {
	for _, c := range []struct {
		siteGate string
		reached  bool // the request goes on to the site, which answers it
	}{{"", true}, {"on", true}, {"off", false}} {
		h := enforcing(t, &Handler{SiteGate: c.siteGate}, time.Now())
		h.fault = func() { panic("boom") }
		r, extra := withLog(request("GET", "/api/encar/catalog", visitor))
		reached := false
		w := through(t, h, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			reached = true
			w.WriteHeader(http.StatusTeapot)
			_, err := io.WriteString(w, "the site's own check")
			return err
		}))
		if reached != c.reached {
			t.Errorf("site_gate %q: reached the site %v, want %v", c.siteGate, reached, c.reached)
		}
		if c.reached && (w.Code != http.StatusTeapot || w.Body.String() != "the site's own check") {
			t.Errorf("site_gate %q: %d %q, want the site's answer", c.siteGate, w.Code, w.Body.String())
		}
		if !c.reached && w.Code != 503 {
			t.Errorf("site_gate %q: %d, want 503", c.siteGate, w.Code)
		}
		if !c.reached && w.Body.String() != `{"error":"Service unavailable"}` {
			t.Errorf("503 body %q", w.Body.String())
		}
		if got := fields(extra); got["gate_verdict"] != "error" {
			t.Errorf("site_gate %q: journal %v", c.siteGate, got)
		}
	}
	if err := (&Handler{Name: "a", Mode: "log", SiteGate: "off", Secrets: []string{secret}}).Validate(); err == nil {
		t.Error("site_gate off outside enforce: accepted")
	}
	if err := (&Handler{Name: "a", Mode: "enforce", SiteGate: "maybe", Secrets: []string{secret}}).Validate(); err == nil {
		t.Error("site_gate maybe: accepted")
	}
}

// A failure while the response's cookie is fixed leaves the response as the site wrote it.
func TestCookieFailureLeavesResponse(t *testing.T) {
	h := enforcing(t, &Handler{}, time.Now())
	h.cookieFault = func() { panic("boom") }
	w := through(t, h, request("GET", "/catalog", visitor), site(200, cookieName+"=a.b; Path=/"))
	if w.Code != 200 || w.Header().Get("Set-Cookie") != cookieName+"=a.b; Path=/" {
		t.Errorf("%d %v", w.Code, w.Header().Values("Set-Cookie"))
	}
}

// The app gets X-Forwarded-For with the address Caddy decided first, in log and in enforce; off
// leaves the header as Caddy's reverse_proxy makes it (S13, T3).
func TestForwardedFor(t *testing.T) {
	for _, mode := range []string{"off", "log", "enforce"} {
		h := enforcing(t, &Handler{}, time.Now())
		h.Mode = mode
		var got string
		app := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			got = r.Header.Get("X-Forwarded-For")
			return nil
		})
		r := withVars(request("GET", "/catalog", "10.88.0.11"), visitor, true)
		r.Header.Set("X-Forwarded-For", "1.2.3.4, "+visitor)
		through(t, h, r, app)
		want := visitor
		if mode == "off" {
			want = "1.2.3.4, " + visitor
		}
		if got != want {
			t.Errorf("%s: %q, want %q", mode, got, want)
		}
	}
}

// Through Caddy itself — its trusted proxies, the gate, reverse_proxy — the first address of
// X-Forwarded-For at the app is the client Caddy decided, whatever the visitor wrote on its left: on a
// connection from an untrusted peer and from a trusted one (AC15). The access log carries the verdict.
func TestThroughCaddy(t *testing.T) {
	var seen []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Get("X-Forwarded-For"))
	}))
	defer upstream.Close()
	logFile := filepath.Join(t.TempDir(), "access.log")
	for _, c := range []struct {
		name, trusted, xff, wantFirst string
	}{
		{"untrusted peer", "10.88.0.11/32", "1.2.3.4", "127.0.0.1"},
		{"trusted peer", "127.0.0.1/32", "1.2.3.4, 198.51.100.7", "198.51.100.7"},
	} {
		port := freePort(t)
		cfg := fmt.Sprintf(`{"admin":{"disabled":true},
"logging":{"logs":{"default":{"writer":{"output":"file","filename":%q},"encoder":{"format":"json"}}}},
"apps":{"http":{"servers":{"s":{"listen":["127.0.0.1:%d"],"logs":{},
 "trusted_proxies":{"source":"static","ranges":[%q]},"client_ip_headers":["X-Forwarded-For"],"trusted_proxies_strict":1,
 "routes":[
  {"handle":[{"handler":"boks_gate","name":"site","mode":"log","secrets":[%q]}]},
  {"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":%q}]}]}]}}}}}`,
			logFile, port, c.trusted, secret, strings.TrimPrefix(upstream.URL, "http://"))
		if err := caddy.Load([]byte(cfg), true); err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d/api/encar/catalog", port), nil)
		req.Header.Set("X-Forwarded-For", c.xff)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		first := strings.TrimSpace(strings.Split(seen[len(seen)-1], ",")[0])
		if first != c.wantFirst {
			t.Errorf("%s: X-Forwarded-For at the app %q, first %q, want %q", c.name, seen[len(seen)-1], first, c.wantFirst)
		}
	}
	if err := caddy.Stop(); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(logFile)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	verdicts := 0
	for sc := bufio.NewScanner(f); sc.Scan(); {
		var entry map[string]any
		if json.Unmarshal(sc.Bytes(), &entry) == nil && entry["gate_verdict"] == "deny" && entry["gate_reason"] == "no_token" && entry["status"] == float64(200) {
			verdicts++
		}
	}
	if verdicts != 2 {
		t.Errorf("access log: %d entries with the verdict beside the site's status, want 2", verdicts)
	}
}

// Through Caddy in enforce, behind a trusted peer: the token the proxy issues carries the address
// Caddy decided, written as the app reads the first X-Forwarded-For — an IPv6 address canonical, an
// IPv4 one mapped into IPv6 unmapped — and the token passes the API from that address (T3, AC15).
func TestThroughCaddyBindsTheToken(t *testing.T) {
	var seen string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Get("X-Forwarded-For")
	}))
	defer upstream.Close()
	defer func() { _ = caddy.Stop() }()
	h := &Handler{Secrets: []string{secret}, now: time.Now}
	for _, c := range []struct{ visitor, want string }{
		{"198.51.100.7", "198.51.100.7"},
		{"2001:DB8:0:0::7", "2001:db8::7"},
		{"::ffff:198.51.100.8", "198.51.100.8"},
	} {
		port := freePort(t)
		cfg := fmt.Sprintf(`{"admin":{"disabled":true},"apps":{"http":{"servers":{"s":{"listen":["127.0.0.1:%d"],
 "trusted_proxies":{"source":"static","ranges":["127.0.0.1/32"]},"client_ip_headers":["X-Forwarded-For"],"trusted_proxies_strict":1,
 "routes":[
  {"handle":[{"handler":"boks_gate","name":"site","mode":"enforce","secrets":[%q]}]},
  {"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":%q}]}]}]}}}}}`, port, secret, strings.TrimPrefix(upstream.URL, "http://"))
		if err := caddy.Load([]byte(cfg), true); err != nil {
			t.Fatal(err)
		}
		base := fmt.Sprintf("http://127.0.0.1:%d", port)
		xff := "1.2.3.4, " + c.visitor // the visitor's own on the left, the trusted peer's view on the right
		issue, _ := http.NewRequest("POST", base+tokenPath, strings.NewReader(`{"fingerprint":"`+fp+`"}`))
		issue.Header.Set("Content-Type", "application/json")
		issue.Header.Set("Origin", base)
		issue.Header.Set("X-Forwarded-For", xff)
		resp, err := http.DefaultClient.Do(issue)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		cookies := resp.Cookies()
		if resp.StatusCode != 200 || len(cookies) != 1 {
			t.Fatalf("%s: issue %d %v", c.visitor, resp.StatusCode, cookies)
		}
		pl, reason := h.verify(cookies[0].Value, time.Now())
		if reason != "" || pl.ip != c.want {
			t.Errorf("%s: token %+v %q, want ip %s", c.visitor, pl, reason, c.want)
		}
		api, _ := http.NewRequest("GET", base+"/api/encar/catalog", nil)
		api.AddCookie(cookies[0])
		api.Header.Set(fpHeader, fp)
		api.Header.Set("X-Forwarded-For", xff)
		seen = ""
		resp, err = http.DefaultClient.Do(api)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		first := strings.TrimSpace(strings.Split(seen, ",")[0])
		if resp.StatusCode != 200 || first != pl.ip {
			t.Errorf("%s: API %d, first X-Forwarded-For at the app %q (%q), want the token's %s", c.visitor, resp.StatusCode, first, seen, pl.ip)
		}
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// Through Caddy itself, with the log boks's config gives every server (internal/proxy accessLog,
// kopandante/todo#471): a request with keys in its headers leaves an entry in the access log that holds
// none of them, and keeps the headers that carry no key.
func TestAccessLogKeepsNoKey(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer upstream.Close()
	var logging map[string]any
	b, err := os.ReadFile(filepath.Join("testdata", "accesslog", "logging.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &logging); err != nil {
		t.Fatal(err)
	}
	logFile := filepath.Join(t.TempDir(), "access.log")
	logging["logs"].(map[string]any)["default"].(map[string]any)["writer"] = map[string]any{"output": "file", "filename": logFile}
	port := freePort(t)
	cfg, _ := json.Marshal(map[string]any{
		"admin":   map[string]any{"disabled": true},
		"logging": logging,
		"apps": map[string]any{"http": map[string]any{"servers": map[string]any{"s": map[string]any{
			"listen": []string{fmt.Sprintf("127.0.0.1:%d", port)}, "logs": map[string]any{},
			"routes": []any{map[string]any{"handle": []any{map[string]any{"handler": "reverse_proxy",
				"upstreams": []any{map[string]any{"dial": strings.TrimPrefix(upstream.URL, "http://")}}}}}},
		}}}},
	})
	if err := caddy.Load(cfg, true); err != nil {
		t.Fatal(err)
	}
	keys := map[string]string{"X-Cars-Key": "cars-key-0451", "x-admin-key": "admin-key-0452", "Authorization": "Bearer bearer-0453",
		"Cookie": "x-api-token=cookie-0454", "X-Api-Token": "token-0455"}
	req, _ := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d/api/cars", port), nil)
	for k, v := range keys {
		req.Header.Set(k, v)
	}
	req.Header.Set("User-Agent", "kept-agent")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if err := caddy.Stop(); err != nil {
		t.Fatal(err)
	}
	log, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(log), `"uri":"/api/cars"`) || !strings.Contains(string(log), "kept-agent") {
		t.Fatalf("no entry of the request with its User-Agent in the access log:\n%s", log)
	}
	for k, v := range keys {
		if i := strings.Index(v, "-04"); strings.Contains(string(log), v[i:]) {
			t.Errorf("%s is in the access log:\n%s", k, log)
		}
	}
}
