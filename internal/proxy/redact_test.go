package proxy

import (
	"context"
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"testing"
)

// redactedConfig is the config of demo's routes under a policy hiding prefixes, read back as Caddy
// would take its logging.
func redactedConfig(t *testing.T, prefixes ...string) (raw string, l *logging) {
	t.Helper()
	b, err := Config(Policy{Revision: 1, LogRedact: prefixes}, []Fragment{{App: "demo", Routes: web}})
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Logging *logging `json:"logging"`
	}
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return string(b), c.Logging
}

// The log hides the rest of a path under a prefix of log_redact — in the URI, the Referer, a redirect's
// Location and the path proxy/ban and proxy/gate log — in any segment and spelling of the path that
// reaches the prefix's route, and nothing else (boks#196): bravo-reports' sign-in link /auth/<token>
// left the token in the log on every sign-in.
func TestLogRedactHidesThePathsSecret(t *testing.T) {
	_, l := redactedConfig(t, "/auth", "/share")
	if l == nil {
		t.Fatal("no logging in the config")
	}
	enc := l.Logs["default"].Encoder
	if enc.Format != "filter" || enc.Wrap == nil || enc.Wrap.Format != "json" {
		t.Fatalf("encoder %+v", enc)
	}
	// One access log with both: the key headers stay deleted (todo#471).
	if f := enc.Fields["request>headers>X-Cars-Key"]; f.Filter != "delete" {
		t.Errorf("X-Cars-Key with log_redact: %+v", f)
	}
	for _, field := range []string{"request>uri", "request>headers>Referer", "resp_headers>Location", "path"} {
		f, ok := enc.Fields[field]
		if !ok || f.Filter != "regexp" {
			t.Fatalf("%s: %+v", field, f)
		}
		re := regexp.MustCompile(f.Regexp)
		for in, want := range map[string]string{
			"/auth/9f2c1e7b0a":        "/auth/" + Redacted,
			"/auth/9f2c1e7b0a?next=/": "/auth/" + Redacted + "?next=/",
			"/auth/9f2c/more":         "/auth/" + Redacted,
			"/AUTH/9f2c1e7b0a":        "/AUTH/" + Redacted,
			"/share/abc":              "/share/" + Redacted,
			"https://reports-dev.kopanda.win/auth/9f2c1e7b0a": "https://reports-dev.kopanda.win/auth/" + Redacted,
			"/auth":                 "/auth",
			"/auth/":                "/auth/",
			"/auth?t=1":             "/auth?t=1",
			"/authors/9f2c1e7b0a":   "/authors/9f2c1e7b0a",
			"/r/x/auth/9f2c1e7b0a":  "/r/x/auth/" + Redacted,
			"//auth/9f2c1e7b0a":     "//auth/" + Redacted,
			"/./auth/9f2c1e7b0a":    "/./auth/" + Redacted,
			"/x/../auth/9f2c1e7b0a": "/x/../auth/" + Redacted,
			"//reports-dev.kopanda.win/auth/9f2c1e7b0a": "//reports-dev.kopanda.win/auth/" + Redacted,
			"auth/9f2c1e7b0a":      "auth/" + Redacted,
			"/oauth/9f2c1e7b0a":    "/oauth/9f2c1e7b0a",
			"/auth/a/auth/b":       "/auth/" + Redacted,
			"/catalog/cars?page=2": "/catalog/cars?page=2",
			"https://example.com/": "https://example.com/",
		} {
			if field == "path" && strings.Contains(in, "?") {
				// ban and gate log a decoded path: a ? there was the secret's %3F.
				if !strings.Contains(want, Redacted) {
					continue
				}
				want = want[:strings.Index(want, Redacted)+len(Redacted)]
			}
			if got := re.ReplaceAllString(in, f.Value); got != want {
				t.Errorf("%s: %q became %q, want %q", field, in, got, want)
			}
		}
	}
	for in, want := range map[string]string{"/auth/part1?part2": "/auth/" + Redacted, "/x?/auth/9f2c1e7b0a": "/x?/auth/" + Redacted,
		"/auth/abc\ndef": "/auth/" + Redacted, "/x\n/auth/9f2c": "/x\n/auth/" + Redacted} {
		if got := regexp.MustCompile(enc.Fields["path"].Regexp).ReplaceAllString(in, enc.Fields["path"].Value); got != want {
			t.Errorf("path: a decoded %%3F or %%0A: %q became %q, want %q", in, got, want)
		}
	}
	// A prefix is a literal, whatever it holds.
	_, l = redactedConfig(t, "/a.b")
	re := regexp.MustCompile(l.Logs["default"].Encoder.Fields["request>uri"].Regexp)
	if re.MatchString("/axb/secret") || !re.MatchString("/a.b/secret") {
		t.Errorf("the prefix is not taken literally: %s", re)
	}
}

// A request whose decoded path has the prefix as a segment anywhere but whose URI as sent spells it
// otherwise gets 400 and is left out of the log, first on 80 and on 443; one spelled as routed is
// served and logged, filtered (boks#196).
func TestLogRedactRefusesAnOddSpelling(t *testing.T) {
	raw, _ := redactedConfig(t, "/auth")
	var c struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Routes []caddyRoute `json:"routes"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		t.Fatal(err)
	}
	want := *redactOddPathRoute([]string{"/auth"})
	w, _ := json.Marshal(want)
	for _, srv := range []string{"http", "https"} {
		routes := c.Apps.HTTP.Servers[srv].Routes
		if len(routes) == 0 {
			t.Fatalf("%s: no routes", srv)
		}
		got, _ := json.Marshal(routes[0])
		if string(got) != string(w) {
			t.Errorf("%s: first route %s, want %s", srv, got, w)
		}
		// The odd Host's 400 is logged, so it comes second: an odd Host must not log /%61uth/<secret>.
		host, _ := json.Marshal(oddHostRoute())
		if second, _ := json.Marshal(routes[1]); string(second) != string(host) {
			t.Errorf("%s: second route %s, want the odd Host's", srv, second)
		}
	}
	if len(want.Handle) != 2 || !want.Handle[0].LogSkip || want.Handle[1].StatusCode != 400 || !want.Terminal || want.Match[0].Path[0] != "*/auth/*" {
		t.Errorf("route %s", w)
	}
	plain := regexp.MustCompile(want.Match[0].Not[0].VarsRegexp["{http.request.orig_uri}"].Pattern)
	for uri, refused := range map[string]bool{
		"/auth/9f2c1e7b0a": false, "/AUTH/9f2c": false, "/auth/9f2c?next=/%2F": false, "http://reports-dev.kopanda.win/auth/9f2c": false,
		"/reports/auth/9f2c": false, "/auth/": false, "/auth/9f2c?a=//b#c": false, "/auth/#9f2c": false, "/auth/9f2c/..?x": false,
		"/auth/9f2c%3D%3D": false, "/api/auth/callback/9f2c%40y": false, "/ru/auth/%D0%B2%D1%85": false, "/auth/team%209f2c": false,
		"/.well-known/x/auth/9f2c": false, "/..x/auth/9f2c": false, "/auth/9f2c/%61uth/x": false,
		"/ru/%D0%BA%D0%B0/auth/x": false, "/api/v1/x%20y/auth/login": false, "/users/a%40b.com/auth/reset": false, "/%7Bx%7D/auth/9f2c": false,
		"/%41UTH/9f2c": true, "/x/%2e%2e/auth/9f2c": true, "/x%5Cauth/9f2c": true, "/a%75th/9f2c": true, "/%2E/auth/9f2c": true,
		"/%61uth/9f2c1e7b0a": true, "/au%74h/9f2c": true, "/auth%2F9f2c": true, "//auth/9f2c": true, "/./auth/9f2c": true,
		"/x/../auth/9f2c": true, "/%61uth/9f2c/auth/x": true, "/reports/%61uth/9f2c": true, "/x%2Fauth/9f2c": true,
		`/x\..\auth/9f2c`: true, "http://reports-dev.kopanda.win//auth/9f2c": true, "http://reports-dev.kopanda.win/%61uth/9f2c": true,
	} {
		if plain.MatchString(uri) == refused {
			t.Errorf("%q: refused %v, want %v", uri, !refused, refused)
		}
	}
	if redactOddPathRoute(nil) != nil {
		t.Error("a route without log_redact")
	}
}

// Without log_redact the access log hides no path and no route refuses one: only the key headers go.
func TestNoLogRedactLeavesCaddysLog(t *testing.T) {
	raw, l := redactedConfig(t)
	if l == nil {
		t.Fatal("no access log")
	}
	for k, f := range l.Logs["default"].Encoder.Fields {
		if f.Filter != "delete" {
			t.Errorf("without log_redact %s: %+v", k, f)
		}
	}
	if strings.Contains(raw, Redacted) || strings.Contains(raw, "log_skip") {
		t.Errorf("log_redact's filter or route without log_redact: %s", raw)
	}
}

// A policy with log_redact needs format 14 — a boks of format 13 would assemble the config without the
// filter, and the next deploy from it would put the secrets back in the log — and the boks that writes
// it reads it.
func TestLogRedactMarksFormat14(t *testing.T) {
	p := Policy{Revision: 1, LogRedact: []string{"/auth"}}
	if got := policyFormat(p); got != RedactFormat || RedactFormat != 14 {
		t.Errorf("format %d, want %d", got, RedactFormat)
	}
	if got := policyFormat(Policy{Revision: 1}); got != FragmentFormat {
		t.Errorf("without log_redact: format %d, want %d", got, FragmentFormat)
	}
	d := newDisk()
	if _, err := SetRoutes(context.Background(), d, io.Discard, "demo", web); err != nil {
		t.Fatal(err)
	}
	if err := SetPolicy(context.Background(), d, io.Discard, p); err != nil {
		t.Fatal(err)
	}
	if marker := d.files[Dir+"/routes/_server.json"]; marker != "14\n" {
		t.Errorf("marker %q", marker)
	}
	if _, err := Fragments(context.Background(), d); err != nil {
		t.Errorf("this boks refuses its own format: %v", err)
	}
	if !strings.Contains(d.caddy, `"logging"`) || !strings.Contains(d.caddy, Redacted) {
		t.Errorf("the config Caddy took has no filter: %s", d.caddy)
	}
}
