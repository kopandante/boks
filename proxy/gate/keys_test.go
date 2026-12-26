package gate

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	_ "github.com/kopandante/boks/proxy/ban"
)

// The table of keys through Caddy, on the config boks writes (internal/proxy, keyslive_test.go writes and
// checks testdata/keys/config.json): a partner's key passes by deny_ranges, the blocks and the ban exactly
// where the group's gate lets it in — the group's hosts, not another app's under its wildcard, and the path as
// the gate reads it — and with any other key a request is answered as without one (boks#188, boks#253).
func TestAKeyPassesByTheFiltersExactlyWhereTheGateLetsItInThroughCaddy(t *testing.T) {
	raw, err := os.ReadFile("testdata/keys/config.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"enforce", "log"} {
		t.Run(mode, func(t *testing.T) { keysTable(t, string(raw), mode) })
	}
}

func keysTable(t *testing.T, raw, mode string) {
	raw = strings.Replace(raw, `"mode": "enforce"`, `"mode": "`+mode+`"`, 1)
	for _, app := range []string{"shop", "other"} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, app) }))
		defer s.Close()
		raw = strings.ReplaceAll(raw, `"`+app+`:1"`, `"`+strings.TrimPrefix(s.URL, "http://")+`"`)
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["admin"] = map[string]any{"disabled": true}
	cfg["logging"] = map[string]any{"logs": map[string]any{"default": map[string]any{"writer": map[string]any{"output": "discard"}}}}
	// 443 over plain HTTP: the routes are what is asked, and no certificate is to be had for these names.
	ports := map[string]int{"https": freePort(t), "http": freePort(t)}
	for name, s := range cfg["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any) {
		s := s.(map[string]any)
		s["listen"] = []string{fmt.Sprintf("127.0.0.1:%d", ports[name])}
		s["automatic_https"] = map[string]any{"disable": true}
	}
	b, _ := json.Marshal(cfg)
	if err := caddy.Load(b, true); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = caddy.Stop() }()

	addresses := 0
	fresh := func() string {
		addresses++
		return fmt.Sprintf("%d.%d.%d.%d", map[string]int{"enforce": 50, "log": 51}[mode], addresses>>16, addresses>>8&255, addresses&255)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	type request struct{ server, method, host, path, header, key string }
	ask := func(r request, ip, agent string) string {
		t.Helper()
		req, err := http.NewRequest(r.method, fmt.Sprintf("http://127.0.0.1:%d%s", ports[r.server], r.path), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = r.host
		req.Header.Set("X-Forwarded-For", ip)
		req.Header.Set("User-Agent", agent)
		if r.key != "" {
			req.Header.Set(r.header, r.key)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return fmt.Sprint(resp.StatusCode, " ", string(body))
	}
	// answers are r's own, then those of the denied address, of the blocked library, and the fifth in a row
	// from one address, past the ban's three.
	answers := func(r request) [4]string {
		ip, last := fresh(), ""
		for range 5 {
			last = ask(r, ip, "Mozilla/5.0")
		}
		return [4]string{ask(r, fresh(), "Mozilla/5.0"), ask(r, "198.51.100.66", "Mozilla/5.0"), ask(r, fresh(), "axios/1.7.9"), last}
	}

	partner, cars := strings.Repeat("p", 40), strings.Repeat("c", 40)
	groups := map[string]bool{ // host -> whether the group serves it
		"shop.w.test": true, "SHOP.W.TEST:443": true, "exact.test": true, "shop.o.test": true, "part.w.test": true, "plain.test": true,
		"admin.w.test": false, "Admin.W.test:443": false, "bare.w.test": false, "blog.o.test": false, "a.b.w.test": false, "w.test": false, "api.test": false,
	}
	reads := map[string]bool{ // path -> whether the gate takes it for one the key opens
		"/api/catalog": true, "/api/catalog/": true, "/api/catalog?page=2": true, "/api/encar/x": true, "/api/encar/x/": true, "/api/encar/x/y": true,
		"/api/encar/a/../b": true, "/api/encar/own": true, "/api/encar/%D0%BA": true,
		"/": false, "/api/catalogs": false, "/api/catalog/x": false, "/api/encar": false, "/api/encar/": false, "/API/catalog": false,
		"/api/Catalog": false, "/api/encar/../rates": false, "/api%2Fcatalog": false, "/api/catalog%2F": false, "/api/encar%2Fx": false,
		"/api/encar/x%2Fy": false, "//api/catalog": false, "/api//catalog": false, "/api/%63atalog": false, "/api/encar/x%5Cy": false,
	}
	passed := 0
	for _, server := range []string{"https", "http"} {
		for host, served := range groups {
			for p, read := range reads {
				for _, method := range []string{"GET", "POST"} {
					r := request{server, method, host, p, "Authorization", ""}
					without := answers(r)
					for i, name := range []string{"the denied address", "the library", "the fifth request"} {
						if !strings.HasPrefix(without[i+1], "403 ") {
							t.Errorf("%v without a key, %s: %q, want 403", r, name, without[i+1])
						}
					}
					for _, key := range []string{"Bearer ", "Bearer " + strings.Repeat("q", 40), "Bearer " + cars, partner} {
						if r.key = key; method == "GET" && answers(r) != without {
							t.Errorf("%v: %q, want as without a key: %q", r, answers(r), without)
						}
					}
					r.key = "Bearer " + partner
					with := answers(r)
					// Another app's path on a host the group's wildcard covers is that app's. A host 80 alone
					// serves is none of 443's.
					want := served && read && method == "GET" && !(host == "part.w.test" && p == "/api/encar/own") && !(host == "plain.test" && server == "https")
					if want {
						passed++
						if with != [4]string{with[0], with[0], with[0], with[0]} {
							t.Errorf("%v: %q, want the key to pass by every filter", r, with)
						}
						if reached := map[bool]string{true: "200 shop", false: "308 "}[server == "https" || host == "plain.test"]; with[0] != reached {
							t.Errorf("%v: %q, want %q", r, with[0], reached)
						}
						if mode == "enforce" && strings.HasPrefix(with[0], "200") && !strings.HasPrefix(without[0], "401") {
							t.Errorf("%v: the gate lets it in without a key: %q", r, without[0])
						}
					} else if !slices.Equal(with[1:], without[1:]) {
						t.Errorf("%v: %q, want the filters as without a key: %q", r, with, without)
					}
				}
			}
		}
	}
	// Five hosts of 443 and those and the plain one on 80, nine paths, less another app's on part.w.test.
	if want := 11*9 - 2; passed != want {
		t.Errorf("%d requests passed by the filters, want %d", passed, want)
	}

	// An API's key: on its domains whatever the path, nowhere else, and no other key.
	for _, c := range []struct {
		host, key string
		want      bool
	}{{"api.test", cars, true}, {"api.test", partner, false}, {"api.test", " ", false}, {"admin.w.test", cars, false}, {"shop.w.test", cars, false}} {
		r := request{"https", "POST", c.host, "/any/", "X-Cars-Key", c.key}
		got := answers(r)
		if passes := got == [4]string{"200 other", "200 other", "200 other", "200 other"}; passes != c.want || !c.want && !strings.HasPrefix(got[1]+got[2], "403 ") {
			t.Errorf("%v: %q, want it past the filters %v", r, got, c.want)
		}
	}
}
