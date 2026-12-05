package ban

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/reverseproxy"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// clock is a time the test moves by hand.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// len is the number of addresses tracked.
func (s *store) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}

// counters are the rules a has a count for, with the count: name → count. A counter only a claim made,
// with nothing counted, is left out.
func (s *store) counters(a string) map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]int{}
	if e := s.entries[netip.MustParseAddr(a)]; e != nil {
		for _, c := range e.counters {
			if c.count > 0 {
				out[c.rule] = int(c.count)
			}
		}
	}
	return out
}

// fixture swaps the shared store for one on a hand-moved clock, as the process's would be.
func fixture(t *testing.T) *clock {
	t.Helper()
	c := &clock{t: time.Date(2026, 10, 14, 1, 47, 0, 0, time.UTC)}
	prev := shared
	shared = newStore(c.now)
	t.Cleanup(func() { shared = prev })
	fakeDNS(t)
	return c
}

// provisioned is a handler from its JSON, as Caddy loads it, with its log lines kept.
func provisioned(t *testing.T, config string) (*Handler, *observer.ObservedLogs) {
	t.Helper()
	var h Handler
	if err := json.Unmarshal([]byte(config), &h); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	t.Cleanup(cancel)
	if err := h.Provision(ctx); err != nil {
		t.Fatal(err)
	}
	if err := h.Validate(); err != nil {
		t.Fatal(err)
	}
	core, logs := observer.New(zap.InfoLevel)
	h.logger = zap.New(core)
	return &h, logs
}

const policy = `{"limit": 300, "window": "1m", "duration": "24h",
	"exempt_paths": ["^/api/[a-z]+/pics", "^/api/auctions/[^/]+/(image|video)"], "exempt_ranges": ["203.0.113.0/24"]}`

// upstream answers with a file, as an app answers a subresource: a claim of one holds.
var upstream = caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	return nil
})

// request is a request from ip as Caddy hands it to a handler: with its client_ip variable set.
func request(ip, path string, header ...string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "https://cars.dbauto.kr"+path, nil)
	r.RemoteAddr = "172.18.0.1:40000" // the connection: Caddy decided the client past it
	r = r.WithContext(context.WithValue(r.Context(), caddyhttp.VarsCtxKey, map[string]any{caddyhttp.ClientIPVarKey: ip}))
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	return r
}

func serve(t *testing.T, h *Handler, r *http.Request) int {
	t.Helper()
	w := httptest.NewRecorder()
	if err := h.ServeHTTP(w, r, upstream); err != nil {
		t.Fatal(err)
	}
	return w.Code
}

// 300 requests a minute pass; the 301st is refused and starts the ban, logged once with what the
// metric is made of; every request after it is refused without reaching the app or the log.
func TestTheRequestPastTheLimitBans(t *testing.T) {
	c := fixture(t)
	h, logs := provisioned(t, policy)
	for i := 1; i <= 300; i++ {
		if code := serve(t, h, request("217.81.103.213", fmt.Sprintf("/en/encar/%d", i))); code != 200 {
			t.Fatalf("request %d: %d", i, code)
		}
	}
	if code := serve(t, h, request("217.81.103.213", "/api/encar/info/301")); code != 403 {
		t.Fatalf("request 301: want 403, got %d", code)
	}
	c.add(time.Hour)
	for range 5 {
		if code := serve(t, h, request("217.81.103.213", "/")); code != 403 {
			t.Fatalf("want the ban held within its day: %d", code)
		}
	}
	if code := serve(t, h, request("217.81.103.214", "/")); code != 200 {
		t.Errorf("another address: %d", code)
	}
	if logs.Len() != 1 {
		t.Fatalf("want one log line for the ban, got %d: %v", logs.Len(), logs.All())
	}
	e := logs.All()[0]
	f := e.ContextMap()
	if e.Level != zap.WarnLevel || f["ip"] != "217.81.103.213" || f["host"] != "cars.dbauto.kr" || f["rule"] != "default" ||
		f["count"] != int64(301) || f["window"] != "1m0s" || f["until"] != "2026-10-15T01:47:00Z" {
		t.Errorf("log line: %s %v", e.Level, f)
	}
}

// The window is fixed from an address's first request: 300 in it and 300 in the next pass.
func TestTheWindowStartsAgain(t *testing.T) {
	c := fixture(t)
	h, _ := provisioned(t, policy)
	for range 2 {
		for i := range 300 {
			if code := serve(t, h, request("198.51.100.7", "/")); code != 200 {
				t.Fatalf("request %d: %d", i, code)
			}
		}
		c.add(time.Minute)
	}
}

// A ban ends after its duration, and the address starts a fresh window.
func TestTheBanEnds(t *testing.T) {
	c := fixture(t)
	h, _ := provisioned(t, `{"limit": 2, "window": "1m", "duration": "24h"}`)
	for range 3 {
		serve(t, h, request("198.51.100.7", "/"))
	}
	c.add(24*time.Hour - time.Second)
	if code := serve(t, h, request("198.51.100.7", "/")); code != 403 {
		t.Fatalf("a second before the end: %d", code)
	}
	c.add(time.Second)
	for i := range 2 {
		if code := serve(t, h, request("198.51.100.7", "/")); code != 200 {
			t.Fatalf("after the ban, request %d: %d", i, code)
		}
	}
	if code := serve(t, h, request("198.51.100.7", "/")); code != 403 {
		t.Errorf("want a fresh window that bans again: %d", code)
	}
}

// What is never counted: the private networks, loopback and the exempt ranges; Next.js's files, a
// page's subresources and the exempt paths. None of it bans, and none of it adds to
// a count that would.
func TestExemptRequestsAreNotCounted(t *testing.T) {
	fixture(t)
	h, _ := provisioned(t, `{"limit": 1, "window": "1m", "duration": "24h",
		"exempt_paths": ["^/api/[a-z]+/pics", "^/api/auctions/[^/]+/(image|video)"], "exempt_ranges": ["203.0.113.0/24"]}`)
	for _, ip := range []string{"10.240.1.1", "172.17.0.1", "192.168.1.5", "100.64.0.9", "127.0.0.1", "::1", "fd00::5", "203.0.113.50", "::ffff:10.0.0.1"} {
		for range 3 {
			if code := serve(t, h, request(ip, "/en/encar/1")); code != 200 {
				t.Errorf("%s: %d", ip, code)
			}
		}
	}
	const ip = "198.51.100.7"
	for _, r := range []*http.Request{
		request(ip, "/_next/static/chunks/main.js"),
		request(ip, "/_next/image?url=x"),
		request(ip, "/en/encar/1", "Sec-Fetch-Dest", "image"),
		request(ip, "/x.woff2", "Sec-Fetch-Dest", "font"),
		request(ip, "/x.css", "Sec-Fetch-Dest", "style"),
		request(ip, "/x.js", "Sec-Fetch-Dest", "Script"),
		request(ip, "/v.mp4", "Sec-Fetch-Dest", "video"),
		request(ip, "/a.mp3", "Sec-Fetch-Dest", "audio"),
		request(ip, "/api/encar/pics/123/1.jpg"),
		request(ip, "/api/auctions/lotte/image/9"),
	} {
		for range 3 {
			if code := serve(t, h, r); code != 200 {
				t.Errorf("%s %v: %d", r.URL.Path, r.Header, code)
			}
		}
	}
	// A path is judged cleaned: dot segments do not make a page a file of Next.js or an exempt path.
	other, _ := provisioned(t, `{"limit": 1, "window": "1m", "duration": "24h", "exempt_paths": ["^/api/[a-z]+/pics"]}`)
	for _, p := range []string{"/_next/../en/encar/1", "/api/encar/pics/../../encar/info/1"} {
		r := request("198.51.100.9", p)
		r.URL.Path = p // httptest cleans nothing, but say it: the request target as the client sent it
		serve(t, other, r)
	}
	if code := serve(t, other, request("198.51.100.9", "/_next/image?url=x")); code != 403 {
		t.Errorf("dot segments past an exemption: want them counted to a ban, got %d", code)
	}
	// A page — even fetched as a document — counts: the first passes, the second bans.
	if serve(t, h, request(ip, "/en/encar/1", "Sec-Fetch-Dest", "document")) != 200 || serve(t, h, request(ip, "/api/encar/info/1")) != 403 {
		t.Error("want pages counted from the first")
	}

}

// A banned address gets 403 for what it would not be counted for too — Next.js's files and image
// optimizer, subresources, exempt paths — and reaches no app; an exempt range still passes, lifting
// the ban it is added for.
func TestABanRefusesUncountedRequests(t *testing.T) {
	fixture(t)
	h, _ := provisioned(t, `{"limit": 1, "window": "1m", "duration": "24h", "exempt_paths": ["^/api/[a-z]+/pics"]}`)
	const ip = "198.51.100.7"
	if serve(t, h, request(ip, "/en/encar/1")) != 200 || serve(t, h, request(ip, "/en/encar/2")) != 403 {
		t.Fatal("want the second page to ban")
	}
	for _, r := range []*http.Request{
		request(ip, "/_next/image?url=x"),
		request(ip, "/_next/static/chunks/main.js"),
		request(ip, "/api/encar/info/1", "Sec-Fetch-Dest", "image"),
		request(ip, "/api/encar/pics/123/1.jpg"),
	} {
		if code := serve(t, h, r); code != 403 {
			t.Errorf("%s %v: want 403 to a banned address, got %d", r.URL.Path, r.Header, code)
		}
	}
	if code := serve(t, h, request("198.51.100.8", "/_next/image?url=x")); code != 200 {
		t.Errorf("an address not banned: %d", code)
	}
	exempted, _ := provisioned(t, `{"limit": 1, "window": "1m", "duration": "24h", "exempt_ranges": ["198.51.100.0/24"]}`)
	if code := serve(t, exempted, request(ip, "/en/encar/3")); code != 200 {
		t.Errorf("an exempt range added after the ban: want it lifted, got %d", code)
	}
}

// The address is the one Caddy decided past the trusted proxies, not the connection's; without one
// set, the connection's.
func TestTheClientAddressIsCaddys(t *testing.T) {
	fixture(t)
	h, _ := provisioned(t, `{"limit": 1, "window": "1m", "duration": "1h"}`)
	serve(t, h, request("198.51.100.7", "/"))
	if code := serve(t, h, request("198.51.100.7", "/")); code != 403 {
		t.Errorf("want the client_ip variable counted: %d", code)
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "198.51.100.8:5555"
	serve(t, h, r)
	if code := serve(t, h, r); code != 403 {
		t.Errorf("want the connection's address without the variable: %d", code)
	}
}

// A reload provisions a new handler, and it holds the bans and counts of the one before it.
func TestABanOutlivesAReload(t *testing.T) {
	fixture(t)
	before, _ := provisioned(t, `{"limit": 3, "window": "1m", "duration": "24h"}`)
	for range 4 {
		serve(t, before, request("198.51.100.7", "/"))
	}
	for range 3 {
		serve(t, before, request("198.51.100.8", "/"))
	}
	after, _ := provisioned(t, `{"limit": 3, "window": "1m", "duration": "24h"}`)
	if code := serve(t, after, request("198.51.100.7", "/")); code != 403 {
		t.Errorf("want the ban kept across the reload: %d", code)
	}
	if code := serve(t, after, request("198.51.100.8", "/")); code != 403 {
		t.Errorf("want the count kept across the reload: %d", code)
	}
}

// A full table lets new addresses pass uncounted, logged once, while the ones it holds stay banned;
// expired entries make room again.
func TestAFullTableFailsOpen(t *testing.T) {
	c := fixture(t)
	h, logs := provisioned(t, `{"limit": 1, "window": "1m", "duration": "1h", "max_tracked": 3}`)
	serve(t, h, request("198.51.100.1", "/"))
	serve(t, h, request("198.51.100.1", "/")) // banned
	serve(t, h, request("198.51.100.2", "/"))
	serve(t, h, request("198.51.100.3", "/"))
	for range 5 {
		if code := serve(t, h, request("198.51.100.4", "/")); code != 200 {
			t.Fatalf("want an address past the bound passed: %d", code)
		}
	}
	if shared.len() != 3 {
		t.Errorf("want the table held at its bound, got %d", shared.len())
	}
	if code := serve(t, h, request("198.51.100.1", "/")); code != 403 {
		t.Errorf("want the ban kept while full: %d", code)
	}
	if n := logs.FilterLevelExact(zap.ErrorLevel).Len(); n != 1 {
		t.Errorf("want the overflow logged once, got %d", n)
	}
	// A window later 2 and 3 expire; 1 is still banned.
	c.add(time.Minute)
	serve(t, h, request("198.51.100.4", "/"))
	if code := serve(t, h, request("198.51.100.4", "/")); code != 403 {
		t.Errorf("want room again after the sweep: %d", code)
	}
	if shared.len() != 2 {
		t.Errorf("want 2 and 3 swept and 1 kept, got %d", shared.len())
	}
	c.add(time.Hour)
	serve(t, h, request("198.51.100.5", "/"))
	if shared.len() != 1 {
		t.Errorf("want the ended bans swept, got %d", shared.len())
	}
}

// Requests from many goroutines at once count exactly: run with -race.
func TestConcurrentRequestsCountExactly(t *testing.T) {
	fixture(t)
	h, logs := provisioned(t, `{"limit": 1000, "window": "1m", "duration": "1h"}`)
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	for g := range 20 {
		wg.Go(func() {
			for i := range 100 {
				ip := "198.51.100.7"
				if i%2 == 1 {
					ip = fmt.Sprintf("192.0.2.%d", g)
				}
				w := httptest.NewRecorder()
				if err := h.ServeHTTP(w, request(ip, "/"), upstream); err != nil {
					t.Error(err)
				}
				if ip == "198.51.100.7" {
					mu.Lock()
					codes[w.Code]++
					mu.Unlock()
				}
			}
		})
	}
	wg.Wait()
	// 1000 from one address pass; the rest of the other's are under any limit.
	if codes[200] != 1000 || codes[403] != 0 || logs.Len() != 0 {
		t.Errorf("codes %v, logs %d", codes, logs.Len())
	}
	if code := serve(t, h, request("198.51.100.7", "/")); code != 403 {
		t.Errorf("want the 1001st banned: %d", code)
	}
}

// A handler that would ban everyone or no one is refused when the config loads.
func TestValidateRefuses(t *testing.T) {
	for _, c := range []string{
		`{"limit": 0, "window": "1m", "duration": "1h"}`,
		`{"limit": 1, "duration": "1h"}`,
		`{"limit": 1, "window": "1m"}`,
		`{"rules": [], "duration": "1h"}`,
		`{"limit": 1, "window": "1m", "rules": [{"name": "a", "limit": 1, "window": "1m"}], "duration": "1h"}`,
		`{"rules": [{"limit": 1, "window": "1m"}], "duration": "1h"}`,
		`{"rules": [{"name": "a", "limit": 1, "window": "1m"}, {"name": "a", "limit": 2, "window": "1m"}], "duration": "1h"}`,
		`{"rules": [{"name": "a", "limit": 0, "window": "1m"}], "duration": "1h"}`,
		`{"rules": [{"name": "a", "limit": 1}], "duration": "1h"}`,
		`{"rules": [{"name": "a", "limit": 1, "window": "1m", "class": "pages"}], "duration": "1h"}`,
		`{"limit": 1, "window": "1m", "duration": "1h", "heuristics": {"mode": "block"}}`,
		`{"limit": 1, "window": "1m", "duration": "1h", "heuristics": {"mode": "log", "cluster": {"window": "1m", "min_addresses": 2}}}`,
		`{"limit": 1, "window": "1m", "duration": "1h", "heuristics": {"mode": "ban", "cluster": {"limit": 1, "min_addresses": 2}}}`,
		`{"limit": 1, "window": "1m", "duration": "1h", "heuristics": {"mode": "ban", "cluster": {"limit": 1, "window": "1m", "min_addresses": 101}}}`,
	} {
		var h Handler
		if err := json.Unmarshal([]byte(c), &h); err != nil {
			t.Fatal(err)
		}
		h.MaxTracked, h.MaxFingerprints = 1, 1
		if err := h.Validate(); err == nil {
			t.Errorf("%s: want refused", c)
		}
	}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	for _, c := range []Handler{{ExemptPaths: []string{"("}}, {ExemptRanges: []string{"10.0.0.1"}},
		{Rules: []Rule{{Name: "a", Limit: 1, Window: caddy.Duration(time.Minute), Paths: []string{"("}}}}} {
		if err := c.Provision(ctx); err == nil {
			t.Errorf("%+v: want refused", c)
		}
	}
}

// The private ranges hold the addresses the server's own traffic comes from.
func TestPrivateRanges(t *testing.T) {
	h := Handler{ranges: private}
	for _, s := range []string{"10.240.1.1", "172.31.255.255", "fc00::1", "fe80::1"} {
		if !h.exemptAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s: want exempt", s)
		}
	}
	for _, s := range []string{"172.32.0.1", "8.8.8.8", "2001:db8::1"} {
		if h.exemptAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s: want counted", s)
		}
	}
}

// rules is the ban the plan sets for hb-sites, small enough to count by hand: two windows over
// everything, one over pages, one over the API, and one over a path whatever its Sec-Fetch-Dest.
const rules = `{"duration": "24h", "rules": [
	{"name": "all-1m", "limit": 5, "window": "1m"},
	{"name": "all-10m", "limit": 8, "window": "10m", "class": "all"},
	{"name": "pages", "limit": 3, "window": "1m", "class": "page"},
	{"name": "api", "limit": 4, "window": "1m", "class": "api"},
	{"name": "pics", "limit": 2, "window": "1m", "paths": ["^/pics/"]}]}`

// Each rule counts and bans on its own: four a minute pass the minute's rule, and the ninth in ten
// minutes is past the ten minutes', which outlives the minute's sweeps; the journal names the rule.
func TestEachRuleBansOnItsOwn(t *testing.T) {
	c := fixture(t)
	h, logs := provisioned(t, rules)
	const ip = "198.51.100.7"
	for minute := range 2 {
		for i := range 4 {
			if code := serve(t, h, request(ip, fmt.Sprintf("/api/encar/%d", i))); code != 200 {
				t.Fatalf("minute %d, request %d: %d", minute, i, code)
			}
		}
		c.add(time.Minute)
		serve(t, h, request("192.0.2.1", "/")) // another address's request runs the minute's sweep
	}
	if got := shared.counters(ip); !maps.Equal(got, map[string]int{"all-10m": 8}) {
		t.Fatalf("want the ten minutes' count kept past the sweeps, the minute's swept: %v", got)
	}
	if code := serve(t, h, request(ip, "/api/encar/9")); code != 403 {
		t.Fatalf("the ninth in ten minutes: want 403, got %d", code)
	}
	if logs.Len() != 1 || logs.All()[0].ContextMap()["rule"] != "all-10m" || logs.All()[0].ContextMap()["count"] != int64(9) ||
		logs.All()[0].ContextMap()["window"] != "10m0s" {
		t.Errorf("want the ban logged with its rule: %v", logs.All())
	}
	// The ban is the address's on every host, whatever rule started it.
	r := request(ip, "/")
	r.Host = "autogroup.kr"
	if code := serve(t, h, r); code != 403 {
		t.Errorf("another host: want the ban held, got %d", code)
	}
	// One minute's rule alone bans too: the sixth request of a minute.
	for i := range 5 {
		if code := serve(t, h, request("198.51.100.8", fmt.Sprintf("/api/encar/%d", i))); code != 200 && i < 4 {
			t.Fatalf("request %d: %d", i, code)
		}
	}
	if f := logs.All()[logs.Len()-1].ContextMap(); f["ip"] != "198.51.100.8" || f["rule"] != "api" {
		t.Errorf("want the fifth api request a minute banned by api: %v", f)
	}
}

// What each class counts: page is a GET outside /api/ that is no prefetch; api is under /api/,
// whatever Sec-Fetch-Dest it claims; all and page leave a page's subresources out, a rule on paths
// counts its paths whatever they claim.
func TestClassesCountTheirOwn(t *testing.T) {
	fixture(t)
	h, _ := provisioned(t, rules)
	post := func(ip, p string) *http.Request {
		r := request(ip, p)
		r.Method = http.MethodPost
		return r
	}
	for _, c := range []struct {
		r    *http.Request
		want map[string]int
	}{
		{request("198.51.100.1", "/en/encar/1"), map[string]int{"all-1m": 1, "all-10m": 1, "pages": 1}},
		{request("198.51.100.2", "/en/encar/1", "Next-Router-Prefetch", "1", "RSC", "1"), map[string]int{"all-1m": 1, "all-10m": 1}},
		{request("198.51.100.3", "/en/encar/1", "RSC", "1"), map[string]int{"all-1m": 1, "all-10m": 1, "pages": 1}},
		{post("198.51.100.4", "/en/encar/1"), map[string]int{"all-1m": 1, "all-10m": 1}},
		{request("198.51.100.5", "/api/encar/info/1"), map[string]int{"all-1m": 1, "all-10m": 1, "api": 1}},
		{request("198.51.100.6", "/api"), map[string]int{"all-1m": 1, "all-10m": 1, "api": 1}},
		{request("198.51.100.7", "/apis/x"), map[string]int{"all-1m": 1, "all-10m": 1, "pages": 1}},
		{request("198.51.100.8", "/api/encar/info/1", "Sec-Fetch-Dest", "image"), map[string]int{"api": 1}},
		{request("198.51.100.9", "/pics/1.jpg", "Sec-Fetch-Dest", "image"), map[string]int{"pics": 1}},
		{request("198.51.100.10", "/pics/1.jpg"), map[string]int{"all-1m": 1, "all-10m": 1, "pages": 1, "pics": 1}},
		{request("198.51.100.11", "/en/x.css", "Sec-Fetch-Dest", "style"), map[string]int{}},
		{request("198.51.100.12", "/_next/static/a.js"), map[string]int{}},
		// Cleaned: dot segments do not take a page under /api/ or out of it.
		{request("198.51.100.13", "/api/../en/encar/1"), map[string]int{"all-1m": 1, "all-10m": 1, "pages": 1}},
	} {
		if code := serve(t, h, c.r); code != 200 {
			t.Fatalf("%s: %d", c.r.URL.Path, code)
		}
		ip, _ := clientAddr(c.r)
		if got := shared.counters(ip.String()); !maps.Equal(got, c.want) {
			t.Errorf("%s %s %v: want %v, got %v", c.r.Method, c.r.URL.Path, c.r.Header, c.want, got)
		}
	}
}

// A subresource is what the app answers with, not what the request claims: a forged Sec-Fetch-Dest on a
// page the app renders counts toward all and page after it is served, and the request past the limit
// bans the address (kopandante/todo#320). An image, a script, a 304 of the visitor's cache stay uncounted.
func TestAForgedSubresourceCountsAsThePage(t *testing.T) {
	fixture(t)
	h, _ := provisioned(t, rules)
	answer := func(ct string, code int) caddyhttp.Handler {
		return caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			if ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			w.WriteHeader(code)
			return nil
		})
	}
	serveBy := func(r *http.Request, next caddyhttp.Handler) int {
		w := httptest.NewRecorder()
		if err := h.ServeHTTP(w, r, next); err != nil {
			t.Fatal(err)
		}
		return w.Code
	}
	for _, c := range []struct {
		r    *http.Request
		next caddyhttp.Handler
		want map[string]int
	}{
		{request("198.51.100.1", "/ru", "Sec-Fetch-Dest", "image"), answer("text/html; charset=utf-8", 200), map[string]int{"all-1m": 1, "all-10m": 1, "pages": 1}},
		{request("198.51.100.2", "/ru", "Sec-Fetch-Dest", "script", "RSC", "1"), answer("text/x-component", 200), map[string]int{"all-1m": 1, "all-10m": 1, "pages": 1}},
		{request("198.51.100.3", "/missing.png", "Sec-Fetch-Dest", "image"), answer("text/html", 404), map[string]int{"all-1m": 1, "all-10m": 1, "pages": 1}},
		{request("198.51.100.4", "/api/encar/info/1", "Sec-Fetch-Dest", "image"), answer("text/html", 200), map[string]int{"all-1m": 1, "all-10m": 1, "api": 1}},
		{request("198.51.100.9", "/api/encar/info/1", "Sec-Fetch-Dest", "image"), answer("application/json", 200), map[string]int{"api": 1}},
		{request("198.51.100.5", "/en/logo.png", "Sec-Fetch-Dest", "image"), answer("image/png", 200), map[string]int{}},
		{request("198.51.100.6", "/en/x.js", "Sec-Fetch-Dest", "script"), answer("text/javascript", 200), map[string]int{}},
		{request("198.51.100.7", "/en/logo.png", "Sec-Fetch-Dest", "image"), answer("", 304), map[string]int{}},
		{request("198.51.100.8", "/_next/static/a.js", "Sec-Fetch-Dest", "script"), answer("text/html", 200), map[string]int{}},
	} {
		if code := serveBy(c.r, c.next); code >= 400 && code != 404 {
			t.Fatalf("%s: %d", c.r.URL.Path, code)
		}
		ip, _ := clientAddr(c.r)
		if got := shared.counters(ip.String()); !maps.Equal(got, c.want) {
			t.Errorf("%s %v: want %v, got %v", c.r.URL.Path, c.r.Header, c.want, got)
		}
	}
	// The storm of 24.10 with a forged Dest: pages 3/1m — the fourth render is past it and bans, served
	// as it was counted after, and the fifth reaches no app.
	page := answer("text/html", 200)
	const ip = "198.51.100.20"
	for i := 1; i <= 4; i++ {
		if code := serveBy(request(ip, "/ru", "Sec-Fetch-Dest", "image"), page); code != 200 {
			t.Fatalf("render %d: %d", i, code)
		}
	}
	reached := false
	if code := serveBy(request(ip, "/ru", "Sec-Fetch-Dest", "image"), caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		reached = true
		return nil
	})); code != 403 || reached {
		t.Errorf("past the limit: want 403 before the app, got %d (app reached: %v)", code, reached)
	}
}

// A storm of forged subresources in parallel: the claims held against the limit let no more than it and
// one past it reach the app, and their pages ban the address (review of boks#207: counted only once
// answered, 50 parallel requests all rendered).
func TestAParallelStormOfForgedSubresourcesIsHeldToTheLimit(t *testing.T) {
	fixture(t)
	h, _ := provisioned(t, rules) // pages 3/1m
	const ip = "198.51.100.30"
	release := make(chan struct{})
	var reached atomic.Int32
	slow := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		reached.Add(1)
		<-release
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		return nil
	})
	var wg sync.WaitGroup
	codes := make(chan int, 50)
	for range 50 {
		wg.Go(func() {
			w := httptest.NewRecorder()
			if err := h.ServeHTTP(w, request(ip, "/ru", "Sec-Fetch-Dest", "image"), slow); err != nil {
				t.Error(err)
			}
			codes <- w.Code
		})
	}
	for deadline := time.Now().Add(5 * time.Second); len(codes)+int(reached.Load()) < 50; {
		if time.Now().After(deadline) {
			t.Fatalf("requests settled: %d refused, %d at the app", len(codes), reached.Load())
		}
		time.Sleep(time.Millisecond)
	}
	if n := reached.Load(); n != 4 {
		t.Errorf("want the limit and one past it at the app, got %d", n)
	}
	close(release)
	wg.Wait()
	if code := serve(t, h, request(ip, "/x.png", "Sec-Fetch-Dest", "image")); code != 403 {
		t.Errorf("after the storm's pages: want the address banned, got %d", code)
	}
}

// A sweep in the middle of a storm keeps the counters with claims held: the storm's second wave, past
// the window, finds the first still at the app and reaches it no further than the limit and one past it
// (review of boks#207 at 65ec1b2: after the sweep, 8 at the app with the limit 3).
func TestASweepInAStormKeepsItsClaims(t *testing.T) {
	c := fixture(t)
	h, _ := provisioned(t, rules) // pages 3/1m, the shortest window a minute
	const ip = "198.51.100.33"
	release := make(chan struct{})
	var reached atomic.Int32
	slow := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		reached.Add(1)
		<-release
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		return nil
	})
	var wg sync.WaitGroup
	var refused atomic.Int32
	wave := func(n int) {
		for range n {
			wg.Go(func() {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, request(ip, "/ru", "Sec-Fetch-Dest", "image"), slow)
				if w.Code == 403 {
					refused.Add(1)
				}
			})
		}
	}
	settled := func(n int32) {
		for deadline := time.Now().Add(5 * time.Second); refused.Load()+reached.Load() < n; {
			if time.Now().After(deadline) {
				t.Fatalf("requests did not settle: %d at the app, %d refused", reached.Load(), refused.Load())
			}
			time.Sleep(time.Millisecond)
		}
	}
	wave(10)
	settled(10)
	c.add(2 * time.Minute)
	serve(t, h, request("198.51.100.34", "/")) // another address's request sweeps
	wave(10)
	settled(20)
	if n := reached.Load(); n != 4 {
		t.Errorf("want the limit and one past it at the app through the sweep, got %d", n)
	}
	close(release)
	wg.Wait()
}

// A request cut off before its answer — no status, no type: the client gone or the upstream timed out —
// is counted as the page it asked for (review of boks#207: 20 of them reached the app uncounted).
func TestACutOffClaimCounts(t *testing.T) {
	fixture(t)
	h, _ := provisioned(t, rules)
	cut := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error { return context.Canceled })
	const ip = "198.51.100.31"
	for range 3 {
		h.ServeHTTP(httptest.NewRecorder(), request(ip, "/ru", "Sec-Fetch-Dest", "image"), cut)
	}
	if got := shared.counters(ip); got["pages"] != 3 {
		t.Errorf("want three pages counted, got %v", got)
	}
}

// A visitor's page loading its images by the hundred at once: past the limit in flight some are refused,
// none is counted, and the address is not banned.
func TestManyImagesAtOnceBanNoOne(t *testing.T) {
	fixture(t)
	h, _ := provisioned(t, rules)
	const ip = "198.51.100.32"
	release := make(chan struct{})
	var reached atomic.Int32
	slow := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		reached.Add(1)
		<-release
		w.Header().Set("Content-Type", "image/webp")
		w.WriteHeader(http.StatusOK)
		return nil
	})
	var wg sync.WaitGroup
	var refused atomic.Int32
	for range 100 {
		wg.Go(func() {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(ip, "/img/1.webp", "Sec-Fetch-Dest", "image"), slow)
			if w.Code == 403 {
				refused.Add(1)
			}
		})
	}
	for deadline := time.Now().Add(5 * time.Second); int(refused.Load()+reached.Load()) < 100; {
		if time.Now().After(deadline) {
			t.Fatal("requests did not settle")
		}
		time.Sleep(time.Millisecond)
	}
	close(release)
	wg.Wait()
	if got := shared.counters(ip); len(got) != 0 {
		t.Errorf("want nothing counted, got %v", got)
	}
	for i := range 3 {
		if code := serve(t, h, request(ip, "/en/encar/1")); code != 200 {
			t.Fatalf("page %d after the images: want it served, got %d", i, code)
		}
	}
}

// held are the claims a holds: name → count, the rules with none left out.
func (s *store) held(a string) map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]int{}
	if e := s.entries[netip.MustParseAddr(a)]; e != nil {
		for _, c := range e.counters {
			if c.pending > 0 {
				out[c.rule] = int(c.pending)
			}
		}
	}
	return out
}

// A download the client cut off makes Caddy panic with http.ErrAbortHandler: the claim is settled all
// the same, and the address's next images pass (review of boks#207 at e8c42fa: claims held for good).
func TestACutOffDownloadSettlesItsClaim(t *testing.T) {
	fixture(t)
	h, _ := provisioned(t, rules)
	const ip = "198.51.100.40"
	abort := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.Header().Set("Content-Type", "image/webp")
		w.WriteHeader(http.StatusOK)
		panic(http.ErrAbortHandler)
	})
	for i := range 6 {
		func() {
			defer func() {
				if p := recover(); p != http.ErrAbortHandler {
					t.Errorf("download %d: want it at the app and Caddy's abort through, got %v", i, p)
				}
			}()
			h.ServeHTTP(httptest.NewRecorder(), request(ip, "/img/1.webp", "Sec-Fetch-Dest", "image"), abort)
		}()
	}
	if got := shared.held(ip); len(got) != 0 {
		t.Errorf("want no claim held, got %v", got)
	}
	if got := shared.counters(ip); len(got) != 0 {
		t.Errorf("want nothing counted for a file cut off, got %v", got)
	}
	if code := serve(t, h, request(ip, "/img/2.webp", "Sec-Fetch-Dest", "image")); code != 200 {
		t.Errorf("the next image: %d", code)
	}
}

// An app Caddy cannot reach — restarting in a deploy, down after an OOM — rendered nothing: the images
// of pages reloaded meanwhile count for nothing and ban no one (review of boks#207 at e8c42fa: five
// images at 502 banned). reverse_proxy's transport says so to a closed port; with no upstream up, 503.
func TestAnAppUnreachableCountsNothing(t *testing.T) {
	fixture(t)
	h, _ := provisioned(t, rules)
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	t.Cleanup(cancel)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	ln.Close()
	// reverse_proxy's transport to a closed port, and the 502 reverse_proxy makes of its error.
	tr := &reverseproxy.HTTPTransport{}
	if err := tr.Provision(ctx); err != nil {
		t.Fatal(err)
	}
	_, dialErr := tr.RoundTrip(httptest.NewRequest(http.MethodGet, "http://"+closed+"/", nil))
	if !errors.As(dialErr, new(reverseproxy.DialError)) {
		t.Fatalf("want the transport's DialError, got %T %v", dialErr, dialErr)
	}
	proxy := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		return caddyhttp.Error(http.StatusBadGateway, dialErr)
	})
	const ip = "198.51.100.41"
	for range 10 {
		h.ServeHTTP(httptest.NewRecorder(), request(ip, "/img/1.webp", "Sec-Fetch-Dest", "image"), proxy)
	}
	down := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		return caddyhttp.Error(http.StatusServiceUnavailable, errors.New("no upstreams available"))
	})
	for range 10 {
		h.ServeHTTP(httptest.NewRecorder(), request(ip, "/img/1.webp", "Sec-Fetch-Dest", "image"), down)
	}
	if got := shared.counters(ip); len(got) != 0 {
		t.Errorf("want nothing counted, got %v", got)
	}
	if code := serve(t, h, request(ip, "/en/encar/1")); code != 200 {
		t.Errorf("a page after the app is back: %d", code)
	}
}

// An office behind one address with its pages at the limit still gets its images: claims are a budget
// of their own, apart from the count (review of boks#207 at e8c42fa).
func TestImagesPassAnAddressWithPagesAtTheLimit(t *testing.T) {
	fixture(t)
	h, _ := provisioned(t, rules) // pages 3/1m
	const ip = "198.51.100.42"
	for i := range 3 {
		if code := serve(t, h, request(ip, fmt.Sprintf("/en/encar/%d", i))); code != 200 {
			t.Fatalf("page %d: %d", i, code)
		}
	}
	release := make(chan struct{})
	var reached atomic.Int32
	slow := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		reached.Add(1)
		<-release
		w.Header().Set("Content-Type", "image/webp")
		w.WriteHeader(http.StatusOK)
		return nil
	})
	var wg sync.WaitGroup
	codes := make(chan int, 3)
	for range 3 {
		wg.Go(func() {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(ip, "/img/1.webp", "Sec-Fetch-Dest", "image"), slow)
			codes <- w.Code
		})
	}
	for deadline := time.Now().Add(5 * time.Second); reached.Load() < 3; {
		if time.Now().After(deadline) {
			t.Fatalf("images at the app: %d of 3, refused: %d", reached.Load(), len(codes))
		}
		time.Sleep(time.Millisecond)
	}
	close(release)
	wg.Wait()
	close(codes)
	for c := range codes {
		if c != 200 {
			t.Errorf("an image: %d", c)
		}
	}
}

// A reload with other rules: a rule kept as it was keeps its count, and so does one whose limit or
// window changed — judged by the new ones, as v1's one count was; one removed is dropped at the next
// sweep. A ban outlives any of it, rules
// gone included, and provisioning changes nothing of the shared state.
func TestAReloadWithOtherRules(t *testing.T) {
	c := fixture(t)
	before, _ := provisioned(t, `{"duration": "24h", "rules": [
		{"name": "kept", "limit": 10, "window": "10m"}, {"name": "changed", "limit": 10, "window": "10m"},
		{"name": "relimited", "limit": 10, "window": "10m"}, {"name": "gone", "limit": 10, "window": "10m"}]}`)
	for range 3 {
		serve(t, before, request("198.51.100.7", "/"))
	}
	banner, _ := provisioned(t, `{"duration": "24h", "rules": [{"name": "strict", "limit": 1, "window": "1m"}]}`)
	serve(t, banner, request("198.51.100.9", "/"))
	serve(t, banner, request("198.51.100.9", "/"))

	store, entries := shared, shared.len()
	after, _ := provisioned(t, `{"duration": "24h", "rules": [
		{"name": "kept", "limit": 10, "window": "10m"}, {"name": "changed", "limit": 10, "window": "5m"},
		{"name": "relimited", "limit": 20, "window": "10m"}, {"name": "new", "limit": 10, "window": "1m"}]}`)
	if shared != store || shared.len() != entries || shared.counters("198.51.100.7")["gone"] != 3 {
		t.Fatal("want provisioning to leave the shared state as it was")
	}
	serve(t, after, request("198.51.100.7", "/"))
	if got := shared.counters("198.51.100.7"); got["kept"] != 4 || got["changed"] != 4 || got["relimited"] != 4 || got["new"] != 1 || got["gone"] != 3 {
		t.Errorf("after the reload: %v", got)
	}
	c.add(time.Minute)
	serve(t, after, request("192.0.2.1", "/")) // the sweep
	if got := shared.counters("198.51.100.7"); got["gone"] != 0 || got["kept"] != 4 || len(got) != 3 {
		t.Errorf("want the removed rule's count swept, the rest kept: %v", got)
	}
	if code := serve(t, after, request("198.51.100.9", "/")); code != 403 {
		t.Errorf("want the ban kept though its rule is gone: %d", code)
	}
}

// A lowered limit holds the count an address already has to it at once, as v1 did across a reload:
// 200 requests under 300 a minute, then 100 a minute, and the next request bans.
func TestALoweredLimitBansOnTheCountAlreadyMade(t *testing.T) {
	fixture(t)
	before, _ := provisioned(t, `{"duration": "24h", "rules": [{"name": "default", "limit": 300, "window": "1m"}]}`)
	for range 200 {
		serve(t, before, request("198.51.100.7", "/"))
	}
	after, _ := provisioned(t, `{"duration": "24h", "rules": [{"name": "default", "limit": 100, "window": "1m"}]}`)
	if code := serve(t, after, request("198.51.100.7", "/")); code != 403 {
		t.Errorf("want the lowered limit to ban on the count already made, got %d", code)
	}
}

// A widened window keeps the count and the start an address already has, as v1 did across a reload:
// 300 in 30 s under 300 a minute, then 2 minutes, and the next request bans.
func TestAWidenedWindowKeepsTheCount(t *testing.T) {
	c := fixture(t)
	before, _ := provisioned(t, `{"duration": "24h", "rules": [{"name": "default", "limit": 300, "window": "1m"}]}`)
	for range 300 {
		serve(t, before, request("198.51.100.7", "/"))
	}
	c.add(30 * time.Second)
	after, _ := provisioned(t, `{"duration": "24h", "rules": [{"name": "default", "limit": 300, "window": "2m"}]}`)
	if code := serve(t, after, request("198.51.100.7", "/")); code != 403 {
		t.Errorf("want the widened window to ban on the count already made, got %d", code)
	}
}

// A sweep between a reload that widened a window and the address's next request judges the count by
// the new window: 300 at 30 s under 1m, widened to 2m at 50 s, a sweep at 2m from another address,
// and the 301st request of the first, 90 s into its window, bans.
func TestASweepAfterAWidenedWindowKeepsTheCount(t *testing.T) {
	c := fixture(t)
	before, _ := provisioned(t, `{"duration": "24h", "rules": [{"name": "default", "limit": 300, "window": "1m"}]}`)
	serve(t, before, request("192.0.2.1", "/")) // sweeps at 0
	c.add(30 * time.Second)
	for range 300 {
		serve(t, before, request("198.51.100.7", "/"))
	}
	c.add(20 * time.Second)
	after, _ := provisioned(t, `{"duration": "24h", "rules": [{"name": "default", "limit": 300, "window": "2m"}]}`)
	c.add(70 * time.Second)
	serve(t, after, request("192.0.2.2", "/")) // the sweep, at 2m
	if code := serve(t, after, request("198.51.100.7", "/")); code != 403 {
		t.Errorf("want the count kept through the sweep under the widened window, got %d", code)
	}
}

func TestAPolicyOfFormat6RunsAsTheRuleDefault(t *testing.T) {
	fixture(t)
	h, _ := provisioned(t, `{"limit": 2, "window": "1m", "duration": "1h"}`)
	serve(t, h, request("198.51.100.7", "/api/x", "Sec-Fetch-Dest", "image")) // left out, as by class all
	serve(t, h, request("198.51.100.7", "/api/x"))
	if got := shared.counters("198.51.100.7"); !maps.Equal(got, map[string]int{"default": 1}) {
		t.Errorf("want one rule, default, of class all: %v", got)
	}
}

// A rule's window starts again when it passed, whether or not a sweep came between: an address's
// window ends between two sweeps another address's requests ran.
func TestTheWindowStartsAgainBetweenSweeps(t *testing.T) {
	c := fixture(t)
	h, _ := provisioned(t, policy)
	serve(t, h, request("198.51.100.1", "/")) // sweeps at 0
	c.add(30 * time.Second)
	for range 300 {
		serve(t, h, request("198.51.100.2", "/"))
	}
	c.add(30 * time.Second)
	serve(t, h, request("198.51.100.1", "/")) // sweeps at 1m: the second's window, from 30s, holds
	c.add(45 * time.Second)                   // 1m45s: the second's window passed, no sweep due until 2m
	if code := serve(t, h, request("198.51.100.2", "/")); code != 200 {
		t.Fatalf("want the window started again, got %d", code)
	}
	if got := shared.counters("198.51.100.2")["default"]; got != 1 {
		t.Errorf("want the count started again at 1, got %d", got)
	}
}

// A rule of a class and paths counts what both select: its paths within its class, the path judged
// cleaned, a subresource of its paths too.
func TestARuleOfAClassAndPaths(t *testing.T) {
	fixture(t)
	h, _ := provisioned(t, `{"duration": "24h", "rules": [
		{"name": "page-pics", "limit": 100, "window": "1m", "class": "page", "paths": ["^/pics/"]},
		{"name": "api-pics", "limit": 100, "window": "1m", "class": "api", "paths": ["^/api/pics/"]}]}`)
	post := request("198.51.100.2", "/pics/a")
	post.Method = http.MethodPost
	for _, c := range []struct {
		r    *http.Request
		want map[string]int
	}{
		{request("198.51.100.1", "/pics/a", "Sec-Fetch-Dest", "image"), map[string]int{"page-pics": 1}},
		{post, map[string]int{}},
		{request("198.51.100.3", "/else/../pics/a"), map[string]int{"page-pics": 1}},
		{request("198.51.100.4", "/else/a"), map[string]int{}},
		{request("198.51.100.5", "/api/pics/a", "Sec-Fetch-Dest", "image"), map[string]int{"api-pics": 1}},
		{request("198.51.100.6", "/api/other"), map[string]int{}},
		{request("198.51.100.7", "/pics/a", "Next-Router-Prefetch", "1"), map[string]int{}},
	} {
		serve(t, h, c.r)
		ip, _ := clientAddr(c.r)
		if got := shared.counters(ip.String()); !maps.Equal(got, c.want) {
			t.Errorf("%s %s %v: want %v, got %v", c.r.Method, c.r.URL.Path, c.r.Header, c.want, got)
		}
	}
}

// A denied address gets 403 before anything else is asked of its request: an exempt range, a private
// one, Next.js's files and the heuristics give way, and nothing is counted. The journal has one line
// for the address in each duration, however many requests it sends; another address of the range has
// a line of its own.
func TestADeniedAddressIsRefusedFirst(t *testing.T) {
	c := fixture(t)
	h, logs := provisioned(t, `{"limit": 100, "window": "1m", "duration": "1h", "heuristics": {"mode": "ban", "cluster": {"limit": 1, "window": "1m", "min_addresses": 2}},
		"exempt_ranges": ["89.167.100.0/24"], "deny_ranges": ["89.167.100.21/32", "10.9.0.0/16", "2001:db8::/32"]}`)
	for _, r := range []*http.Request{
		request("89.167.100.21", "/api/encar/inspection/1", "User-Agent", "n8n"),
		request("89.167.100.21", "/_next/static/chunks/main.js"),
		request("89.167.100.21", "/x.css", "Sec-Fetch-Dest", "style"),
		request("89.167.100.21", "/api/encar/nav", "Sec-Fetch-Mode", "cors"),
		request("10.9.1.1", "/"),
		request("2001:db8::7", "/"),
		request("::ffff:89.167.100.21", "/"),
	} {
		if code := serve(t, h, r); code != 403 {
			t.Errorf("%s %s: want 403, got %d", r.Context().Value(caddyhttp.VarsCtxKey), r.URL.Path, code)
		}
	}
	if code := serve(t, h, request("89.167.100.22", "/")); code != 200 {
		t.Errorf("an address beside the denied one: %d", code)
	}
	if n := shared.len(); n != 0 {
		t.Errorf("want a denied request counted by no rule, %d addresses tracked", n)
	}
	if n, forged := len(shared.prints), logs.FilterMessage("forged request").Len(); n != 0 || forged != 0 {
		t.Errorf("want a denied forged request kept from the heuristics: %d fingerprints, %d lines", n, forged)
	}
	lines := func() map[string]int {
		out := map[string]int{}
		for _, e := range logs.FilterMessage("address denied").All() {
			out[e.ContextMap()["ip"].(string)]++
		}
		return out
	}
	if got, want := lines(), map[string]int{"89.167.100.21": 1, "10.9.1.1": 1, "2001:db8::7": 1}; !maps.Equal(got, want) {
		t.Errorf("want a line per address: %v", got)
	}
	e := logs.FilterMessage("address denied").All()[0]
	if m := e.ContextMap(); m["range"] != "89.167.100.21/32" || m["host"] != "cars.dbauto.kr" || m["user_agent"] != "n8n" {
		t.Errorf("want the range, the host and the user agent in the line: %v", m)
	}
	c.add(59 * time.Minute)
	serve(t, h, request("89.167.100.21", "/"))
	if n := lines()["89.167.100.21"]; n != 1 {
		t.Errorf("within the duration: want no second line, %d", n)
	}
	c.add(time.Minute)
	if code := serve(t, h, request("89.167.100.21", "/")); code != 403 || lines()["89.167.100.21"] != 2 {
		t.Errorf("after the duration: want 403 and a second line, got %d, %d lines", code, lines()["89.167.100.21"])
	}
}

// The denied address is the client Caddy decided past the trusted proxies, as the ban's: a trusted
// proxy or Docker's bridge in front of the client is not denied for it, and without the variable the
// connection's address is judged.
func TestDenyJudgesTheClientAddress(t *testing.T) {
	fixture(t)
	h, _ := provisioned(t, `{"limit": 100, "window": "1m", "duration": "1h", "deny_ranges": ["172.18.0.0/16", "198.51.100.8/32"]}`)
	if code := serve(t, h, request("198.51.100.7", "/")); code != 200 {
		t.Errorf("a client behind a denied connection: %d", code)
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "198.51.100.8:5555"
	if code := serve(t, h, r); code != 403 {
		t.Errorf("want the connection's address without the variable: %d", code)
	}
}

// The lines of denied addresses are tracked up to max_tracked: past it, a new address is refused
// without a line, and the lines expire after the duration to make room.
func TestDenyLinesAreBounded(t *testing.T) {
	c := fixture(t)
	h, logs := provisioned(t, `{"limit": 100, "window": "1m", "duration": "1h", "max_tracked": 2, "deny_ranges": ["198.51.100.0/24"]}`)
	for _, ip := range []string{"198.51.100.1", "198.51.100.2", "198.51.100.3"} {
		if code := serve(t, h, request(ip, "/")); code != 403 {
			t.Errorf("%s: %d", ip, code)
		}
	}
	if n := logs.FilterMessage("address denied").Len(); n != 2 {
		t.Errorf("want 2 lines at the bound, got %d", n)
	}
	c.add(time.Hour)
	serve(t, h, request("198.51.100.3", "/"))
	if n := logs.FilterMessage("address denied").Len(); n != 3 {
		t.Errorf("want room made after the duration, got %d lines", n)
	}
}

// A deny range that is not a CIDR range stops the config.
func TestDenyRangesMustParse(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	h := Handler{DenyRanges: []string{"89.167.100.21"}}
	if err := h.Provision(ctx); err == nil || !strings.Contains(err.Error(), "deny_ranges") {
		t.Errorf("want refused naming deny_ranges: %v", err)
	}
}
