package gate

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
)

// jpSig is the scraper's signature on Japan's addresses alone (#140, owner 01.11: Japan and the other
// factors together ban).
var jpSig = Signature{Name: "node-chrome-jp", Mode: "enforce", Ranges: "jp", Headers: scraperSig.Headers}

// A signature with ranges matches only a client in its set: the scraper's headers from Japan are
// refused and banned, the same headers from elsewhere pass to the rest of the gate, and a browser from
// Japan is no signature's at all. IPv6 the same way.
func TestSignatureRanges(t *testing.T) {
	cases := []struct {
		name, ua, ae, ip string
		want             int
		reason           string
	}{
		{"the scraper from Japan", stormUA, scraperAE, "126.10.20.30", 403, "signature"},
		{"the scraper from Japan over IPv6", stormUA, scraperAE, "2400:4050:1::7", 403, "signature"},
		{"the scraper's headers from elsewhere", stormUA, scraperAE, "", 200, "token"},
		{"the scraper's headers next to the set", stormUA, scraperAE, "127.0.0.9", 200, "token"},
		{"Chrome from Japan", chromeUA, "gzip, deflate, br, zstd", "126.10.20.31", 200, "token"},
	}
	for _, c := range cases {
		now := time.Now()
		h := &Handler{Signatures: []Signature{jpSig}, SignatureBan: caddyDay, bans: newBanStore(),
			RangeSets: map[string][]string{"jp": {"126.0.0.0/8", "2400:4050::/32", "1.0.16.0/20"}}}
		h = enforcing(t, h, now)
		r, extra := withLog(browserClient(c.ua, c.ip).request(h, "GET", "/api/auctions/heydealer/cars"))
		r.Header.Set("Accept-Encoding", c.ae)
		w := serve(t, h, r)
		if w.Code != c.want || fields(extra)["gate_reason"] != c.reason {
			t.Errorf("%s: %d %v, want %d %s", c.name, w.Code, fields(extra), c.want, c.reason)
		}
		// Banned: the same client with a browser's headers next is refused by the ban, not let by.
		if c.want == 403 {
			r, extra := withLog(browserClient(c.ua, c.ip).request(h, "GET", "/api/auctions/heydealer/cars"))
			r.Header.Set("Accept-Encoding", "gzip, deflate, br, zstd")
			if w := serve(t, h, r); w.Code != 403 || fields(extra)["gate_reason"] != "signature_ban" {
				t.Errorf("%s, then with a browser's headers: %d %v, want 403 signature_ban", c.name, w.Code, fields(extra))
			}
		}
	}
}

// A signature naming a set the group has not, an empty set, and a set's entry that is no address or
// holds every one are refused at the provision: Caddy keeps the config it runs.
func TestSignatureRangesRefused(t *testing.T) {
	for _, c := range []struct {
		sets map[string][]string
		want string
	}{
		{nil, `the group has no range set "jp"`},
		{map[string][]string{"kr": {"1.0.0.0/8"}}, `the group has no range set "jp"`},
		{map[string][]string{"jp": {}}, `the group has no range set "jp"`},
		{map[string][]string{"jp": {"japan"}}, `range_sets.jp: "japan" is neither an address nor a CIDR range`},
		{map[string][]string{"jp": {"0.0.0.0/0"}}, `range_sets.jp: "0.0.0.0/0" holds every address`},
	} {
		h := &Handler{Name: "site", Mode: "enforce", Secrets: []string{secret}, Signatures: []Signature{jpSig}, RangeSets: c.sets}
		if err := h.Provision(ctxForTest(t)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: want %q, got %v", c.sets, c.want, err)
		}
	}
}

// Through Caddy, the group as boks writes it (internal/config, withRangeSets): Caddy's strict decoder
// takes range_sets and ranges, and the signature refuses the scraper's headers from an address in the
// set only. An image without the fields refuses the same config at the reload, by the same decoder.
func TestSignatureRangesThroughCaddy(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer upstream.Close()
	for _, c := range []struct {
		set  string
		want int
	}{{"127.0.0.0/8", 403}, {"126.0.0.0/8", 200}} {
		port := freePort(t)
		cfg := fmt.Sprintf(`{"admin":{"disabled":true},"apps":{"http":{"servers":{"s":{"listen":["127.0.0.1:%d"],"routes":[
 {"handle":[{"handler":"boks_gate","name":"site","mode":"enforce","secrets":[%q],"range_sets":{"jp":[%q]},
   "signatures":[{"name":"node-chrome-jp","mode":"enforce","ranges":"jp","headers":[{"name":"accept-encoding","pattern":"^br, gzip, deflate$"}]}]}]},
 {"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":%q}]}]}]}}}}}`,
			port, secret, c.set, strings.TrimPrefix(upstream.URL, "http://"))
		if err := caddy.Load([]byte(cfg), true); err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d/", port), nil)
		req.Header.Set("Accept-Encoding", "br, gzip, deflate")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != c.want {
			t.Errorf("set %s: %d, want %d", c.set, resp.StatusCode, c.want)
		}
	}
	if err := caddy.Stop(); err != nil {
		t.Fatal(err)
	}
}

// A token issued to an address of a token pool passes from every other address of the same pool: Meta's in-app
// browser takes the page's token at 57.141.20.34 and calls the API from 57.141.20.42 (todo#419). Every ordered
// pair of the addresses below is asked, the token's and the request's each also written IPv4-mapped: a token
// passes from the address it was issued to, as written, or from any address of its pool — never across pools,
// never between a pool and an address of none. The verdict comes from the lists of addresses, not the ranges.
func TestTokenPool(t *testing.T) {
	pools := map[string]struct{ ranges, addrs []string }{
		"meta": {
			[]string{"57.141.16.0/21", "157.240.0.0/16", "2a03:2880::/32"},
			[]string{"57.141.20.34", "57.141.20.42", "157.240.9.9", "2a03:2880:10ff:1::1", "2a03:2880:20ff:2::7"},
		},
		"other": {[]string{"192.0.2.0/24"}, []string{"192.0.2.7", "192.0.2.9"}},
	}
	// Of no pool: a visitor, Meta's next address past its range, another network, an IPv6 one.
	none := []string{visitor, "57.141.24.1", "198.51.100.1", "2001:db8::1"}
	h := &Handler{RangeSets: map[string][]string{}}
	poolOf := map[string]string{}
	addrs := slices.Clone(none)
	for name, p := range pools {
		h.RangeSets[name] = p.ranges
		h.TokenPools = append(h.TokenPools, name)
		for _, a := range p.addrs {
			poolOf[a] = name
		}
		addrs = append(addrs, p.addrs...)
	}
	h = enforcing(t, h, time.Now())
	forms := func(a string) []string {
		if netip.MustParseAddr(a).Is4() {
			return []string{a, "::ffff:" + a}
		}
		return []string{a}
	}
	for _, signed := range addrs {
		for _, from := range addrs {
			pooled := poolOf[signed] != "" && poolOf[signed] == poolOf[from]
			for _, s := range forms(signed) {
				for _, f := range forms(from) {
					// The request's address is as Caddy decided it, unmapped (clientIP).
					want, reason := 403, "ip_mismatch"
					if s == from || pooled {
						want, reason = 200, "token"
					}
					r, extra := withLog(request(http.MethodGet, "/api/encar/catalog", f))
					r.AddCookie(&http.Cookie{Name: cookieName, Value: h.sign(fp, s)})
					if w := serve(t, h, r); w.Code != want || fields(extra)["gate_reason"] != reason {
						t.Errorf("token of %s from %s: %d %v, want %d %s", s, f, w.Code, fields(extra), want, reason)
					}
				}
			}
		}
	}
}

// A pool waives the address alone: from its neighbour a token past its lifetime is refused as any visitor's —
// googleGrace is Googlebot's, not a pool's — and so is one with another fingerprint, or a POST without one
// (#183). A refused request renews nothing.
func TestTokenPoolWaivesTheAddressAlone(t *testing.T) {
	now := time.Now()
	h := enforcing(t, &Handler{SiteGate: "off", TokenTTL: caddy.Duration(45 * time.Minute),
		RangeSets: map[string][]string{"meta": {"57.141.16.0/21"}}, TokenPools: []string{"meta"}}, now)
	cases := []struct {
		name, method, fp string
		age              time.Duration
		status           int
		reason           string
	}{
		{"in time, its fingerprint", http.MethodPost, fp, time.Minute, 200, "token"},
		{"at the lifetime's end", http.MethodGet, fp, 45 * time.Minute, 200, "token"},
		{"a millisecond past it", http.MethodGet, fp, 45*time.Minute + time.Millisecond, 401, "expired"},
		{"an hour old", http.MethodGet, fp, time.Hour, 401, "expired"},
		{"another fingerprint, POST", http.MethodPost, strings.Repeat("b", 64), 30 * time.Minute, 403, "fp_mismatch"},
		{"another fingerprint, GET", http.MethodGet, strings.Repeat("b", 64), 30 * time.Minute, 403, "fp_mismatch"},
		{"no fingerprint, POST", http.MethodPost, "", 30 * time.Minute, 403, "no_fp_header"},
	}
	for _, c := range cases {
		r, extra := withLog(request(c.method, "/api/encar/catalog", "57.141.20.42"))
		r.AddCookie(&http.Cookie{Name: cookieName, Value: issuedAgo(h, now, c.age, fp, "57.141.20.34")})
		if c.fp != "" {
			r.Header.Set(fpHeader, c.fp)
		}
		w := serve(t, h, r)
		if w.Code != c.status || fields(extra)["gate_reason"] != c.reason {
			t.Errorf("%s: %d %v, want %d %s", c.name, w.Code, fields(extra), c.status, c.reason)
		}
		if got := tokenCookies(w); c.status != 200 && len(got) > 0 {
			t.Errorf("%s: refused, yet renewed: %v", c.name, got)
		}
	}
}

// A token past half its lifetime is renewed for whoever it passes from — its address, its pool, Googlebot's
// addresses — and for no one else (#185). The renewed token is the old one with a new time: its fingerprint, and
// its address, not the neighbour's, so it passes from exactly the addresses the old one did. The address of both
// pools shows why: renewed for that one, a token of the first pool would pass from the second. On an exempt path,
// which lets every request through, the renewal still asks the same rule: a stranger's visit there renews nothing.
func TestTokenRenewedWhereItPasses(t *testing.T) {
	const both = "192.0.2.7"
	pools := map[string][]string{
		"meta":   {"57.141.20.34", "57.141.20.42", "2a03:2880:10ff:1::1", both},
		"other":  {both, "203.0.113.70"},
		"google": {"66.249.77.193", "66.249.77.192", "2001:4860:4801:10::1"},
	}
	addrs := []string{"198.51.100.9", "57.141.24.1", "142.250.32.5", "142.250.32.6", "2001:db8::1"}
	for _, p := range pools {
		addrs = append(addrs, p...)
	}
	slices.Sort(addrs)
	addrs = slices.Compact(addrs)
	now := time.Now()
	for _, pooled := range []bool{true, false} {
		h := &Handler{SiteGate: "off", SkipFP: []string{"/api/"}, TokenTTL: caddy.Duration(12 * time.Hour), Exempt: []Exempt{{Prefix: "/api/open"}}}
		if pooled {
			h.RangeSets = map[string][]string{"meta": {"57.141.16.0/21", "2a03:2880::/32", both}, "other": {both, "203.0.113.70"}}
			h.TokenPools = []string{"meta", "other"}
		}
		h = enforcing(t, h, now)
		shares := func(a, b string) bool {
			for name, p := range pools {
				if (pooled || name == "google") && slices.Contains(p, a) && slices.Contains(p, b) {
					return true
				}
			}
			return a == b
		}
		ask := func(path, tok, from string) (int, []string) {
			r := request(http.MethodGet, path, from)
			r.AddCookie(&http.Cookie{Name: cookieName, Value: tok})
			w := serve(t, h, r)
			return w.Code, tokenCookies(w)
		}
		for _, signed := range addrs {
			for _, from := range addrs {
				for _, age := range []time.Duration{time.Hour, 7 * time.Hour, 13 * time.Hour} {
					want := 403
					switch {
					case age > 12*time.Hour && !(slices.Contains(pools["google"], signed) && slices.Contains(pools["google"], from)):
						want = 401
					case shares(signed, from):
						want = 200
					}
					// Googlebot's late token (googleGrace) passes, but is past renewing.
					renew := want == 200 && age == 7*time.Hour
					old := issuedAgo(h, now, age, fp, signed)
					if code, got := ask("/api/open", old, from); code != 200 || (len(got) == 1) != renew {
						t.Errorf("pools %v, exempt path, token of %s from %s, %s old: %d %v, want 200, renewed %v", pooled, signed, from, age, code, got, renew)
					}
					code, got := ask("/api/encar/catalog", old, from)
					if code != want || (len(got) == 1) != renew || len(got) > 1 {
						t.Errorf("pools %v, token of %s from %s, %s old: %d %v, want %d, renewed %v", pooled, signed, from, age, code, got, want, renew)
						continue
					}
					if !renew {
						continue
					}
					tok := valueOf(got[0])
					if pl, reason := h.verify(tok, now); reason != "" || pl.fp != fp || pl.iat != float64(now.UnixMilli()) {
						t.Errorf("pools %v, token of %s from %s renewed: %+v %q", pooled, signed, from, pl, reason)
					}
					for _, a := range addrs {
						if code, _ := ask("/api/encar/catalog", tok, a); (code == 200) != shares(signed, a) {
							t.Errorf("pools %v, token of %s renewed from %s: %d from %s, want as the old one", pooled, signed, from, code, a)
						}
					}
				}
			}
		}
	}
}

// Meta's in-app browser on a page left open (#185): the token issued to one address, the API called from the
// next every ten minutes, the cookie kept as the browser keeps it. Past token_ttl the API still answers.
func TestTokenPoolOutlivesTheLifetime(t *testing.T) {
	start := time.Now()
	h := enforcing(t, &Handler{SiteGate: "off", SkipFP: []string{"/api/"}, TokenTTL: caddy.Duration(45 * time.Minute),
		RangeSets: map[string][]string{"meta": {"57.141.16.0/21"}}, TokenPools: []string{"meta"}}, start)
	page := tokenCookies(serve(t, h, request(http.MethodGet, "/cars", "57.141.20.34")))
	if len(page) != 1 {
		t.Fatalf("the page: %v, want a token", page)
	}
	tok := valueOf(page[0])
	for at := 10 * time.Minute; at <= 3*time.Hour; at += 10 * time.Minute {
		h.now = func() time.Time { return start.Add(at) }
		r := request(http.MethodGet, "/api/encar/catalog", "57.141.20.42")
		r.AddCookie(&http.Cookie{Name: cookieName, Value: tok})
		w := serve(t, h, r)
		if w.Code != 200 {
			t.Fatalf("%s after the page: %d %s", at, w.Code, w.Body.String())
		}
		if got := tokenCookies(w); len(got) == 1 {
			tok = valueOf(got[0])
		}
	}
}

// Without token_pools two addresses of Meta's are two visitors, as before the pool — though a set holds both.
func TestNoTokenPoolKeepsAddressBinding(t *testing.T) {
	h := enforcing(t, &Handler{RangeSets: map[string][]string{"meta": {"57.141.16.0/21"}}}, time.Now())
	r, extra := withLog(request(http.MethodGet, "/api/encar/catalog", "57.141.20.42"))
	r.AddCookie(&http.Cookie{Name: cookieName, Value: h.sign(fp, "57.141.20.34")})
	if w := serve(t, h, r); w.Code != 403 || fields(extra)["gate_reason"] != "ip_mismatch" {
		t.Errorf("%d %v", w.Code, fields(extra))
	}
}

// A token pool naming no set, or an empty one, is refused at Provision, not left to pool no one.
func TestTokenPoolNeedsASet(t *testing.T) {
	for name, h := range map[string]*Handler{
		"no set":    {TokenPools: []string{"meta"}},
		"wrong set": {RangeSets: map[string][]string{"other": {"203.0.113.0/24"}}, TokenPools: []string{"meta"}},
		"empty set": {RangeSets: map[string][]string{"meta": {}}, TokenPools: []string{"meta"}},
	} {
		h.Name, h.Mode, h.Secrets = "site", "enforce", []string{secret}
		if err := h.Provision(ctxForTest(t)); err == nil || !strings.Contains(err.Error(), "token_pools") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
