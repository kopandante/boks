package ban

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// unbanOf asks the admin route to lift the bans of addr, as `boks proxy unban` does: the status and the
// answer, or the error the admin endpoint turns into one.
func unbanOf(t *testing.T, method, addr string) (unbanned, error) {
	t.Helper()
	r := httptest.NewRequest(method, "http://127.0.0.1:2019"+unbanPath, strings.NewReader(url.Values{"addr": {addr}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	m, err := caddy.GetModule("admin.api.boks_ban")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.New().(caddy.AdminRouter).Routes()[0].Handler.ServeHTTP(w, r); err != nil {
		return unbanned{}, err
	}
	var u unbanned
	if err := json.Unmarshal(w.Body.Bytes(), &u); err != nil {
		t.Fatalf("%v: %s", err, w.Body.String())
	}
	return u, nil
}

// The route lifts the ban of one address — a trap's or a rule's — says which with the end it had, and
// the address's next request passes; a rule's counts go with its ban, so the address starts a fresh
// window rather than ban again at once. Asked again, it lifts nothing and says so — no error.
func TestUnbanLiftsTheBanOfOneAddress(t *testing.T) {
	c := fixture(t)
	h, _ := provisioned(t, `{"duration": "1h", "rules": [{"name": "all", "limit": 2, "window": "1m"},
		{"name": "trap", "window": "1m", "trap": true, "paths": ["^/\\.env$"]}]}`)
	const trapped, counted, other = "198.51.100.7", "198.51.100.8", "198.51.100.9"
	serve(t, h, request(trapped, "/.env"))
	for _, a := range []string{counted, other} {
		for range 3 {
			serve(t, h, request(a, "/"))
		}
	}
	for _, a := range []string{trapped, counted, other} {
		if serve(t, h, request(a, "/")) != http.StatusForbidden {
			t.Fatalf("want %s banned before the unban", a)
		}
	}
	until := c.now().Add(time.Hour)
	if u, err := unbanOf(t, http.MethodPost, trapped); err != nil || !u.Trap || u.Rule || u.Addr != trapped || !u.TrapUntil.Equal(until) {
		t.Errorf("want the trap's ban lifted with its end: %+v %v", u, err)
	}
	if u, err := unbanOf(t, http.MethodPost, counted); err != nil || !u.Rule || u.Trap || !u.RuleUntil.Equal(until) {
		t.Errorf("want the rule's ban lifted with its end: %+v %v", u, err)
	}
	for _, a := range []string{trapped, counted} {
		if serve(t, h, request(a, "/")) != http.StatusOK || serve(t, h, request(a, "/")) != http.StatusOK {
			t.Errorf("want %s to pass, in a fresh window", a)
		}
	}
	if serve(t, h, request(other, "/")) != http.StatusForbidden {
		t.Error("want the other address still banned")
	}
	if u, err := unbanOf(t, http.MethodPost, trapped); err != nil || u.Rule || u.Trap {
		t.Errorf("want nothing lifted a second time, and no error: %+v %v", u, err)
	}
	if u, err := unbanOf(t, http.MethodPost, "203.0.113.9"); err != nil || u.Rule || u.Trap {
		t.Errorf("want an address never banned answered with nothing lifted: %+v %v", u, err)
	}
}

// A rule's ban and a trap's of one address are both lifted, both said.
func TestUnbanLiftsBothBans(t *testing.T) {
	c := fixture(t)
	a := netip.MustParseAddr("198.51.100.7")
	shared.mu.Lock()
	shared.entries[a] = &entry{banned: c.now().Add(time.Hour), counters: []counter{{rule: "all", count: 3}}}
	shared.trapped[a] = c.now().Add(2 * time.Hour)
	shared.mu.Unlock()
	if u, err := unbanOf(t, http.MethodPost, a.String()); err != nil || !u.Rule || !u.Trap || !u.TrapUntil.Equal(c.now().Add(2*time.Hour)) {
		t.Errorf("want both lifted: %+v %v", u, err)
	}
	if got := shared.counters(a.String()); len(got) != 0 {
		t.Errorf("want the rule's counts gone with its ban: %v", got)
	}
}

// An IPv4 address mapped into IPv6 is the address the ban handler keys: unbanned as itself.
func TestUnbanTakesAMappedAddressAsIPv4(t *testing.T) {
	fixture(t)
	h, _ := provisioned(t, `{"duration": "1h", "rules": [{"name": "trap", "window": "1m", "trap": true, "paths": ["^/\\.env$"]}]}`)
	serve(t, h, request("198.51.100.7", "/.env"))
	if u, err := unbanOf(t, http.MethodPost, "::ffff:198.51.100.7"); err != nil || !u.Trap || u.Addr != "198.51.100.7" {
		t.Errorf("want the trap's ban of 198.51.100.7 lifted: %+v %v", u, err)
	}
}

// One IP address alone: a range, a name, a zone or nothing is refused with 400, and a method other than
// POST with 405; nothing is lifted.
func TestUnbanRefusesWhatIsNotOneAddress(t *testing.T) {
	fixture(t)
	h, _ := provisioned(t, `{"duration": "1h", "rules": [{"name": "trap", "window": "1m", "trap": true, "paths": ["^/\\.env$"]}]}`)
	serve(t, h, request("198.51.100.7", "/.env"))
	for _, c := range []struct {
		method, addr string
		status       int
	}{
		{http.MethodPost, "", 400},
		{http.MethodPost, "198.51.100.0/24", 400},
		{http.MethodPost, "scanner.example.com", 400},
		{http.MethodPost, "fe80::1%eth0", 400},
		{http.MethodGet, "198.51.100.7", 405},
	} {
		_, err := unbanOf(t, c.method, c.addr)
		var api caddy.APIError
		if !errors.As(err, &api) || api.HTTPStatus != c.status {
			t.Errorf("%s %q: want %d, got %v", c.method, c.addr, c.status, err)
		}
	}
	if serve(t, h, request("198.51.100.7", "/")) != http.StatusForbidden {
		t.Error("a refused unban lifted the ban")
	}
}

// A fingerprint's ban is its cluster's, of any address, and an unban that lifts an address's ban leaves it.
func TestUnbanLeavesAFingerprintsBan(t *testing.T) {
	fixture(t)
	shared.mu.Lock()
	shared.prints["fp"] = &print{banned: shared.now().Add(time.Hour), reached: true}
	shared.trapped[netip.MustParseAddr("198.51.100.7")] = shared.now().Add(time.Hour)
	shared.mu.Unlock()
	if u, err := unbanOf(t, http.MethodPost, "198.51.100.7"); err != nil || !u.Trap {
		t.Fatalf("want the address's ban lifted: %+v %v", u, err)
	}
	shared.mu.Lock()
	defer shared.mu.Unlock()
	if p := shared.prints["fp"]; p == nil || !shared.now().Before(p.banned) {
		t.Error("want the fingerprint's ban kept")
	}
}

// Caddy loads every admin.api module with its admin endpoint: the route is there with no config.
func TestTheUnbanRouteIsAnAdminModule(t *testing.T) {
	m, err := caddy.GetModule("admin.api.boks_ban")
	if err != nil {
		t.Fatal(err)
	}
	r, ok := m.New().(caddy.AdminRouter)
	if !ok || len(r.Routes()) != 1 || r.Routes()[0].Pattern != unbanPath {
		t.Errorf("want one route %s: %v", unbanPath, r)
	}
}

// A ban past its end that the sweep has not reached yet is no ban: the unban says nothing was lifted.
func TestUnbanSaysAnEndedBanIsNone(t *testing.T) {
	c := fixture(t)
	a := netip.MustParseAddr("198.51.100.7")
	shared.mu.Lock()
	shared.entries[a] = &entry{banned: c.now().Add(-time.Minute)}
	shared.trapped[a] = c.now().Add(-time.Minute)
	shared.mu.Unlock()
	if u, err := unbanOf(t, http.MethodPost, a.String()); err != nil || u.Rule || u.Trap || !u.RuleUntil.IsZero() || !u.TrapUntil.IsZero() {
		t.Errorf("want nothing lifted: %+v %v", u, err)
	}
}

// A rule's ban of an address that then takes a trap's bait goes into the trap's ban, with the later end
// of the two — here the rule's, from before a reload that shortened the duration: the unban lifts it as
// the trap's, with that end, and the address passes.
func TestUnbanLiftsARulesBanATrapTookIn(t *testing.T) {
	c := fixture(t)
	rules := `"rules": [{"name": "all", "limit": 2, "window": "1m"}, {"name": "trap", "window": "1m", "trap": true, "paths": ["^/\\.env$"]}]`
	h, _ := provisioned(t, `{"duration": "24h", `+rules+`}`)
	for range 3 {
		serve(t, h, request("198.51.100.7", "/"))
	}
	h, _ = provisioned(t, `{"duration": "1h", `+rules+`}`)
	serve(t, h, request("198.51.100.7", "/.env"))
	if u, err := unbanOf(t, http.MethodPost, "198.51.100.7"); err != nil || !u.Trap || u.Rule || !u.TrapUntil.Equal(c.now().Add(24*time.Hour)) {
		t.Errorf("want one ban lifted, the trap's with the rule's end: %+v %v", u, err)
	}
	if serve(t, h, request("198.51.100.7", "/")) != http.StatusOK {
		t.Error("want the address to pass")
	}
}

// Each lift is a warning in the proxy's journal, with the address and what was lifted; nothing lifted,
// no line.
func TestUnbanSaysTheLiftInTheJournal(t *testing.T) {
	c := fixture(t)
	core, logs := observer.New(zap.InfoLevel)
	was := unbanLog
	unbanLog = func() *zap.Logger { return zap.New(core) }
	t.Cleanup(func() { unbanLog = was })
	shared.mu.Lock()
	shared.trapped[netip.MustParseAddr("198.51.100.7")] = c.now().Add(time.Hour)
	shared.entries[netip.MustParseAddr("198.51.100.8")] = &entry{banned: c.now().Add(time.Hour)}
	shared.mu.Unlock()
	unbanOf(t, http.MethodPost, "198.51.100.7")
	unbanOf(t, http.MethodPost, "198.51.100.7")
	unbanOf(t, http.MethodPost, "198.51.100.8")
	got := logs.FilterMessage("address unbanned").FilterLevelExact(zap.WarnLevel).All()
	if len(got) != 2 || got[1].ContextMap()["ip"] != "198.51.100.8" || got[1].ContextMap()["rule"] != true || got[1].ContextMap()["trap"] != false || got[1].ContextMap()["trap_until"] != nil || got[0].ContextMap()["rule_until"] != nil || got[0].ContextMap()["trap_until"] == nil || got[0].ContextMap()["ip"] != "198.51.100.7" || got[0].ContextMap()["trap"] != true || got[0].ContextMap()["rule"] != false {
		t.Errorf("want one warning of the trap's lift: %v", logs.All())
	}
}

// Two addr fields are two addresses: refused, the first not lifted.
func TestUnbanRefusesTwoAddresses(t *testing.T) {
	c := fixture(t)
	shared.mu.Lock()
	shared.trapped[netip.MustParseAddr("198.51.100.7")] = c.now().Add(time.Hour)
	shared.mu.Unlock()
	r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:2019"+unbanPath, strings.NewReader("addr=198.51.100.7&addr=198.51.100.8"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var api caddy.APIError
	if err := unbanHandler(httptest.NewRecorder(), r); !errors.As(err, &api) || api.HTTPStatus != 400 || !strings.Contains(err.Error(), "one address") {
		t.Errorf("want 400, got %v", err)
	}
	shared.mu.Lock()
	defer shared.mu.Unlock()
	if _, ok := shared.trapped[netip.MustParseAddr("198.51.100.7")]; !ok {
		t.Error("a refused unban lifted the first address")
	}
}

// The policy's deny is not a ban: the unban lifts the address's ban and the address is still refused.
func TestUnbanLeavesThePolicysDeny(t *testing.T) {
	fixture(t)
	h, _ := provisioned(t, `{"duration": "1h", "deny_ranges": ["198.51.100.0/24"], "rules": [{"name": "trap", "window": "1m", "trap": true, "paths": ["^/\\.env$"]}]}`)
	shared.mu.Lock()
	shared.trapped[netip.MustParseAddr("198.51.100.7")] = shared.now().Add(time.Hour)
	shared.mu.Unlock()
	if u, err := unbanOf(t, http.MethodPost, "198.51.100.7"); err != nil || !u.Trap {
		t.Fatalf("want the trap's ban lifted: %+v %v", u, err)
	}
	if serve(t, h, request("198.51.100.7", "/")) != http.StatusForbidden {
		t.Error("want the denied address still refused")
	}
}
