package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// denied is the gated policy with an address the ban refuses whatever it sends.
func denied() Policy {
	p := gated()
	b := *p.Ban
	b.DenyRanges = []string{"89.167.100.21/32"}
	p.Ban = &b
	p.Allow = []BotAllow{{UserAgent: "(?i)n8n"}}
	return p
}

// A denied address reaches the ban's handler past the policy's allows: the route's second matcher set
// takes it by client_ip, where the first leaves out what the allows let through. The ban's route goes
// first, so the deny answers before the blocks and the gate are asked; the handler gets the ranges.
func TestConfigDeniesBeforeTheAllowsAndTheGate(t *testing.T) {
	b, err := Config(denied(), shopAndBlog)
	if err != nil {
		t.Fatal(err)
	}
	m := decoded(t, b)
	routes := dig(m, "apps", "http", "servers", "https", "routes").([]any)
	h := handlerOf(t, routes[0])
	if h["handler"] != "boks_ban" || fmt.Sprint(h["deny_ranges"]) != "[89.167.100.21/32]" {
		t.Errorf("want the ban first, with the deny: %v", h)
	}
	match, _ := json.Marshal(routes[0].(map[string]any)["match"])
	if want := `[{"not":[{"path":["/.well-known/acme-challenge/*"]},{"header_regexp":{"User-Agent":{"pattern":"(?i)n8n"}}}]},` +
		`{"client_ip":{"ranges":["89.167.100.21/32"]}}]`; string(match) != want {
		t.Errorf("want the denied ranges matched past the allows:\n got %s\nwant %s", match, want)
	}
	gate := -1
	for i, r := range routes {
		if handlerOf(t, r)["handler"] == "boks_gate" {
			gate = i
			break
		}
	}
	if gate < 1 {
		t.Errorf("want the gate after the ban, at %d", gate)
	}
	// Without a deny, the route is the one a boks before it assembled.
	plain, err := Config(gated(), shopAndBlog)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(plain), `"client_ip"`) || strings.Contains(string(plain), "deny_ranges") {
		t.Errorf("want no deny in a policy without one")
	}
}

// A policy with a deny needs format 9 — a boks of format 8 would read the policy without it and
// assemble the config with no deny — and only it: without a deny the marker stays 8 with a gate and 7
// without one, so a server stays open to the boks its apps pin.
func TestADenyMarksFormat9(t *testing.T) {
	plain := habsida
	plain.Ban = hbSitesBan()
	deny := plain
	b := *plain.Ban
	b.DenyRanges = []string{"89.167.100.21/32"}
	deny.Ban = &b
	for _, c := range []struct {
		p    Policy
		want int
	}{{plain, FragmentFormat}, {gated(), GateFormat}, {deny, DenyFormat}, {denied(), DenyFormat}} {
		if got := policyFormat(c.p); got != c.want {
			t.Errorf("%s: want format %d, got %d", c.p.Ban, c.want, got)
		}
	}
	d := newDisk()
	if _, err := SetRoutes(context.Background(), d, io.Discard, "demo", web); err != nil {
		t.Fatal(err)
	}
	if err := SetPolicy(context.Background(), d, io.Discard, deny); err != nil {
		t.Fatal(err)
	}
	if marker := d.files[Dir+"/routes/_server.json"]; marker != "9\n" {
		t.Errorf("want the marker at 9: %q", marker)
	}
	if fs, err := Fragments(context.Background(), d); err != nil || len(fs) != 1 {
		t.Errorf("want this boks to read past format 9: %+v %v", fs, err)
	}
	d.files[Dir+"/routes/new.json"] = fmt.Sprintf("%d\n{\"app\": \"new\", \"routes\": []}\n", RedactFormat+1)
	if _, err := Fragments(context.Background(), d); err == nil || !strings.Contains(err.Error(), "newer than this boks") {
		t.Errorf("want format %d refused, got %v", RedactFormat+1, err)
	}
}

// A policy with a trap needs TrapFormat whatever else it holds — a deny, the CA — and one without keeps
// its own; the marker apply writes says so, and this boks reads past it.
func TestATrapMarksFormat13(t *testing.T) {
	plain := habsida
	plain.Ban = hbSitesBan()
	trapped := func(p Policy) Policy {
		b := *p.Ban
		b.Rules = append(slices.Clone(b.Rules), BanRule{Name: "scanner-paths", Window: "1m", Class: "all", Paths: []string{"^/\\.env"}, Trap: true})
		p.Ban = &b
		return p
	}
	pulled := trapped(plain)
	pulled.TrustedProxiesCA = [][]byte{[]byte("x")}
	for _, c := range []struct {
		name string
		p    Policy
		want int
	}{{"plain", plain, FragmentFormat}, {"trap", trapped(plain), TrapFormat}, {"trap and deny", trapped(denied()), TrapFormat},
		{"trap and CA", pulled, TrapFormat}, {"deny", denied(), DenyFormat}} {
		if got := policyFormat(c.p); got != c.want {
			t.Errorf("%s: want format %d, got %d", c.name, c.want, got)
		}
	}
	d := newDisk()
	if _, err := SetRoutes(context.Background(), d, io.Discard, "demo", web); err != nil {
		t.Fatal(err)
	}
	if err := SetPolicy(context.Background(), d, io.Discard, trapped(plain)); err != nil {
		t.Fatal(err)
	}
	if marker := d.files[Dir+"/routes/_server.json"]; marker != "13\n" {
		t.Errorf("want the marker at 13: %q", marker)
	}
	if conf := strings.Join(strings.Fields(d.files[appliedPath()]), ""); !strings.Contains(conf, `{"name":"scanner-paths","limit":0,"window":"1m","class":"all","paths":["^/\\.env"],"trap":true}`) {
		t.Errorf("want the trap in the config the proxy loads: %s", conf)
	}
	if fs, err := Fragments(context.Background(), d); err != nil || len(fs) != 1 {
		t.Errorf("want this boks to read past format 13: %+v %v", fs, err)
	}
}

// The ban is checked by the proxy's own image with the fields the policy holds: a deny_ranges only
// when it has one, so a proxy whose handler predates the deny still takes a policy without it.
func TestCheckBanAsksForTheDenyOnlyWithOne(t *testing.T) {
	for _, c := range []struct {
		p        Policy
		refuse   error
		withDeny bool
		want     string
	}{
		{gated(), nil, false, ""},
		{denied(), nil, true, ""},
		{denied(), errors.New(`unknown field "deny_ranges"`), true, "refuses a ban with rules, heuristics and deny_ranges"},
	} {
		d := newDisk()
		d.ps = "running\tcaddy"
		r := &probe{disk: d, refuse: c.refuse}
		err := CheckBan(context.Background(), r, c.p)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "boks proxy upgrade")) {
			t.Errorf("refused %v: got %v", c.refuse, err)
		}
		if got := strings.Contains(r.stdin, `"deny_ranges"`); got != c.withDeny || !strings.Contains(r.stdin, `"handler":"boks_ban"`) {
			t.Errorf("want deny_ranges in the probe %v: %s", c.withDeny, r.stdin)
		}
	}
}

// The deny reads in the ban's line.
func TestBanStringNamesTheDeny(t *testing.T) {
	b := dbautoBan
	withDeny := *b
	withDeny.DenyRanges = []string{"89.167.100.21/32", "198.51.100.0/24"}
	if got, want := withDeny.String(), "ban: an address past a rule is refused for 24h — default: 300 in 1m; denied: 89.167.100.21/32, 198.51.100.0/24"; got != want {
		t.Errorf("\n got %s\nwant %s", got, want)
	}
}

// A trap goes into the probe only with one, so an image whose handler knows no trap refuses the apply
// before anything changes instead of the reload of every deploy after it, and still takes a policy without.
// The probe's trap is one the handler's Validate takes, so a refusal means the image, not the probe.
func TestCheckBanAsksForTheTrapOnlyWithOne(t *testing.T) {
	trapped := gated()
	b := *trapped.Ban
	b.Rules = append(slices.Clone(b.Rules), BanRule{Name: "scanner-paths", Window: "1m", Class: "all", Paths: []string{"^/\\.env"}, Trap: true})
	trapped.Ban = &b
	for _, c := range []struct {
		name   string
		p      Policy
		refuse error
		traps  int
		want   string
	}{
		{"no trap, an image without one", gated(), nil, 0, ""},
		{"a trap, an image with one", trapped, nil, 1, ""},
		{"a trap, an image without one", trapped, errors.New(`unknown field "trap"`), 1, "refuses a ban with rules and heuristics and a trap"},
	} {
		d := newDisk()
		d.ps = "running\tcaddy"
		r := &probe{disk: d, refuse: c.refuse}
		err := CheckBan(context.Background(), r, c.p)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: want %q, got %v", c.name, c.want, err)
		}
		traps, err := probeTraps(r.stdin)
		if err != nil {
			t.Fatalf("%s: %v: %s", c.name, err, r.stdin)
		}
		if len(traps) != c.traps {
			t.Errorf("%s: want %d traps in the probe, got %d: %s", c.name, c.traps, len(traps), r.stdin)
		}
		for _, tr := range traps {
			if why := trapRefusal(tr); why != "" {
				t.Errorf("%s: the probe's trap is one the handler refuses — %s: %v", c.name, why, tr)
			}
		}
	}
}

// A trap reads in the ban's line as one, not as a limit of nothing.
func TestBanStringNamesTheTrap(t *testing.T) {
	b := *dbautoBan
	b.Rules = []BanRule{{Name: "scanner-paths", Window: "1m", Class: "all", Paths: []string{"^/\\.env", "^/config\\.php$"}, Trap: true}}
	if got := b.String(); !strings.Contains(got, "scanner-paths: a trap on 2 paths, the first request bans") {
		t.Errorf("got %s", got)
	}
}

// The checks of trapRefusal, so a probe it passes is not one it cannot tell from a good one.
func TestTrapRefusalTellsWhatTheHandlerRefuses(t *testing.T) {
	good := func() map[string]any {
		return map[string]any{"name": "t", "window": "1m", "class": "all", "paths": []any{"^/\\.env"}, "trap": true}
	}
	if why := trapRefusal(good()); why != "" {
		t.Fatalf("a good trap refused: %s", why)
	}
	for _, c := range []struct {
		key  string
		val  any
		want string
	}{
		{"name", "", "no name"},
		{"name", 7, "no name"},
		{"window", "", "window"},
		{"window", "soon", "window"},
		{"window", "-1m", "window"},
		{"class", "images", "class"},
		{"paths", nil, "no paths"},
		{"paths", []any{}, "no paths"},
		{"paths", []any{""}, "path"},
		{"paths", []any{3}, "path"},
		{"paths", []any{"("}, "path"},
		{"limit", float64(5), "limit"},
	} {
		r := good()
		r[c.key] = c.val
		if why := trapRefusal(r); !strings.Contains(why, c.want) {
			t.Errorf("%s=%v: want refused for %q, got %q", c.key, c.val, c.want, why)
		}
	}
}

// probeTraps are the probe's trap rules, as the handler reads them.
func probeTraps(probe string) ([]map[string]any, error) {
	var doc struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Routes []struct {
						Handle []struct {
							Rules []map[string]any `json:"rules"`
						} `json:"handle"`
					} `json:"routes"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal([]byte(probe), &doc); err != nil {
		return nil, fmt.Errorf("the probe is not JSON: %w", err)
	}
	var traps []map[string]any
	for _, srv := range doc.Apps.HTTP.Servers {
		for _, rt := range srv.Routes {
			for _, h := range rt.Handle {
				for _, r := range h.Rules {
					if r["trap"] == true {
						traps = append(traps, r)
					}
				}
			}
		}
	}
	return traps, nil
}

// trapRefusal is why the handler's Validate would refuse trap rule r, as proxy/ban checks it; "" when it
// takes it. proxy/ban is a module of its own, so its Validate is not called from here.
func trapRefusal(r map[string]any) string {
	if name, _ := r["name"].(string); name == "" {
		return "no name"
	}
	window, _ := r["window"].(string)
	if d, err := time.ParseDuration(window); err != nil || d <= 0 {
		return fmt.Sprintf("window %q", window)
	}
	if c, ok := r["class"]; ok && c != "all" && c != "page" && c != "api" {
		return fmt.Sprintf("class %v", c)
	}
	paths, _ := r["paths"].([]any)
	if len(paths) == 0 {
		return "no paths"
	}
	for _, p := range paths {
		s, _ := p.(string)
		if _, err := regexp.Compile(s); s == "" || err != nil {
			return fmt.Sprintf("path %v", p)
		}
	}
	if l, ok := r["limit"]; ok && l != float64(0) {
		return fmt.Sprintf("limit %v", l)
	}
	return ""
}
