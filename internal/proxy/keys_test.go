package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

// spared is the gated policy with its partners spared, as the apply of this boks records it, and shop's
// gate in enforce: the gate refuses a request whose key does not pass, so the blocks may leave it out.
func spared() Policy {
	p := gated()
	p.SpareBearer = true
	p.Gate = json.RawMessage(strings.Replace(string(p.Gate), `"mode":"log"`, `"mode":"enforce"`, 1))
	return p
}

// bearerAllowOn is the matcher the blocks leave out for shop's partner on a server of hosts: the group's
// own hosts, its bearer's methods and paths, and the Bearer scheme with a token — its keys in order, as
// a config decoded and written again has them.
func bearerAllowOn(hosts string) string {
	return `{"header_regexp":{"Authorization":{"pattern":"(?i)^bearer\\s+\\S"}},"host":` + hosts +
		`,"method":["GET","HEAD"],"path_regexp":{"pattern":"(?:^/api/encar(/|$))"}}`
}

// matchOf is a route's first matcher set as JSON.
func matchOf(t *testing.T, route any) map[string]any {
	t.Helper()
	return route.(map[string]any)["match"].([]any)[0].(map[string]any)
}

// With spare_bearer a group's partner gets past the blocks on the group's hosts — its methods, its
// paths, a Bearer with a token — on each server its own; the ban gets the key with every host of the
// app, and its route leaves out none of the partner's requests: the handler checks the key.
func TestConfigSparesTheGatesPartners(t *testing.T) {
	b, err := Config(spared(), shopAndBlog)
	if err != nil {
		t.Fatal(err)
	}
	m := decoded(t, b)
	for name, hosts := range map[string]string{"https": `["shop.example.com","www.shop.example.com"]`, "http": `["plain.shop.example.com"]`} {
		routes := dig(m, "apps", "http", "servers", name, "routes").([]any)
		not, _ := json.Marshal(matchOf(t, routes[1])["not"])
		if want := `[{"path":["/.well-known/acme-challenge/*"]},` + bearerAllowOn(hosts) + `]`; string(not) != want {
			t.Errorf("%s: the block's exceptions\n got %s\nwant %s", name, not, want)
		}
		ban := handlerOf(t, routes[0])
		keys, _ := json.Marshal(ban["bearer"])
		if want := `[{"digests":["` + digest + `"],"hosts":["plain.shop.example.com","shop.example.com","www.shop.example.com"],"paths":["^/api/encar(/|$)"]}]`; string(keys) != want {
			t.Errorf("%s: the ban's keys\n got %s\nwant %s", name, keys, want)
		}
		if banNot, _ := json.Marshal(matchOf(t, routes[0])["not"]); strings.Contains(string(banNot), "Authorization") {
			t.Errorf("%s: the ban's route leaves out a header alone: %s", name, banNot)
		}
	}
}

// A group in log passes every request on, so a header alone would take a refused bot past the blocks
// to its API: the blocks leave out no partner of it, and the ban, which checks the key, still spares it.
func TestAGroupInLogSparesItsPartnerFromTheBanAlone(t *testing.T) {
	p := gated()
	p.SpareBearer = true
	b, err := Config(p, shopAndBlog)
	if err != nil {
		t.Fatal(err)
	}
	routes := dig(decoded(t, b), "apps", "http", "servers", "https", "routes").([]any)
	if not, _ := json.Marshal(matchOf(t, routes[1])["not"]); strings.Contains(string(not), "Authorization") {
		t.Errorf("the block leaves out a Bearer of a group in log: %s", not)
	}
	if keys, _ := json.Marshal(handlerOf(t, routes[0])["bearer"]); !strings.Contains(string(keys), digest) {
		t.Errorf("want the ban to know the key of a group in log, got %s", keys)
	}
}

// A policy without spare_bearer — one an older boks applied — is assembled as that boks assembled it:
// no key in the ban, whose handler of that time would refuse the field, and no partner past the blocks.
func TestConfigWithoutSpareBearerIsAsBefore(t *testing.T) {
	b, err := Config(gated(), shopAndBlog)
	if err != nil {
		t.Fatal(err)
	}
	if s := routesOf(t, b); strings.Contains(s, `"bearer":[`) || strings.Contains(s, "Authorization") || strings.Contains(s, "path_regexp") {
		t.Errorf("want neither the ban's keys nor the blocks' exception:\n%s", s)
	}
}

// A group that is off has no gate to check the key, so its partner is spared by nothing; a group
// without a bearer has no partner.
func TestOnlyAGroupThatChecksTheKeySparesIt(t *testing.T) {
	p := spared()
	p.Gate = json.RawMessage(`{"groups":[{"name":"shop","app":"shop","mode":"off","secret_env":"SHOP_SECRET",` +
		`"bearer":{"paths":["^/api/encar(/|$)"],"digests_env":"SHOP_DIGESTS"}},` +
		`{"name":"blog","app":"blog","mode":"log","secret_env":"BLOG_SECRET"}]}`)
	b, err := Config(p, shopAndBlog)
	if err != nil {
		t.Fatal(err)
	}
	if s := routesOf(t, b); strings.Contains(s, `"bearer":[`) || strings.Contains(s, "Authorization") {
		t.Errorf("want no key spared:\n%s", s)
	}
}

// An allow by a header spares the blocks on the hosts it names — a header with any value but blanks —
// and never the ban, whose route still counts and refuses those requests.
func TestAnAllowByAHeaderSparesTheBlocksAlone(t *testing.T) {
	p := habsida
	p.Ban = hbSitesBan()
	p.Allow = append(p.Allow,
		BotAllow{Domains: []string{"v1.backend.dev.habsidev.com"}, Header: "x-cars-key"},
		BotAllow{Host: "translate.habsidev.com", Paths: []string{"/api"}, Header: "X-Cars-Key"})
	b, err := Config(p, []Fragment{{App: "a", Routes: []Route{{Host: "translate.habsidev.com", Dial: "a:1", TLS: true}}}})
	if err != nil {
		t.Fatal(err)
	}
	routes := dig(decoded(t, b), "apps", "http", "servers", "https", "routes").([]any)
	block, _ := json.Marshal(matchOf(t, routes[1])["not"])
	for _, want := range []string{
		`{"header_regexp":{"Host":{"pattern":"(?i)^([^.:/]+\\.)*(v1\\.backend\\.dev\\.habsidev\\.com)\\.?(:[0-9]+)?$"},"X-Cars-Key":{"pattern":"\\S"}}}`,
		`{"header_regexp":{"X-Cars-Key":{"pattern":"\\S"}},"host":["translate.habsidev.com"],"path":["/api","/api/*"]}`,
	} {
		if !strings.Contains(string(block), want) {
			t.Errorf("want the block to leave out %s\n got %s", want, block)
		}
	}
	if ban, _ := json.Marshal(matchOf(t, routes[0])["not"]); strings.Contains(string(ban), "X-Cars-Key") {
		t.Errorf("the ban leaves out a request by the header alone: %s", ban)
	}
}

// A key — an allow by a header, spare_bearer — needs format 10: a boks of format 9 would read the allow
// without its header, an allow of the whole host from the blocks and the ban, and assemble the config
// without the partners. Without one the marker stays as it was, so a server stays open to older boks.
func TestAKeyMarksFormat10(t *testing.T) {
	byHeader := habsida
	byHeader.Allow = []BotAllow{{Host: "translate.habsidev.com", Header: "X-Cars-Key"}}
	// A boks of format 9 drops domains and reads the allow as one of every host: it must be refused.
	byDomains := habsida
	byDomains.Allow = []BotAllow{{Domains: []string{"habsidev.com"}, Paths: []string{"/pics"}}}
	for _, c := range []struct {
		name string
		p    Policy
		want int
	}{
		{"plain", habsida, FragmentFormat}, {"gated", gated(), GateFormat}, {"denied", denied(), DenyFormat},
		{"spared", spared(), KeyFormat}, {"an allow by a header", byHeader, KeyFormat},
		{"an allow by domains", byDomains, KeyFormat},
	} {
		if got := policyFormat(c.p); got != c.want {
			t.Errorf("%s: want format %d, got %d", c.name, c.want, got)
		}
	}
	d := newDisk()
	if _, err := SetRoutes(context.Background(), d, io.Discard, "demo", web); err != nil {
		t.Fatal(err)
	}
	if err := SetPolicy(context.Background(), d, io.Discard, byHeader); err != nil {
		t.Fatal(err)
	}
	if marker := d.files[Dir+"/routes/_server.json"]; marker != "10\n" {
		t.Errorf("want the marker at 10: %q", marker)
	}
}

// The ban is checked by the proxy's image with the partners' keys only with spare_bearer: an image
// whose ban knows no keys still takes a policy without.
func TestCheckBanAsksForTheKeysOnlyWithSpareBearer(t *testing.T) {
	for _, c := range []struct {
		p        Policy
		refuse   error
		withKeys bool
		want     string
	}{
		{gated(), nil, false, ""},
		{spared(), nil, true, ""},
		{spared(), errors.New(`unknown field "bearer"`), true, "refuses a ban with rules and heuristics and the gate's partner keys"},
	} {
		d := newDisk()
		d.ps = "running\tcaddy"
		r := &probe{disk: d, refuse: c.refuse}
		err := CheckBan(context.Background(), r, c.p)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("refused %v: got %v", c.refuse, err)
		}
		if got := strings.Contains(r.stdin, `"bearer":[{"hosts"`); got != c.withKeys {
			t.Errorf("want the keys in the probe %v: %s", c.withKeys, r.stdin)
		}
		if !json.Valid([]byte(r.stdin)) {
			t.Errorf("the probe is not JSON: %s", r.stdin)
		}
	}
}

// routesOf is the apps of config b as text: the routes and handlers, without the access log, which
// names the key headers it deletes (accessLog).
func routesOf(t *testing.T, b []byte) string {
	t.Helper()
	s, _ := json.Marshal(dig(decoded(t, b), "apps"))
	return string(s)
}

// keyed is the spared policy as this boks applies it — keys checked — with a deny, and the key of an API on
// api.example.com beside the gate's partner.
func keyed() Policy {
	p := denied()
	p.SpareBearer, p.CheckKeys = true, true
	p.Keys = []Key{{Name: "cars", Header: "X-Cars-Key", Domains: []string{"api.example.com"}, DigestsEnv: "CARS_DIGESTS"}}
	secrets := map[string][]string{"CARS_DIGESTS": {carsDigest}}
	for k, v := range p.GateSecrets {
		secrets[k] = v
	}
	p.GateSecrets = secrets
	return p
}

var carsDigest = strings.Repeat("c", 64)

// The owner's rule (boks#188): a request with a valid key passes by the bans, deny_ranges included, and the
// bot filter — on both servers and whatever the group's mode — and one without a key, or with a wrong one, by
// none of them: every exception names the key's digest, none a header alone.
func TestAValidKeyPassesByEveryFilter(t *testing.T) {
	b, err := Config(keyed(), shopAndBlog)
	if err != nil {
		t.Fatal(err)
	}
	cars := `{"boks_key":{"digests":["` + carsDigest + `"],"header":"X-Cars-Key"},"header_regexp":{"Host":{"pattern":"(?i)^([^.:/]+\\.)*(api\\.example\\.com)\\.?(:[0-9]+)?$"}}}`
	partner := func(hosts string) string {
		return `,{"boks_key":{"bearer":{"digests":["` + digest + `"],"paths":["^/api/encar(/|$)"]}},"host":[` + hosts + `]}`
	}
	// 443 has the group's TLS hosts, as its gate route there; 80 its plain one, and those it redirects.
	https := partner(`"shop.example.com","www.shop.example.com"`)
	servers := map[string]string{"https": cars + https, "http": cars + partner(`"plain.shop.example.com"`) + https}
	allows := `{"path":["/.well-known/acme-challenge/*"]},{"header_regexp":{"User-Agent":{"pattern":"(?i)n8n"}}},`
	for name, sets := range servers {
		routes := dig(decoded(t, b), "apps", "http", "servers", name, "routes").([]any)
		ban, _ := json.Marshal(routes[0].(map[string]any)["match"])
		if want := `[{"not":[` + allows + sets + `]},{"client_ip":{"ranges":["89.167.100.21/32"]},"not":[` + sets + `]}]`; string(ban) != want {
			t.Errorf("%s: the ban's matchers\n got %s\nwant %s", name, ban, want)
		}
		if h := handlerOf(t, routes[0]); h["handler"] != "boks_ban" || h["bearer"] != nil {
			t.Errorf("%s: want the ban's handler without keys of its own: %v", name, h)
		}
		if block, _ := json.Marshal(matchOf(t, routes[1])["not"]); string(block) != `[`+allows+sets+`]` {
			t.Errorf("%s: the block's exceptions\n got %s\nwant %s", name, block, allows+sets)
		}
	}
}

// A key's header is deleted from the access log, whichever it is.
func TestAKeysHeaderIsNotLogged(t *testing.T) {
	p := keyed()
	p.Keys[0].Header = "x-partner-key"
	b, err := Config(p, shopAndBlog)
	if err != nil {
		t.Fatal(err)
	}
	if f, _ := json.Marshal(dig(decoded(t, b), "logging", "logs", "default", "encoder", "fields", "request>headers>X-Partner-Key")); string(f) != `{"filter":"delete"}` {
		t.Errorf("X-Partner-Key in the access log: %s", f)
	}
}

// Keys need format 15: a boks of 14 would drop them and ban their clients again. A gate's partners checked
// this way need none of their own: a boks that drops check_keys assembles what spare_bearer says.
func TestKeysMarkFormat15(t *testing.T) {
	partners := spared()
	partners.CheckKeys = true
	redacted := keyed()
	redacted.LogRedact = []string{"/auth"}
	for name, c := range map[string]struct {
		p    Policy
		want int
	}{"keys": {keyed(), KeysFormat}, "keys and a redaction": {redacted, KeysFormat}, "the partners alone": {partners, KeyFormat}} {
		if got := policyFormat(c.p); got != c.want {
			t.Errorf("%s: want format %d, got %d", name, c.want, got)
		}
	}
}

// The digests are kept as the gate's secrets are: out of the policy and its history, in the secrets' file,
// taken from there by an apply that does not bring them; missing in both, they refuse the policy.
func TestKeysDigestsAreKeptApart(t *testing.T) {
	d := newDisk()
	if _, err := SetRoutes(context.Background(), d, io.Discard, "shop", shopAndBlog[1].Routes); err != nil {
		t.Fatal(err)
	}
	p := keyed()
	if err := SetPolicy(context.Background(), d, io.Discard, p); err != nil {
		t.Fatal(err)
	}
	for f, body := range d.files {
		if strings.Contains(body, carsDigest) && f != gateSecretPath() && f != appliedPath() {
			t.Errorf("%s holds a key's digest", f)
		}
	}
	p.GateSecrets = nil
	if err := SetPolicy(context.Background(), d, io.Discard, p); err != nil {
		t.Errorf("want the digests taken from the server: %v", err)
	}
	p.Gate, p.SpareBearer = nil, false
	if err := CheckKeys(context.Background(), newDisk(), p); err == nil || !strings.Contains(err.Error(), "CARS_DIGESTS") {
		t.Errorf("want missing digests refused before anything changes, got %v", err)
	}
}

// The image is asked for the matcher only by a policy with keys, and one without it is refused with the way
// out named; the ban's probe then has no keys, as its handler gets none.
func TestCheckKeysAsksTheProxysImage(t *testing.T) {
	for _, c := range []struct {
		p      Policy
		refuse error
		asked  bool
		want   string
	}{
		{spared(), nil, false, ""},
		{keyed(), nil, true, ""},
		{keyed(), errors.New("unknown module: http.matchers.boks_key"), true, "refuses the check of API keys"},
	} {
		d := newDisk()
		d.ps = "running\tcaddy"
		r := &probe{disk: d, refuse: c.refuse}
		err := CheckKeys(context.Background(), r, c.p)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "boks proxy upgrade")) {
			t.Errorf("refused %v: got %v", c.refuse, err)
		}
		if got := strings.Contains(r.stdin, `"boks_key"`); got != c.asked || c.asked && !json.Valid([]byte(r.stdin)) {
			t.Errorf("want the matcher asked for %v: %s", c.asked, r.stdin)
		}
	}
	if probe, _ := banProbeOf(keyed()); strings.Contains(string(probe), `"bearer"`) {
		t.Errorf("the ban's probe asks for keys the handler is not given: %s", probe)
	}
}
