package proxy

import (
	"bytes"
	"encoding/json"
	"regexp"
	"testing"
)

// A request whose Host Caddy would route by a name the app does not see — an empty or a non-numeric
// port, a letter outside ASCII that strings.EqualFold folds onto one inside it — gets 400 before the
// policy and the routes, on 80 and on 443; the egress server, whose clients name their targets, has no
// such route (boks#198).
func TestOddHostIsRefusedFirst(t *testing.T) {
	b, err := Config(Policy{Revision: 1, Egress: &Egress{Port: 3128, Allow: []string{"10.0.0.0/8"}, Ports: []int{443}}},
		[]Fragment{{App: "demo", Routes: []Route{{Host: "reports-dev.kopanda.win", Dial: "demo:3000", TLS: true}}}})
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Routes []json.RawMessage `json:"routes"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	want, _ := json.Marshal(oddHostRoute())
	compact := func(r json.RawMessage) string {
		var b bytes.Buffer
		json.Compact(&b, r)
		return b.String()
	}
	for _, srv := range []string{"http", "https"} {
		routes := c.Apps.HTTP.Servers[srv].Routes
		if len(routes) == 0 || compact(routes[0]) != string(want) {
			t.Errorf("%s: first route %s, want %s", srv, routes, want)
		}
	}
	for _, r := range c.Apps.HTTP.Servers["egress"].Routes {
		if compact(r) == string(want) {
			t.Errorf("egress has the route of an odd Host")
		}
	}
	re := regexp.MustCompile(canonicalHost)
	for _, h := range []string{"reports-dev.kopanda.win", "reports-dev.kopanda.win:443", "152.70.59.137:80",
		"chatwoot.xn--80aqxgn.com", "Reports-Dev.Kopanda.Win", "[2001:db8::1]", "[2001:db8::1]:8443", "[::ffff:1.2.3.4]", "[::1]", "localhost", ""} {
		if !re.MatchString(h) {
			t.Errorf("%q refused", h)
		}
	}
	for _, h := range []string{"reports-dev.kopanda.win:", "reports-dev.kopanda.win:abc", "reports-dev.kopanda.win:44a",
		"reportſ-dev.kopanda.win", "reports-dev.Kopanda.win", "отчёты.рф", "a b", "a\tb", "a:1:2", "[2001:db8::1]:",
		"[evil]", "a]b", "[::1", "a.b:443/x\n", "[bad.de]", "[bad.de]:443", "[152.70.59.137]", "[152.70.59.137]:80", "[cafe]", "[de:ad.be.ef]", "[0:0.cafe.de]:443", "[de:1.2.3.4]", "[::ffff:bad.de]",
		"a/b.shchr.ru", "a?b.example.com", "a#b.example.com", `a"b.example.com`, "a{b}.example.com", `a\b.example.com`, "a|b.example.com", "a<b>.example.com", "a`b.example.com", "a^b.example.com", "a@b.example.com"} {
		if re.MatchString(h) {
			t.Errorf("%q passed", h)
		}
	}
}
