package ban

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

// The tests of the trap rule: a request to its paths bans the address for the ban's duration at once. Each
// says what the trap does to an address — bans it, spares it — and checks it whole: the bait's answer, the
// address's next request, the journal's lines, the rules' counts and the trap's own table.

// trapPolicy is a trap beside a rule that counts every request, as on the nodes: the rule must go on
// counting what the trap spares, and lose its count of an address the trap bans.
const trapPolicy = `{"duration": "1h", "exempt_ranges": ["203.0.113.0/24"], "rules": [
	{"name": "all", "limit": 50, "window": "1m"},
	{"name": "trap", "window": "1m", "trap": true, "paths": ["^/\\.env", "\\.php$"]}]}`

const trapsFullWarning = "traps hold half the addresses tracked; new addresses asking for bait pass unbanned until old bans end"

// trappedUntil is the end of a's ban by a trap; zero when the trap holds none.
func (s *store) trappedUntil(a string) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.trapped[netip.MustParseAddr(a)]
}

// clientOf is the address request gave r.
func clientOf(r *http.Request) string {
	return r.Context().Value(caddyhttp.VarsCtxKey).(map[string]any)[caddyhttp.ClientIPVarKey].(string)
}

// plainHTTP is r as it comes over port 80: no TLS.
func plainHTTP(r *http.Request) *http.Request {
	r.TLS = nil
	return r
}

const (
	googlebot   = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
	googleOther = "GoogleOther"
	adsBot      = "AdsBot-Google (+http://www.google.com/adsbot.html)"
	mediaBot    = "Mediapartners-Google"
	bingbot     = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm) Chrome/116.0 Safari/537.36"
	browserUA   = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
)

// What the trap spares: the bait passes, the address's next request too, nothing is banned. The rule that is
// not a trap counts both requests — except from an exempt or private address, which no rule counts. The
// journal has an info line for an exempt address and a robot, saying for a robot by what it was known.
func TestWhatATrapSpares(t *testing.T) {
	cases := []struct {
		name  string
		r     *http.Request
		why   string // the info line's why; "-" for a line without one; "" for no line
		count bool   // whether the rule that is not a trap counts the requests
	}{
		{"another site's page", request("198.51.100.1", "/config.php", "Sec-Fetch-Site", "cross-site"), "", true},
		{"another site's page, any case", request("198.51.100.1", "/config.php", "Sec-Fetch-Site", "Cross-Site"), "", true},
		{"a Referer of another site", request("198.51.100.1", "/config.php", "Referer", "https://forum.example.org/thread/7"), "", true},
		{"a Referer of another site, any case", request("198.51.100.1", "/config.php", "Referer", "HTTPS://Forum.Example.ORG/"), "", true},
		{"port 80", plainHTTP(request("198.51.100.1", "/.env")), "", true},
		{"port 80 claiming https", plainHTTP(request("198.51.100.1", "/.env", "X-Forwarded-Proto", "https")), "", true},
		{"a link opened from mail", request("198.51.100.1", "/.env", "Sec-Fetch-Site", "none", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document"), "", true},
		{"a link opened from mail, any case", request("198.51.100.1", "/.env", "Sec-Fetch-Site", "None", "Sec-Fetch-Mode", "Navigate", "Sec-Fetch-Dest", "Document"), "", true},
		{"Googlebot from Google's ranges", request("192.178.4.5", "/wp-login.php", "User-Agent", googlebot), "search crawler by range", true},
		{"Googlebot from Google's IPv6 ranges", request("2001:4860:4801:10::5", "/.env", "User-Agent", googlebot), "search crawler by range", true},
		{"GoogleOther from Google's ranges", request("192.178.4.6", "/.env", "User-Agent", googleOther), "search crawler by range", true},
		{"AdsBot from Google's special ranges", request("108.177.2.1", "/.env", "User-Agent", adsBot), "search crawler by range", true},
		{"Mediapartners from Google's special ranges", request("108.177.2.2", "/.env", "User-Agent", mediaBot), "search crawler by range", true},
		{"bingbot from Bing's ranges", request("157.55.39.20", "/.env", "User-Agent", bingbot), "search crawler by range", true},
		{"two robots' names from Bing's ranges", request("157.55.39.21", "/.env", "User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1; bingbot/2.0)"), "search crawler by range", true},
		{"YandexBot by Yandex's DNS", request("192.0.2.10", "/.env", "User-Agent", "Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)"), "search crawler by dns", true},
		{"Yeti by Naver's DNS", request("192.0.2.11", "/.env", "User-Agent", "Mozilla/5.0 (compatible; Yeti/1.1; +https://naver.me/spd)"), "search crawler by dns", true},
		{"Baiduspider by Baidu's DNS", request("192.0.2.12", "/.env", "User-Agent", "Mozilla/5.0 (compatible; Baiduspider/2.0)"), "search crawler by dns", true},
		{"Applebot by Apple's DNS", request("192.0.2.13", "/.env", "User-Agent", "Mozilla/5.0 (Macintosh) Applebot/0.1"), "search crawler by dns", true},
		{"Applebot from Apple's ranges", request("17.241.208.161", "/.env", "User-Agent", "Mozilla/5.0 (Macintosh) Applebot/0.1"), "search crawler by range", true},
		{"DuckDuckBot from its ranges", request("104.43.54.127", "/.env", "User-Agent", "DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)"), "search crawler by range", true},
		{"an exempt address", request("203.0.113.9", "/.env"), "-", false},
		{"a private address", request("10.88.0.6", "/.env"), "-", false},
	}
	for _, c := range cases {
		fixture(t)
		h, logs := provisioned(t, trapPolicy)
		ip := clientOf(c.r)
		if code := serve(t, h, c.r); code != 200 {
			t.Errorf("%s: the bait: want 200, got %d", c.name, code)
		}
		if code := serve(t, h, request(ip, "/ru")); code != 200 {
			t.Errorf("%s: the next request: want 200, got %d", c.name, code)
		}
		if n := logs.FilterMessage("address banned").Len(); n != 0 || !shared.trappedUntil(ip).IsZero() {
			t.Errorf("%s: want no ban, got %d lines", c.name, n)
		}
		want := map[string]int{}
		if c.count {
			want["all"] = 2
		}
		if got := shared.counters(ip); !maps.Equal(got, want) {
			t.Errorf("%s: the rules' counts: want %v, got %v", c.name, want, got)
		}
		lines := logs.FilterMessage("trap spared").All()
		switch {
		case c.why == "" && len(lines) != 0:
			t.Errorf("%s: want no spared line, got %v", c.name, lines)
		case c.why != "" && (len(lines) != 1 || lines[0].Level != zap.InfoLevel || lines[0].ContextMap()["rule"] != "trap" ||
			lines[0].ContextMap()["path"] != c.r.URL.Path || lines[0].ContextMap()["ip"] != ip):
			t.Errorf("%s: want one info line naming the trap, the path and the address, got %v", c.name, lines)
		case c.why == "-" && len(lines) == 1 && lines[0].ContextMap()["why"] != nil:
			t.Errorf("%s: want the line without why, got %v", c.name, lines[0].ContextMap())
		case c.why != "" && c.why != "-" && len(lines) == 1 && lines[0].ContextMap()["why"] != c.why:
			t.Errorf("%s: want why %q, got %v", c.name, c.why, lines[0].ContextMap()["why"])
		}
	}
}

// What the trap bans: the bait gets 403, so does the address's next request to any path, for the ban's
// duration; one line names the trap and the path; the rules' counts of the address are gone; another
// address is untouched.
func TestWhatATrapBans(t *testing.T) {
	cases := []struct {
		name string
		r    *http.Request
	}{
		{"no browser headers", request("198.51.100.1", "/.env")},
		{"a path under the bait", request("198.51.100.1", "/.env.backup")},
		{"the second path", request("198.51.100.1", "/wp-includes/config.php")},
		{"the site's own page", request("198.51.100.1", "/.env", "Sec-Fetch-Site", "same-origin", "Referer", "https://CARS.dbauto.kr/ru")},
		{"the same site", request("198.51.100.1", "/.env", "Sec-Fetch-Site", "same-site")},
		{"a Referer of no site", request("198.51.100.1", "/.env", "Referer", "/ru")},
		{"forwarded as http over TLS", request("198.51.100.1", "/.env", "X-Forwarded-Proto", "http")},
		{"none alone", request("198.51.100.1", "/.env", "Sec-Fetch-Site", "none")},
		{"none from a fetch", request("198.51.100.1", "/.env", "Sec-Fetch-Site", "none", "Sec-Fetch-Mode", "cors", "Sec-Fetch-Dest", "empty")},
		{"none, no-cors, a document", request("198.51.100.1", "/.env", "Sec-Fetch-Site", "none", "Sec-Fetch-Mode", "no-cors", "Sec-Fetch-Dest", "document")},
		{"none into a frame", request("198.51.100.1", "/.env", "Sec-Fetch-Site", "none", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "iframe")},
		{"a navigation from the site", request("198.51.100.1", "/.env", "Sec-Fetch-Site", "same-origin", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document")},
		{"a browser", request("198.51.100.1", "/.env", "User-Agent", browserUA)},
		{"Googlebot from elsewhere", request("198.51.100.1", "/.env", "User-Agent", googlebot)},
		{"Googlebot from Bing's ranges", request("157.55.39.22", "/.env", "User-Agent", googlebot)},
		{"Googlebot from elsewhere over IPv6", request("2001:db8::85", "/.env", "User-Agent", googlebot)},
		{"bingbot from Google's ranges", request("192.178.4.7", "/.env", "User-Agent", bingbot)},
		{"AdsBot from Googlebot's ranges", request("192.178.4.8", "/.env", "User-Agent", adsBot)},
		// 45.45.237.39, 03.12 on hb-sites (boks#195): the names of robots whose owners publish no ranges.
		{"Baiduspider from elsewhere", request("45.45.237.39", "/.env", "User-Agent", "Mozilla/5.0 (compatible; Baiduspider/2.0)")},
		{"YandexBot from elsewhere", request("45.45.237.39", "/.env.backup", "User-Agent", "Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)")},
		{"YandexBot named outside Yandex", request("192.0.2.20", "/.env", "User-Agent", "YandexBot/3.0")},
		{"YandexBot named under Yandex, resolving elsewhere", request("192.0.2.21", "/.env", "User-Agent", "YandexBot/3.0")},
		{"YandexBot named fakeyandex.com", request("192.0.2.22", "/.env", "User-Agent", "YandexBot/3.0")},
		{"Yeti from Yandex's robot", request("192.0.2.10", "/.env", "User-Agent", "Yeti/1.1")},
		{"Daumoa, whose owner publishes nothing", request("198.51.100.1", "/.env", "User-Agent", "Mozilla/5.0 (compatible; Daum/4.1) Daumoa")},
		{"DuckDuckBot from elsewhere", request("198.51.100.1", "/.env", "User-Agent", "DuckDuckBot/1.1")},
		{"Applebot from elsewhere", request("198.51.100.1", "/.env", "User-Agent", "Applebot/0.1")},
		{"Baiduspider, the resolver down", request("192.0.2.30", "/.env", "User-Agent", "Baiduspider/2.0")},
	}
	for _, c := range cases {
		clock := fixture(t)
		h, logs := provisioned(t, trapPolicy)
		ip := clientOf(c.r)
		serve(t, h, request(ip, "/ru"))
		if code := serve(t, h, c.r); code != 403 {
			t.Errorf("%s: the bait: want 403, got %d", c.name, code)
			continue
		}
		if code := serve(t, h, request(ip, "/ru")); code != 403 {
			t.Errorf("%s: the next request: want 403, got %d", c.name, code)
		}
		if code := serve(t, h, request("198.51.100.200", "/ru")); code != 200 {
			t.Errorf("%s: another address: want 200, got %d", c.name, code)
		}
		l := logs.FilterMessage("address banned").All()
		if len(l) != 1 || l[0].ContextMap()["rule"] != "trap" || l[0].ContextMap()["path"] != c.r.URL.Path || l[0].ContextMap()["ip"] != ip {
			t.Errorf("%s: want one line naming the trap and the path, got %v", c.name, l)
		}
		if got := shared.counters(ip); len(got) != 0 {
			t.Errorf("%s: want the rules' counts gone, got %v", c.name, got)
		}
		if until := shared.trappedUntil(ip); !until.Equal(clock.now().Add(time.Hour)) {
			t.Errorf("%s: want the ban to the duration from the bait, got %v", c.name, until)
		}
	}
}

// A trap's ban holds the duration from the bait and ends fresh: the counts from before it are gone, so the
// rule's window — longer here than the ban — does not carry them past it.
func TestATrapsBanLastsItsDurationAndEndsFresh(t *testing.T) {
	c := fixture(t)
	h, _ := provisioned(t, `{"duration": "30m", "rules": [{"name": "all", "limit": 3, "window": "1h"},
		{"name": "trap", "window": "1m", "trap": true, "paths": ["^/\\.env$"]}]}`)
	ip := "198.51.100.10"
	serve(t, h, request(ip, "/ru"))
	serve(t, h, request(ip, "/ru"))
	if code := serve(t, h, request(ip, "/.env")); code != 403 {
		t.Fatalf("the bait: %d", code)
	}
	c.add(29 * time.Minute)
	if code := serve(t, h, request(ip, "/ru")); code != 403 {
		t.Errorf("a minute before the ban's end: want 403, got %d", code)
	}
	c.add(2 * time.Minute)
	for i := range 3 {
		if code := serve(t, h, request(ip, "/ru")); code != 200 {
			t.Errorf("request %d after the ban: want 200 from fresh counts, got %d", i+1, code)
		}
	}
	if got := shared.counters(ip); !maps.Equal(got, map[string]int{"all": 3}) {
		t.Errorf("want only the requests after the ban counted: %v", got)
	}
}

// An address a rule banned that asks for the bait gets the trap's ban from that request — logged once —
// and is held to its end, past the rule's; a rule's ban longer than the trap's, from before a reload that
// shortened duration, is kept.
func TestATrapAndARulesBan(t *testing.T) {
	const rules = `"rules": [{"name": "all", "limit": 1, "window": "1m"}, {"name": "trap", "window": "1m", "trap": true, "paths": ["^/\\.env$"]}]}`
	t.Run("outlasted", func(t *testing.T) {
		c := fixture(t)
		h, logs := provisioned(t, `{"duration": "1h", `+rules)
		ip := "198.51.100.20"
		serve(t, h, request(ip, "/ru"))
		if code := serve(t, h, request(ip, "/ru")); code != 403 {
			t.Fatalf("the rule's ban: %d", code)
		}
		c.add(50 * time.Minute)
		if code := serve(t, h, request(ip, "/.env")); code != 403 {
			t.Fatalf("the bait while banned: %d", code)
		}
		for _, at := range []time.Duration{11 * time.Minute, 30 * time.Minute, 18 * time.Minute} { // +61m, +91m, +109m
			c.add(at)
			if code := serve(t, h, request(ip, "/ru")); code != 403 {
				t.Errorf("past the rule's ban, within the trap's: want 403, got %d", code)
			}
		}
		c.add(2 * time.Minute)
		if code := serve(t, h, request(ip, "/ru")); code != 200 {
			t.Errorf("past the trap's ban: want 200, got %d", code)
		}
		if n := logs.FilterMessage("address banned").FilterField(zap.String("rule", "trap")).Len(); n != 1 {
			t.Errorf("want the trap's ban logged once: %d", n)
		}
	})
	t.Run("kept longer", func(t *testing.T) {
		c := fixture(t)
		long, _ := provisioned(t, `{"duration": "24h", `+rules)
		ip := "198.51.100.21"
		serve(t, long, request(ip, "/ru"))
		if code := serve(t, long, request(ip, "/ru")); code != 403 {
			t.Fatalf("the rule's ban: %d", code)
		}
		short, _ := provisioned(t, `{"duration": "1h", `+rules)
		if code := serve(t, short, request(ip, "/.env")); code != 403 {
			t.Fatalf("the bait while banned: %d", code)
		}
		c.add(2 * time.Hour)
		if code := serve(t, short, request(ip, "/ru")); code != 403 {
			t.Errorf("past the trap's hour, within the rule's day: want 403, got %d", code)
		}
	})
}

// Traps keep their bans apart from the rules' table and hold at most half of max_tracked. Past it: bait from
// a new address passes unbanned with one warning and the rules count it as before; an address a rule banned
// stays banned on bait that no rule but the trap counts, its ban not extended; once the traps' bans
// end, bait bans again.
func TestATrapHoldsHalfTheTable(t *testing.T) {
	c := fixture(t)
	h, logs := provisioned(t, `{"duration": "1h", "max_tracked": 4, "rules": [
		{"name": "pages", "limit": 1, "window": "1m", "paths": ["^/ru"]},
		{"name": "env", "limit": 100, "window": "1m", "paths": ["^/\\.env$"]},
		{"name": "trap", "window": "1m", "trap": true, "paths": ["^/\\.env$", "^/\\.git/"]}]}`)
	for i := range 2 {
		if code := serve(t, h, request(fmt.Sprintf("198.51.100.%d", 30+i), "/.env")); code != 403 {
			t.Fatalf("bait %d within the traps' half: want 403, got %d", i, code)
		}
	}
	if n := shared.len(); n != 0 {
		t.Errorf("want the traps' bans out of the rules' table: %d entries", n)
	}
	for range 2 {
		if code := serve(t, h, request("198.51.100.40", "/.env")); code != 200 {
			t.Errorf("bait from a new address past the traps' half: want 200, got %d", code)
		}
	}
	if got := shared.counters("198.51.100.40"); !maps.Equal(got, map[string]int{"env": 2}) {
		t.Errorf("want the rules counting the unbanned bait: %v", got)
	}
	if n := logs.FilterMessage(trapsFullWarning).Len(); n != 1 {
		t.Errorf("want one warning, got %d", n)
	}
	serve(t, h, request("198.51.100.41", "/ru"))
	if code := serve(t, h, request("198.51.100.41", "/ru")); code != 403 {
		t.Fatalf("the rule's ban: %d", code)
	}
	c.add(30 * time.Minute)
	if code := serve(t, h, request("198.51.100.41", "/.git/config")); code != 403 {
		t.Errorf("bait only the trap counts, from the rule-banned address with the traps full: want 403, got %d", code)
	}
	c.add(31 * time.Minute)
	if code := serve(t, h, request("198.51.100.41", "/ru")); code != 200 {
		t.Errorf("with the traps full the rule's ban is not extended: want 200 at its end, got %d", code)
	}
	if code := serve(t, h, request("198.51.100.50", "/.env")); code != 403 {
		t.Errorf("after the traps' bans ended: want 403, got %d", code)
	}
	if code := serve(t, h, request("198.51.100.30", "/ru")); code != 200 {
		t.Errorf("an address whose trap ban ended: want 200, got %d", code)
	}
}

// The traps' warning is not lost to a rule that bans the same request: the next bait past the half carries it.
func TestTheTrapsWarningOutlivesARulesBan(t *testing.T) {
	fixture(t)
	h, logs := provisioned(t, `{"duration": "24h", "max_tracked": 2, "rules": [{"name": "all", "limit": 1, "window": "1m"},
		{"name": "trap", "window": "1m", "trap": true, "paths": ["^/\\.env$"]}]}`)
	serve(t, h, request("198.51.100.60", "/.env"))
	serve(t, h, request("198.51.100.61", "/ru"))
	if code := serve(t, h, request("198.51.100.61", "/.env")); code != 403 {
		t.Fatalf("past the traps' half, the rule's limit: want 403, got %d", code)
	}
	if n := logs.FilterMessage(trapsFullWarning).Len(); n != 0 {
		t.Fatalf("a rule's ban carries no warning: %d", n)
	}
	serve(t, h, request("198.51.100.62", "/.env"))
	if n := logs.FilterMessage(trapsFullWarning).Len(); n != 1 {
		t.Errorf("want the warning on the next bait, got %d", n)
	}
}

// A fingerprint the heuristics banned refuses its requests; the bait among them still bans the address, so
// its next request without the forged headers is refused too. A refused request moves no rule's count —
// with the traps' half free or full.
func TestATrapAndTheFingerprintsRefusal(t *testing.T) {
	policy := func(maxTracked int) string {
		return fmt.Sprintf(`{"duration": "24h", "max_tracked": %d, "rules": [{"name": "all", "limit": 100000, "window": "1m"},
		{"name": "trap", "window": "1m", "trap": true, "paths": ["^/config\\.php$"]}],
		"heuristics": {"mode": "ban", "cluster": {"limit": 5, "window": "10m", "min_addresses": 3}}}`, maxTracked)
	}
	flag := func(t *testing.T, h *Handler) {
		t.Helper()
		for n := range 6 {
			serve(t, h, storm.as(home(n%3), "/"))
		}
		if code := serve(t, h, storm.as(home(60), "/")); code != 403 {
			t.Fatalf("want the fingerprint banned first: %d", code)
		}
	}
	t.Run("the half free", func(t *testing.T) {
		fixture(t)
		h, logs := provisioned(t, policy(100))
		flag(t, h)
		if got := shared.counters(home(60)); len(got) != 0 {
			t.Errorf("want no rule counting a request the fingerprint refused: %v", got)
		}
		if code := serve(t, h, storm.as(home(61), "/config.php")); code != 403 {
			t.Errorf("the bait with the banned fingerprint: want 403, got %d", code)
		}
		if code := serve(t, h, browsers[1].as(home(61), "/")); code != 403 {
			t.Errorf("the address's next request without the sign: want 403, got %d", code)
		}
		if code := serve(t, h, browsers[1].as(home(60), "/")); code != 200 {
			t.Errorf("an address the fingerprint alone refused: want 200, got %d", code)
		}
		if l := logs.FilterMessage("address banned").All(); len(l) != 1 || l[0].ContextMap()["ip"] != home(61) {
			t.Errorf("want one ban, of the bait's address: %v", l)
		}
	})
	t.Run("the half full", func(t *testing.T) {
		fixture(t)
		h, _ := provisioned(t, policy(2))
		serve(t, h, request("198.51.100.70", "/config.php"))
		flag(t, h)
		if code := serve(t, h, storm.as(home(62), "/config.php")); code != 403 {
			t.Errorf("the refused bait: want 403, got %d", code)
		}
		if got := shared.counters(home(62)); len(got) != 0 {
			t.Errorf("want no rule counting the refused bait: %v", got)
		}
		if code := serve(t, h, browsers[1].as(home(62), "/")); code != 200 {
			t.Errorf("with the traps full the address is not banned: want 200, got %d", code)
		}
	})
}

// A trap needs paths — without them it would ban every address on its first request — and takes no limit; a
// rule that is not a trap still needs one.
func TestValidateRefusesATrapWithoutPathsOrWithALimit(t *testing.T) {
	for _, c := range []struct{ rule, want string }{
		{`{"name": "t", "window": "1m", "trap": true}`, "without paths"},
		{`{"name": "t", "limit": 1, "window": "1m", "trap": true, "paths": ["^/\\.env"]}`, "limit goes without it"},
		{`{"name": "t", "window": "1m", "paths": ["^/\\.env"]}`, "must be at least 1"},
	} {
		var h Handler
		if err := json.Unmarshal([]byte(`{"duration": "24h", "rules": [`+c.rule+`]}`), &h); err != nil {
			t.Fatal(err)
		}
		h.MaxTracked, h.MaxFingerprints = 1, 1
		if err := h.Validate(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want %q, got %v", c.rule, c.want, err)
		}
	}
}

// Every robot's ranges file reads, holds its owner's list, and no two robots share a file.
func TestCrawlerRanges(t *testing.T) {
	ps := crawlerRanges()
	for f, at := range map[string]string{"common-crawlers.json": "66.249.66.1", "special-crawlers.json": "108.177.2.1", "bingbot.json": "40.77.167.10",
		"applebot.json": "17.241.208.161", "duckduckbot.json": "104.43.54.127"} {
		if len(ps[f]) < 10 {
			t.Errorf("%s: %d ranges", f, len(ps[f]))
		}
		if !slices.ContainsFunc(ps[f], func(p netip.Prefix) bool { return p.Contains(netip.MustParseAddr(at)) }) {
			t.Errorf("%s: want %s in its ranges", f, at)
		}
	}
	files := map[string]bool{}
	for _, c := range crawlers {
		if c.file != "" && files[c.file] {
			t.Errorf("%s is the file of two robots", c.file)
		}
		files[c.file] = true
	}
}

// dnsCalls counts the reverse lookups fakeDNS answered.
var dnsCalls int

// fakeDNS answers the lookups of crawler from a table, and nothing else: no test asks a real resolver.
// The answers kept from another test are gone.
func fakeDNS(t *testing.T) {
	t.Helper()
	ptr := map[string][]string{
		"192.0.2.10": {"spider-192-0-2-10.yandex.com."},
		"192.0.2.11": {"crawl.192-0-2-11.web.naver.com."},
		"192.0.2.12": {"baiduspider-192-0-2-12.crawl.baidu.com."},
		"192.0.2.13": {"192-0-2-13.applebot.apple.com."},
		"192.0.2.20": {"spider.yandex.com.evil.example."},
		"192.0.2.21": {"spider-21.yandex.ru."},
		"192.0.2.22": {"fakeyandex.com."},
	}
	a := map[string][]string{
		"spider-192-0-2-10.yandex.com":           {"192.0.2.10"},
		"crawl.192-0-2-11.web.naver.com":         {"192.0.2.11"},
		"baiduspider-192-0-2-12.crawl.baidu.com": {"192.0.2.12"},
		"192-0-2-13.applebot.apple.com":          {"192.0.2.13"},
		"spider.yandex.com.evil.example":         {"192.0.2.20"},
		"spider-21.yandex.ru":                    {"192.0.2.99"},
		"fakeyandex.com":                         {"192.0.2.22"},
	}
	wasAddr, wasIP := lookupAddr, lookupIP
	dnsCalls = 0
	lookupAddr = func(ctx context.Context, addr string) ([]string, error) {
		dnsCalls++
		if addr == "192.0.2.30" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		if n, ok := ptr[addr]; ok {
			return n, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: addr, IsNotFound: true}
	}
	lookupIP = func(_ context.Context, host string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, s := range a[host] {
			out = append(out, netip.MustParseAddr(s))
		}
		if len(out) == 0 {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		return out, nil
	}
	wasTimeout := dnsTimeout
	dnsTimeout = 50 * time.Millisecond
	dnsCache.Lock()
	dnsCache.m = map[string]dnsAnswer{}
	dnsCache.Unlock()
	t.Cleanup(func() { lookupAddr, lookupIP, dnsTimeout = wasAddr, wasIP, wasTimeout })
}

// The DNS is asked only for the bait, and once for an address: a page asked by a robot's name and a
// second bait from it ask nothing (boks#195).
func TestCrawlerAsksTheDNSForTheBaitOnce(t *testing.T) {
	fixture(t)
	h, _ := provisioned(t, trapPolicy)
	baidu := "Mozilla/5.0 (compatible; Baiduspider/2.0)"
	for range 3 {
		if code := serve(t, h, request("192.0.2.12", "/ru", "User-Agent", baidu)); code != 200 {
			t.Fatalf("a page: %d", code)
		}
	}
	if dnsCalls != 0 {
		t.Errorf("a page asked the DNS %d times", dnsCalls)
	}
	for range 2 {
		if code := serve(t, h, request("192.0.2.12", "/.env", "User-Agent", baidu)); code != 200 {
			t.Errorf("the bait from Baidu's robot: %d", code)
		}
	}
	if dnsCalls != 1 {
		t.Errorf("two baits from one address asked the DNS %d times, want 1", dnsCalls)
	}
	if code := serve(t, h, request("45.45.237.39", "/.env", "User-Agent", baidu)); code != 403 || dnsCalls != 2 {
		t.Errorf("a scanner by Baidu's name: %d, the DNS asked %d times", code, dnsCalls)
	}
}
