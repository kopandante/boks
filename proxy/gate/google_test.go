package gate

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// adsbotUA is AdsBot-Google-Mobile as it came to cars.dbauto.kr from 66.249.92.x (todo#506): Chrome's
// name on HTTP/1.1, gzip, deflate, br and no Fetch Metadata — the shape of chrome-nofetch-plain.
const adsbotUA = "Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.7390.122 Mobile Safari/537.36 (compatible; AdsBot-Google-Mobile; +http://www.google.com/mobile/adsbot.html)"

// adsbotIP is one of Google's rate-limited proxies, outside common-crawlers.json.
const adsbotIP = "66.249.92.41"

// The tests never ask real DNS: in the process's Google store every address of 66.249.92.0/24 is
// rate-limited-proxy-<a-b-c-d>.google.com both ways, as in Google's DNS, and any other has no name.
func init() {
	proxies := netip.MustParsePrefix("66.249.92.0/24")
	sharedGoogle = newDNSStore(&fakeDNS{
		ptr: func(a netip.Addr) ([]string, error) {
			if proxies.Contains(a) {
				return []string{"rate-limited-proxy-" + strings.ReplaceAll(a.String(), ".", "-") + ".google.com."}, nil
			}
			return nil, notFound
		},
		fwd: func(n string) ([]netip.Addr, error) {
			if s, ok := strings.CutPrefix(strings.TrimSuffix(n, ".google.com"), "rate-limited-proxy-"); ok {
				if a, err := netip.ParseAddr(strings.ReplaceAll(s, "-", ".")); err == nil {
					return []netip.Addr{a}, nil
				}
			}
			return nil, notFound
		},
	}, googleDomains)
}

// A request with the scraper's headers under the name of one of Google's crawlers passes the signatures
// and is banned by none when its address's reverse name is Google's and resolves back to it; with any
// other answer of DNS, a resolver that fails among them, it is refused and banned as before (todo#506).
func TestGoogleRobotByDNS(t *testing.T) {
	const ip = "203.0.113.9"
	readAloudUA := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36 Google-Read-Aloud"
	cases := []struct {
		name, ua string
		dns      *fakeDNS
		want     int
		ptrs     int32
	}{
		{"AdsBot from google.com", adsbotUA, static(map[string][]string{"rate-limited-proxy-203-0-113-9.google.com.": {ip}}, nil), 200, 1},
		{"Googlebot from googlebot.com, upper case", googleUA, static(map[string][]string{"CRAWL-203-0-113-9.GOOGLEBOT.COM.": {ip}}, nil), 200, 1},
		{"Mediapartners from geo.googlebot.com", "Mozilla/5.0 (compatible; Mediapartners-Google/2.1; +http://www.google.com/bot.html)", static(map[string][]string{"geo-crawl-203-0-113-9.geo.googlebot.com": {"192.0.2.1", ip}}, nil), 200, 1},
		{"AdsBot, a foreign name", adsbotUA, static(map[string][]string{"proxy.google.com.evil.net.": {ip}}, nil), 403, 1},
		{"AdsBot, a name ending in google.com but not its domain", adsbotUA, static(map[string][]string{"notgoogle.com.": {ip}}, nil), 403, 1},
		{"AdsBot, Google's name resolving to another address", adsbotUA, static(map[string][]string{"proxy.google.com.": {"66.249.92.42"}}, nil), 403, 1},
		{"AdsBot from googleusercontent.com (Apps Script)", adsbotUA, static(map[string][]string{"x.gae.googleusercontent.com.": {ip}}, nil), 403, 1},
		{"AdsBot, no reverse name", adsbotUA, static(nil, notFound), 403, 1},
		{"AdsBot, the resolver times out: no one spared", adsbotUA, static(nil, timeout), 403, 1},
		{"AdsBot, the resolver fails: no one spared", adsbotUA, static(nil, errors.New("connection refused")), 403, 1},
		{"a browser's name from Google's proxy: no DNS", stormUA, static(map[string][]string{"proxy.google.com.": {ip}}, nil), 403, 0},
		{"Read Aloud from google.com: a fetcher, no DNS", readAloudUA, static(map[string][]string{"google-proxy-203-0-113-9.google.com.": {ip}}, nil), 403, 0},
	}
	for _, c := range cases {
		now := time.Now()
		h := signing(t, &now, scraperSig)
		h.google = newDNSStore(c.dns, googleDomains)
		r := browserClient(c.ua, ip).request(h, "GET", "/ru/encar/43035250")
		r.Header.Set("Accept-Encoding", scraperAE)
		w := serve(t, h, r)
		banned := h.bans.banned(h.Name, netip.MustParseAddr(ip), now)
		if w.Code != c.want || banned != (c.want == 403) || c.dns.ptrs.Load() != c.ptrs {
			t.Errorf("%s: %d, banned %v, %d reverse lookups", c.name, w.Code, banned, c.dns.ptrs.Load())
		}
	}
}

// chrome-nofetch-plain of dbauto, as the policy writes it, refuses AdsBot from a confirmed address no
// more, and still refuses the same headers under Chrome's name — from Google's proxy too.
func TestGoogleRobotChromeNofetchPlain(t *testing.T) {
	sig := Signature{Name: "chrome-nofetch-plain", Mode: "enforce", Headers: []HeaderPattern{
		{Name: "user-agent", Pattern: `Chrome/1(2[4-9]|[3-9][0-9])\.`},
		{Name: "accept-encoding", Pattern: `^gzip, deflate, br$`},
		{Name: "sec-fetch-dest", Pattern: `^$`},
	}}
	for _, c := range []struct {
		name, ua, ip string
		want         int
	}{
		{"AdsBot from Google's proxy", adsbotUA, adsbotIP, 200},
		{"AdsBot's name from elsewhere", adsbotUA, "198.51.100.7", 403},
		{"Chrome's name from Google's proxy", stormUA, adsbotIP, 403},
		{"Chrome's name from elsewhere", stormUA, "198.51.100.7", 403},
	} {
		now := time.Now()
		h := signing(t, &now, sig)
		r := client{ua: c.ua, ip: c.ip}.request(h, "GET", "/ru/heydealer/cars/et4dnXD2")
		r.Header.Set("Accept-Encoding", "gzip, deflate, br")
		if w := serve(t, h, r); w.Code != c.want {
			t.Errorf("%s: %d, want %d", c.name, w.Code, c.want)
		}
	}
}
