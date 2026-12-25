package gate

import (
	"net/netip"
	"testing"
	"time"
)

// adsbotUA is AdsBot-Google-Mobile as it came to cars.dbauto.kr from 66.249.92.0/24 (todo#506): Chrome's
// name on HTTP/1.1, gzip, deflate, br and no Fetch Metadata — the shape of chrome-nofetch-plain.
const adsbotUA = "Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.7390.122 Mobile Safari/537.36 (compatible; AdsBot-Google-Mobile; +http://www.google.com/mobile/adsbot.html)"

// chrome-nofetch-plain of dbauto, as the policy writes it, refuses and bans no request from Google's
// special crawlers' addresses, and refuses and bans the same headers from anywhere else — Google's
// user-triggered fetchers among them, whatever name the request gives.
func TestGoogleSpecialCrawlers(t *testing.T) {
	sig := Signature{Name: "chrome-nofetch-plain", Mode: "enforce", Headers: []HeaderPattern{
		{Name: "user-agent", Pattern: `Chrome/1(2[4-9]|[3-9][0-9])\.`},
		{Name: "accept-encoding", Pattern: `^gzip, deflate, br$`},
		{Name: "sec-fetch-dest", Pattern: `^$`},
	}}
	for _, c := range []struct {
		name, ua, ip string
		want         int
	}{
		{"AdsBot from 66.249.92.41", adsbotUA, "66.249.92.41", 200},
		{"AdsBot from 66.249.92.96, once exempt by address in the policy", adsbotUA, "66.249.92.96", 200},
		{"AdsBot's name from elsewhere", adsbotUA, "198.51.100.7", 403},
		{"AdsBot's name from a user-triggered fetcher of Google", adsbotUA, "66.249.83.1", 403},
		{"Chrome's name from elsewhere", stormUA, "198.51.100.7", 403},
	} {
		now := time.Now()
		h := signing(t, &now, sig)
		r := client{ua: c.ua, ip: c.ip}.request(h, "GET", "/ru/heydealer/cars/et4dnXD2")
		r.Header.Set("Accept-Encoding", "gzip, deflate, br")
		w := serve(t, h, r)
		banned := h.bans.banned(h.Name, netip.MustParseAddr(c.ip), c.ua, now)
		if w.Code != c.want || banned != (c.want == 403) {
			t.Errorf("%s: %d, banned %v, want %d", c.name, w.Code, banned, c.want)
		}
	}
}
