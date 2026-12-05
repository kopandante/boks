package ban

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// The ranges Google and Bing publish for their robots, as downloaded on the date each file's
// creationTime says: common-crawlers.json (Googlebot and its siblings; the gate's copy, the same file) and
// special-crawlers.json (AdsBot, Mediapartners) from https://developers.google.com/static/crawling/ipranges/,
// bingbot.json from
// https://www.bing.com/toolbox/bingbot.json, applebot.json from https://search.developer.apple.com/applebot.json,
// duckduckbot.json from https://duckduckgo.com/duckduckbot.json. The lists change rarely; a new download is
// a new image.
//
//go:embed crawlers/*.json
var crawlerFiles embed.FS

// crawlers are the search engines' robots a trap never bans, by User-Agent. A robot follows any link it
// finds, and a page linking /wp-login.php of one of our sites would take the site out of the index for
// the ban. A name alone spares nothing: a scanner calls itself Baiduspider or YandexBot as easily as
// Googlebot (45.45.237.39 on hb-sites, 03.12, boks#195). The robot is known by its owner's word — its
// address in the ranges the owner publishes, or the name its address resolves to back under the owner's
// domains, resolving forward to the address again, as each owner tells to check. A robot whose owner
// publishes neither — Daum's Daumoa — is not spared.
var crawlers = []struct {
	name *regexp.Regexp
	file string // its owner's ranges in crawlerFiles, if any
	// domains are the owner's, a name under which, from the address and back, is the robot (dnsVerified):
	// Yandex https://yandex.com/support/webmaster/en/robot-workings/check-yandex-robots.html, Naver
	// https://searchadvisor.naver.com/guide/seo-basic-firewall, Apple https://support.apple.com/en-us/119829,
	// Baidu https://help.baidu.com/question?prod_id=99&class=476&id=2996.
	domains []string
}{
	{regexp.MustCompile(`(?i)\b(googlebot|google-inspectiontool|storebot-google|googleother)\b`), "common-crawlers.json", nil},
	{regexp.MustCompile(`(?i)\b(adsbot-google|mediapartners-google)\b`), "special-crawlers.json", nil},
	{regexp.MustCompile(`(?i)\b(bingbot|bingpreview|msnbot|adidxbot)\b`), "bingbot.json", nil},
	{regexp.MustCompile(`(?i)\bapplebot\b`), "applebot.json", []string{"applebot.apple.com"}},
	{regexp.MustCompile(`(?i)\bduckduckbot\b`), "duckduckbot.json", nil},
	{regexp.MustCompile(`(?i)\byandex(bot|images|mobilebot|video|media|renderresourcesbot|accessibilitybot)\b`), "", []string{"yandex.ru", "yandex.net", "yandex.com"}},
	{regexp.MustCompile(`(?i)\byeti\b`), "", []string{"naver.com"}},
	{regexp.MustCompile(`(?i)\bbaiduspider\b`), "", []string{"baidu.com", "baidu.jp"}},
}

// crawlerRanges are the ranges of every file, by its name.
var crawlerRanges = sync.OnceValue(func() map[string][]netip.Prefix {
	ps, err := readCrawlers()
	if err != nil {
		// The files are the image's own; a test reads them all (TestCrawlerRanges).
		panic(err)
	}
	return ps
})

func readCrawlers() (map[string][]netip.Prefix, error) {
	out := map[string][]netip.Prefix{}
	for _, c := range crawlers {
		if c.file == "" {
			continue
		}
		b, err := crawlerFiles.ReadFile("crawlers/" + c.file)
		if err != nil {
			return nil, err
		}
		var doc struct {
			Prefixes []struct {
				V4 string `json:"ipv4Prefix"`
				V6 string `json:"ipv6Prefix"`
			} `json:"prefixes"`
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			return nil, fmt.Errorf("%s: %w", c.file, err)
		}
		for _, p := range doc.Prefixes {
			s := p.V4 + p.V6
			pf, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("%s: %q: %w", c.file, s, err)
			}
			out[c.file] = append(out[c.file], pf.Masked())
		}
		if len(out[c.file]) == 0 {
			return nil, fmt.Errorf("%s: no ranges", c.file)
		}
	}
	return out, nil
}

// crawler says whether r is a search engine's robot a trap spares from addr, and by what: "range" when
// addr is in its owner's ranges, "dns" when it resolves to a name under its owner's domains and back. A
// User-Agent naming several robots is spared by any of them. Only a request a trap would count asks it,
// and the DNS only for a robot's name outside the ranges, once an address a while (dnsVerified).
func crawler(r *http.Request, addr netip.Addr) (string, bool) {
	ua := r.UserAgent()
	if ua == "" {
		return "", false
	}
	for _, c := range crawlers {
		if !c.name.MatchString(ua) {
			continue
		}
		if c.file != "" && slices.ContainsFunc(crawlerRanges()[c.file], func(p netip.Prefix) bool { return p.Contains(addr) }) {
			return "range", true
		}
		if len(c.domains) > 0 && dnsVerified(r.Context(), addr, c.domains) {
			return "dns", true
		}
	}
	return "", false
}

// The resolver crawler asks; a test puts its own.
var (
	lookupAddr = net.DefaultResolver.LookupAddr
	lookupIP   = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
)

// dnsTimeout bounds both lookups of one check: the bait request waits for them.
var dnsTimeout = 2 * time.Second

const (
	// A robot's address keeps its name for a day; a scanner's is asked again after an hour, and a failed
	// lookup counts as a scanner's, so a resolver that is down spares no one.
	dnsKeepYes = 24 * time.Hour
	dnsKeepNo  = time.Hour
	// dnsKept bounds the answers kept: past it the cache starts over.
	dnsKept = 10000
)

type dnsAnswer struct {
	ok    bool
	until time.Time
}

var dnsCache = struct {
	sync.Mutex
	m map[string]dnsAnswer
}{m: map[string]dnsAnswer{}}

// dnsVerified says whether addr resolves to a name under one of domains, and that name back to addr: the
// check Yandex, Naver, Apple and Baidu tell webmasters to make. The answer is kept a while per address
// and domains.
func dnsVerified(ctx context.Context, addr netip.Addr, domains []string) bool {
	key := addr.String() + " " + strings.Join(domains, ",")
	now := time.Now()
	dnsCache.Lock()
	a, ok := dnsCache.m[key]
	dnsCache.Unlock()
	if ok && now.Before(a.until) {
		return a.ok
	}
	ctx, cancel := context.WithTimeout(ctx, dnsTimeout)
	defer cancel()
	yes := resolvesBack(ctx, addr, domains)
	keep := dnsKeepNo
	if yes {
		keep = dnsKeepYes
	}
	dnsCache.Lock()
	if len(dnsCache.m) >= dnsKept {
		dnsCache.m = map[string]dnsAnswer{}
	}
	dnsCache.m[key] = dnsAnswer{ok: yes, until: now.Add(keep)}
	dnsCache.Unlock()
	return yes
}

func resolvesBack(ctx context.Context, addr netip.Addr, domains []string) bool {
	names, err := lookupAddr(ctx, addr.String())
	if err != nil {
		return false
	}
	for _, n := range names {
		n = strings.ToLower(strings.TrimSuffix(n, "."))
		if !slices.ContainsFunc(domains, func(d string) bool { return strings.HasSuffix(n, "."+d) }) {
			continue
		}
		ips, err := lookupIP(ctx, n)
		if err != nil {
			continue
		}
		if slices.ContainsFunc(ips, func(ip netip.Addr) bool { return ip.Unmap() == addr.Unmap() }) {
			return true
		}
	}
	return false
}

// spared is crawler for r from its client's address.
func spared(r *http.Request) bool {
	addr, ok := clientAddr(r)
	if !ok {
		return false
	}
	_, ok = crawler(r, addr)
	return ok
}

// opened says whether a person opened r in the browser themselves — typed it, or followed a link from a
// mail or chat application, which hands the address to the browser with no page behind it: Fetch
// Metadata says none for the site, a navigation, a document. A trap does not count it, as it does not
// count a cross-site request: anyone can send a person the link. Only the top-level navigation is left
// out: a scanner on a real browser that loads the bait any other way — fetch, an image, a frame — sends
// another mode or destination and is counted. One that navigates to it as a person would is not.
func opened(r *http.Request) bool {
	h := r.Header
	return strings.EqualFold(h.Get("Sec-Fetch-Site"), "none") && strings.EqualFold(h.Get("Sec-Fetch-Mode"), "navigate") &&
		strings.EqualFold(h.Get("Sec-Fetch-Dest"), "document")
}
