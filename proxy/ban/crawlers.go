package ban

import (
	"embed"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
)

// The ranges Google and Bing publish for their robots, as downloaded on the date each file's
// creationTime says: common-crawlers.json (Googlebot and its siblings; the gate's copy, the same file) and
// special-crawlers.json (AdsBot, Mediapartners) from https://developers.google.com/static/crawling/ipranges/,
// bingbot.json from
// https://www.bing.com/toolbox/bingbot.json. The lists change rarely; a new download is a new image.
//
//go:embed crawlers/*.json
var crawlerFiles embed.FS

// crawlers are the search engines' robots a trap never bans, by User-Agent. A robot follows any link it
// finds, and a page linking /wp-login.php of one of our sites would take the site out of the index for
// the ban. Where its owner publishes the robot's ranges, the name is spared only from an address in them
// — a scanner calling itself Googlebot is banned as any other; the rest are spared by the name alone.
var crawlers = []struct {
	name *regexp.Regexp
	file string // its owner's ranges in crawlerFiles; none — spared by the name
}{
	{regexp.MustCompile(`(?i)\b(googlebot|google-inspectiontool|storebot-google|googleother)\b`), "common-crawlers.json"},
	{regexp.MustCompile(`(?i)\b(adsbot-google|mediapartners-google)\b`), "special-crawlers.json"},
	{regexp.MustCompile(`(?i)\b(bingbot|bingpreview|msnbot|adidxbot)\b`), "bingbot.json"},
	{regexp.MustCompile(`(?i)\b(yandex(bot|images|mobilebot|video|media|renderresourcesbot|accessibilitybot)|yeti|daumoa|duckduckbot|applebot|baiduspider)\b`), ""},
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

// crawler says whether r is a search engine's robot a trap spares from addr, and by what: "range" for a
// robot whose owner publishes its ranges and addr is in them, "name" for one whose owner does not. A
// User-Agent naming several robots is spared by any of them.
func crawler(r *http.Request, addr netip.Addr) (string, bool) {
	ua := r.UserAgent()
	if ua == "" {
		return "", false
	}
	for _, c := range crawlers {
		if !c.name.MatchString(ua) {
			continue
		}
		if c.file == "" {
			return "name", true
		}
		for _, p := range crawlerRanges()[c.file] {
			if p.Contains(addr) {
				return "range", true
			}
		}
	}
	return "", false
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
