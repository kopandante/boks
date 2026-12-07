package gate

// Google's published ranges, as downloaded on the date each file's creationTime says, from
// https://developers.google.com/static/crawling/ipranges/ (the old search/apis/ipranges/ URLs redirect
// there): common-crawlers.json — Googlebot —, special-crawlers.json — AdsBot, which checks the landing
// pages of an ad, and Google's other crawlers bound to one product (todo#506) — and
// user-triggered-fetchers-google.json — Google's own fetchers a user asks for, Read Aloud among them. An
// address in any passes fetch_meta and alpn: by the address Google publishes, never by a User-Agent anyone
// can write. Only common-crawlers.json lets a token pass from a neighbouring address (googlePool, #138);
// it and special-crawlers.json spare an address the signatures, their ban, page_first and static_rhythm
// (spared, #151) — Google crawls from both, a user of Google points neither. The files are not
// interchangeable, and a prefix moved from one to another widens or narrows those exceptions. The files
// are Google's JSON compacted to one line (`curl -sL <url> | jq -c .`), the same data. The lists change
// rarely; a new download is a new image.

import (
	"embed"
	"encoding/json"
	"fmt"
	"net/netip"
	"sync"
)

//go:embed google/*.json
var googleFiles embed.FS

// googleRanges are the ranges of every file, by its name.
var googleRanges = sync.OnceValue(func() map[string][]netip.Prefix {
	ps, err := readGoogle()
	if err != nil {
		// The files are the image's own; a test reads them all (TestGoogleRanges).
		panic(err)
	}
	return ps
})

// googlebotFile is Google's common crawlers — Googlebot and its siblings (GoogleOther,
// Google-InspectionTool…) — googlebot.json before Google renamed it; userFetchersFile is the fetchers a
// user of Google asks for.
const (
	googlebotFile    = "common-crawlers.json"
	specialFile      = "special-crawlers.json"
	userFetchersFile = "user-triggered-fetchers-google.json"
)

func readGoogle() (map[string][]netip.Prefix, error) {
	entries, err := googleFiles.ReadDir("google")
	if err != nil {
		return nil, err
	}
	out := map[string][]netip.Prefix{}
	for _, e := range entries {
		b, err := googleFiles.ReadFile("google/" + e.Name())
		if err != nil {
			return nil, err
		}
		var f struct {
			Prefixes []struct {
				IPv4 string `json:"ipv4Prefix"`
				IPv6 string `json:"ipv6Prefix"`
			} `json:"prefixes"`
		}
		if err := json.Unmarshal(b, &f); err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		for _, p := range f.Prefixes {
			s := p.IPv4 + p.IPv6
			pr, err := netip.ParsePrefix(s)
			if err != nil || pr.Bits() == 0 {
				return nil, fmt.Errorf("%s: prefix %q", e.Name(), s)
			}
			out[e.Name()] = append(out[e.Name()], pr.Masked())
		}
	}
	for _, f := range []string{googlebotFile, specialFile} {
		if len(out[f]) == 0 {
			return nil, fmt.Errorf("no ranges in %s", f)
		}
	}
	return out, nil
}

// isGoogle says whether a is in Google's published ranges of Googlebot and its user-triggered fetchers.
func isGoogle(a netip.Addr) bool {
	for _, ps := range googleRanges() {
		if inRanges(ps, a) {
			return true
		}
	}
	return false
}

// isGooglebot says whether a is one of Google's common crawlers' addresses (googlebotFile), where
// Googlebot crawls: not a user-triggered fetcher's, which a user of Google programs himself — Apps
// Script among them.
func isGooglebot(a netip.Addr) bool { return inRanges(googleRanges()[googlebotFile], a) }

// isGoogleCrawler says whether a is where Google crawls: Googlebot's addresses or its special crawlers'
// (specialFile) — AdsBot came to cars.dbauto.kr from 66.249.92.0/24 and chrome-nofetch-plain banned it
// (todo#506).
func isGoogleCrawler(a netip.Addr) bool {
	return isGooglebot(a) || inRanges(googleRanges()[specialFile], a)
}
