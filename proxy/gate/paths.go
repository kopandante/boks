package gate

// Which paths the gate checks: request-gate's exemptions, gated prefixes and probe, on the path as
// Caddy and the apps resolve it, and the paths the two resolve differently, which are refused.

import (
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
)

const (
	tokenPath  = "/api/auth/token"
	healthPath = "/api/health"
)

// Exempt is one exemption: a path given exactly, a prefix, or a pattern on the cleaned path; for the
// Methods named, or for any when none are.
type Exempt struct {
	Exact   string   `json:"exact,omitempty"`
	Prefix  string   `json:"prefix,omitempty"`
	Regex   string   `json:"regex,omitempty"`
	Methods []string `json:"methods,omitempty"`
}

// defaultExempt are every site's: SECURITY_DEFAULTS.exemptPaths and UNSIGNED_API_PREFIXES — the token's
// own issue, the env check, and the routes with an authorization of their own.
var defaultExempt = []Exempt{
	{Exact: tokenPath},
	{Exact: "/api/env-check"},
	{Prefix: "/api/admin/"},
	{Prefix: "/api/auth/"},
}

type exemptRule struct {
	Exempt
	re *regexp.Regexp
}

func compileExempt(list []Exempt) ([]exemptRule, error) {
	var out []exemptRule
	for i, e := range list {
		n := 0
		for _, s := range []string{e.Exact, e.Prefix, e.Regex} {
			if s != "" {
				n++
			}
		}
		if n != 1 {
			return nil, fmt.Errorf("[%d]: one of exact, prefix and regex", i)
		}
		r := exemptRule{Exempt: e}
		if e.Regex != "" {
			re, err := regexp.Compile(e.Regex)
			if err != nil {
				return nil, fmt.Errorf("[%d]: %w", i, err)
			}
			r.re = re
		} else if !strings.HasPrefix(e.Exact+e.Prefix, "/api/") {
			return nil, fmt.Errorf("[%d]: %q is not under /api/, where the gate checks", i, e.Exact+e.Prefix)
		}
		out = append(out, r)
	}
	return out, nil
}

// nextDataPrefix is where Next.js serves the data of pages-router pages, /_next/data/<build id>/….json.
// Next.js unwraps such a URL into a route by rules of its own — the root's /index, a leading /index/,
// a data URL inside a data URL — and dispatches an API route by it too, which the gate, judging the
// path it sees, would take for a file of Next.js. Every site under the gate is an App Router app: no
// page of theirs is ever fetched this way, so the gate refuses the prefix whole rather than follow
// Next.js's unwrapping rule by rule. A site with pages-router pages under a group would see its
// navigations refused — loudly, at once — not an API left open.
const nextDataPrefix = "/_next/data/"

// nextData says whether a cleaned path is under Next.js's data URLs.
func nextData(p string) bool { return strings.HasPrefix(p+"/", nextDataPrefix) }

// underPrefix is request-gate's prefix: the paths that start with it, and its root without the slash
// it ends in — /api/encar/ covers /api/encar too, not /api/encarx.
func underPrefix(p, prefix string) bool {
	return strings.HasPrefix(p, prefix) || p == strings.TrimSuffix(prefix, "/")
}

// gatesHealth says whether the group's gated names the probe itself, as pakim's site keeps it closed
// (boks#110). A wider prefix, /api/, does not: a group that has one keeps its probe open to the monitors that
// ask it from outside. boks's own check at a deploy asks the container, not the proxy, and meets no gate.
func (h *Handler) gatesHealth() bool {
	return slices.ContainsFunc(h.Gated, func(g string) bool { return strings.TrimSuffix(g, "/") == healthPath })
}

// exempted says whether a request on p goes without a token. A gated prefix wins over every exemption.
func (h *Handler) exempted(p, method string) bool {
	if slices.ContainsFunc(h.Gated, func(g string) bool { return underPrefix(p, g) }) {
		return false
	}
	for _, e := range h.exempt {
		if len(e.Methods) > 0 && !slices.Contains(e.Methods, method) {
			continue
		}
		switch {
		case e.Exact != "" && p == e.Exact,
			e.Prefix != "" && underPrefix(p, e.Prefix),
			e.re != nil && e.re.MatchString(p):
			return true
		}
	}
	return false
}

// unclean finds a path that Go and the app would resolve to different routes. Go decodes %2F and %5C
// into the path and keeps a backslash as a character, where the WHATWG URL of Next.js keeps the escapes
// as part of a segment and reads a backslash as a slash; and Go's path.Clean drops an empty segment
// before `..`, which WHATWG pops instead. With a dot segment in the path any of them moves where `..`
// lands — /p%2fq/../api/encar is /p/api/encar to Go and /api/encar to Next.js, /api/encar//../admin
// the other way round — so such a path is refused on any route, a page's included. Without one, a path
// that is under /api/ to either reading is refused too: the gate would judge a route the app never
// serves (/api/auth%2Ftoken is the token's issue to Go, nothing to Next.js), or miss one it does
// (/api\encar is /api/encar to Next.js). An escaped letter, digit or -._~ is a third: Next.js matches
// static segments escaped, so /api/%61dmin/x is the exempt /api/admin/x to Go and a dynamic sibling
// route to Next.js. Browsers send none of these.
var escapedUnreserved = regexp.MustCompile(`%(2d|2e|3[0-9]|[46][1-9a-f]|[57][0-9a]|5f|7e)`)

func unclean(u *url.URL) bool {
	esc := strings.ToLower(u.EscapedPath())
	backslash := strings.Contains(u.Path, `\`)
	if !backslash && !strings.Contains(u.Path, "//") && !strings.Contains(esc, "%2f") && !strings.Contains(esc, "%5c") && !escapedUnreserved.MatchString(esc) {
		return false
	}
	slashed := strings.ReplaceAll(u.Path, `\`, "/")
	for _, seg := range strings.Split(slashed, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return strings.HasPrefix(path.Clean(slashed), "/api/") || strings.HasPrefix(path.Clean(u.Path), "/api/")
}

// sameOrigin is request-gate's check on the token's issue: the Origin, or the Referer without one,
// names the request's own host — else the token would go to another site's page. The Host is read
// with the source's scheme: Instagram's in-app browser sends `site:443`, which is `site` to https.
func sameOrigin(r *http.Request) bool {
	source := r.Header.Get("Origin")
	if source == "" {
		source = r.Header.Get("Referer")
	}
	if r.Host == "" || source == "" {
		return false
	}
	u, err := url.Parse(source)
	if err != nil || u.Host == "" {
		return false
	}
	return originHost(u) == originHost(&url.URL{Scheme: u.Scheme, Host: r.Host})
}

// originHost is a URL's host as WHATWG writes it: lowercase, without the scheme's default port.
func originHost(u *url.URL) string {
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port == "" || (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		return host
	}
	return host + ":" + port
}
