package key

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Read is a partner's access to a gate group: the methods, GET and HEAD unless given, and the patterns of the
// cleaned path its keys open. It is the group's `bearer` as the gate's handler takes it, and boks gives the
// same object to the matcher (internal/proxy, keyMatches): what a filter leaves out and what the gate lets
// in is one decision, made here. Told apart in two places, they disagreed on a trailing slash, and a partner
// with a valid key was banned (boks#253).
type Read struct {
	Paths   []string `json:"paths"`
	Methods []string `json:"methods,omitempty"`
	Digests []string `json:"digests"`
}

// Reader is a Read ready to judge requests.
type Reader struct {
	paths   []*regexp.Regexp
	methods []string
	digests Digests
}

// Compile compiles the patterns and decodes the digests; at least one of each.
func (b *Read) Compile() (*Reader, error) {
	out := &Reader{methods: b.Methods}
	if len(out.methods) == 0 {
		out.methods = []string{http.MethodGet, http.MethodHead}
	}
	if len(b.Paths) == 0 {
		return nil, errors.New("paths: at least one")
	}
	for _, p := range b.Paths {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("paths: %w", err)
		}
		out.paths = append(out.paths, re)
	}
	var err error
	out.digests, err = Decode(b.Digests)
	return out, err
}

// Admits says whether r is a partner's read: a path the gate does not refuse as unclean, its method, its
// cleaned path, then its key.
func (b *Reader) Admits(r *http.Request) bool {
	if !slices.Contains(b.methods, r.Method) || Unclean(r.URL) {
		return false
	}
	p := path.Clean(r.URL.Path)
	return slices.ContainsFunc(b.paths, func(re *regexp.Regexp) bool { return re.MatchString(p) }) &&
		b.digests.Hold(r, "Authorization")
}

// Unclean finds a path that Go and the app would resolve to different routes. Go decodes %2F and %5C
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

func Unclean(u *url.URL) bool {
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
