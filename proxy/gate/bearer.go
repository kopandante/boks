package gate

// A partner's server reading the catalog by Bearer token, as glavdoroga's encar-bearer.ts lets it:
// GET and HEAD on the paths given, the token's SHA-256 among the group's digests. A Bearer that does
// not match is no exemption — the request goes to the token check like any other.

import (
	"fmt"
	"net/http"
	"path"
	"regexp"
	"slices"

	"github.com/kopandante/boks/proxy/key"
)

// Bearer is the group's partner access: Digests are the hex SHA-256 of the tokens, never the tokens.
type Bearer struct {
	Paths   []string `json:"paths"`
	Methods []string `json:"methods,omitempty"`
	Digests []string `json:"digests"`
}

type bearer struct {
	paths   []*regexp.Regexp
	methods []string
	digests key.Digests
}

func (b *Bearer) compile() (*bearer, error) {
	out := &bearer{methods: b.Methods}
	if len(out.methods) == 0 {
		out.methods = []string{http.MethodGet, http.MethodHead}
	}
	if len(b.Paths) == 0 {
		return nil, fmt.Errorf("paths: at least one")
	}
	for _, p := range b.Paths {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("paths: %w", err)
		}
		out.paths = append(out.paths, re)
	}
	var err error
	out.digests, err = key.Decode(b.Digests)
	return out, err
}

// admits says whether the request is a partner's read: its method and cleaned path p, then its key.
func (b *bearer) admits(r *http.Request, p string) bool {
	return slices.Contains(b.methods, r.Method) &&
		slices.ContainsFunc(b.paths, func(re *regexp.Regexp) bool { return re.MatchString(p) }) &&
		b.digests.Hold(r, "Authorization")
}

// keyed says whether r is a partner's read the group's Bearer lets in, on its cleaned path.
func (h *Handler) keyed(r *http.Request) bool {
	return h.bearer != nil && h.bearer.admits(r, path.Clean(r.URL.Path))
}
