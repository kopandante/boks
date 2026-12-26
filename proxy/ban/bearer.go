package ban

// A partner's read by key: a gate group's Bearer (proxy/gate, bearer.go) on the hosts of the group's app,
// which boks hands the ban beside the gate's handler. The owner sells that read, and the partner's
// server reads at a pace no visitor's browser keeps: counted, it would be banned on every host of the
// server for the ban's duration. So a request the key lets in is neither counted nor flagged nor
// refused for its address's ban.
// The key is checked as the gate checks it, by the SHA-256 of the token among the group's digests (proxy/key) —
// a header alone would let any scraper out of the ban by writing `Authorization: Bearer x`.
//
// A boks since #188 writes no keys here: its routes leave a request with a valid key out of the ban whole,
// deny_ranges included (internal/proxy, keyMatches). This is for the config of an older boks or policy, where
// deny_ranges stays stronger than a key.

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/kopandante/boks/proxy/key"
)

// Bearer is one gate group's partner access as boks writes it for the ban: the hosts of the group's
// app — exact, or a wildcard of one label — and the group's read, judged as its gate judges it (key.Read).
type Bearer struct {
	Hosts []string `json:"hosts"`
	key.Read
}

type bearer struct {
	hosts []string
	read  *key.Reader
}

// compile is b with its hosts lowercase and its read ready to judge requests.
func (b *Bearer) compile() (*bearer, error) {
	if len(b.Hosts) == 0 {
		return nil, errors.New("hosts: at least one")
	}
	read, err := b.Read.Compile()
	if err != nil {
		return nil, err
	}
	out := &bearer{read: read}
	for _, h := range b.Hosts {
		out.hosts = append(out.hosts, strings.ToLower(h))
	}
	return out, nil
}

// admits says whether r is a read the group's key lets in, on one of its hosts.
func (b *bearer) admits(r *http.Request) bool {
	return slices.ContainsFunc(b.hosts, hostIs(r.Host)) && b.read.Admits(r)
}

// hostIs matches a host of the policy against the request's Host, without its port and the root's dot,
// in any case: exactly, or as Caddy's wildcard does — one label in place of the star.
func hostIs(requested string) func(string) bool {
	h := strings.ToLower(requested)
	if i := strings.LastIndexByte(h, ':'); i >= 0 && !strings.Contains(h[i:], "]") {
		h = h[:i]
	}
	h = strings.TrimSuffix(h, ".")
	return func(host string) bool {
		suffix, wild := strings.CutPrefix(host, "*")
		if !wild {
			return h == host
		}
		label, ok := strings.CutSuffix(h, suffix)
		return ok && label != "" && !strings.Contains(label, ".")
	}
}

// keyed says whether r is a partner's read one of the handler's keys lets in.
func (h *Handler) keyed(r *http.Request) bool {
	return slices.ContainsFunc(h.bearers, func(b *bearer) bool { return b.admits(r) })
}
