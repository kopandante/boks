// Package key is the check of an API key the proxy's modules share: a header's token whose SHA-256 is
// among the digests given, never the token itself. The gate asks it of a partner's Bearer, the ban of the
// same for a policy an older boks applied, and http.matchers.boks_key of any request, for the filters a
// valid key passes by (internal/proxy, keyMatches; boks#188).
package key

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func init() { caddy.RegisterModule(Matcher{}) }

var bearerScheme = regexp.MustCompile(`(?i)^bearer\s+`)

// Digests are the SHA-256 of the keys let in.
type Digests [][]byte

// Decode reads digests written in hex; at least one.
func Decode(digests []string) (Digests, error) {
	if len(digests) == 0 {
		return nil, errors.New("digests: at least one")
	}
	var out Digests
	for i, d := range digests {
		raw, err := hex.DecodeString(d)
		if err != nil || len(raw) != sha256.Size {
			return nil, fmt.Errorf("digests[%d]: not the hex of a SHA-256", i)
		}
		out = append(out, raw)
	}
	return out, nil
}

// Hold says whether r brings one of the keys in header: its whole value, or in Authorization the token
// after Bearer. A header sent twice brings none — which of the two is meant, the app behind may read
// otherwise. Every digest is compared, in constant time.
func (ds Digests) Hold(r *http.Request, header string) bool {
	values := r.Header.Values(header)
	if len(values) != 1 {
		return false
	}
	presented := values[0]
	if strings.EqualFold(header, "Authorization") {
		scheme := bearerScheme.FindString(presented)
		if scheme == "" {
			return false
		}
		presented = presented[len(scheme):]
	}
	if presented = strings.TrimSpace(presented); presented == "" {
		return false
	}
	sum := sha256.Sum256([]byte(presented))
	match := 0
	for _, d := range ds {
		match |= subtle.ConstantTimeCompare(sum[:], d)
	}
	return match == 1
}

// Matcher is http.matchers.boks_key, one of two: a request that brings in Header a key whose digest is among
// Digests, whatever its path, or — Bearer, a gate group's own — a read that group's gate lets in by its key.
type Matcher struct {
	Header  string   `json:"header,omitempty"`
	Digests []string `json:"digests,omitempty"`
	Bearer  *Read    `json:"bearer,omitempty"`

	digests Digests
	bearer  *Reader
}

// CaddyModule returns the Caddy module information.
func (Matcher) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.matchers.boks_key", New: func() caddy.Module { return new(Matcher) }}
}

// Provision decodes the digests.
func (m *Matcher) Provision(caddy.Context) error {
	var err error
	if m.Bearer != nil {
		if m.Header != "" || len(m.Digests) > 0 {
			return errors.New("bearer goes without header and digests")
		}
		m.bearer, err = m.Bearer.Compile()
		return err
	}
	if m.Header == "" {
		return errors.New("header: required")
	}
	m.digests, err = Decode(m.Digests)
	return err
}

// MatchWithError says whether r brings a valid key.
func (m *Matcher) MatchWithError(r *http.Request) (bool, error) {
	if m.bearer != nil {
		return m.bearer.Admits(r), nil
	}
	return m.digests.Hold(r, m.Header), nil
}

// Interface guards.
var (
	_ caddy.Provisioner                 = (*Matcher)(nil)
	_ caddyhttp.RequestMatcherWithError = (*Matcher)(nil)
)
