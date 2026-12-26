package key

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
)

var secret = strings.Repeat("k", 40)

func digestOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// Only a request bringing one valid key matches: not a header alone, another key, the key's digest, a key
// in another header or sent twice.
func TestOnlyAValidKeyMatches(t *testing.T) {
	for _, c := range []struct {
		name, header string
		sent         http.Header
		want         bool
	}{
		{"the key", "X-Cars-Key", http.Header{"X-Cars-Key": {secret}}, true},
		{"the key with blanks around", "x-cars-key", http.Header{"X-Cars-Key": {" " + secret + " "}}, true},
		{"no header", "X-Cars-Key", http.Header{}, false},
		{"an empty one", "X-Cars-Key", http.Header{"X-Cars-Key": {" "}}, false},
		{"another key", "X-Cars-Key", http.Header{"X-Cars-Key": {secret + "k"}}, false},
		{"the digest", "X-Cars-Key", http.Header{"X-Cars-Key": {digestOf(secret)}}, false},
		{"another header", "X-Cars-Key", http.Header{"X-Api-Key": {secret}}, false},
		{"twice", "X-Cars-Key", http.Header{"X-Cars-Key": {secret, secret}}, false},
		{"a Bearer", "Authorization", http.Header{"Authorization": {"bearer  " + secret}}, true},
		{"Authorization without its scheme", "Authorization", http.Header{"Authorization": {secret}}, false},
		{"an empty Bearer", "Authorization", http.Header{"Authorization": {"Bearer "}}, false},
		{"a scheme in another header", "X-Cars-Key", http.Header{"X-Cars-Key": {"Bearer " + secret}}, false},
	} {
		m := &Matcher{Header: c.header, Digests: []string{strings.Repeat("0", 64), digestOf(secret)}}
		if err := m.Provision(caddy.Context{}); err != nil {
			t.Fatal(err)
		}
		if got, err := m.MatchWithError(&http.Request{Header: c.sent}); err != nil || got != c.want {
			t.Errorf("%s: %v %v, want %v", c.name, got, err, c.want)
		}
	}
}

// A matcher that could let no one in, or was given a key in place of its digest, is refused.
func TestAMatcherMustBeWhole(t *testing.T) {
	for name, m := range map[string]*Matcher{
		"no header":  {Digests: []string{digestOf(secret)}},
		"no digests": {Header: "X-Cars-Key"},
		"a key":      {Header: "X-Cars-Key", Digests: []string{secret}},
		"both":       {Header: "X-Cars-Key", Digests: []string{digestOf(secret)}, Bearer: &Read{Paths: []string{"^/api/"}, Digests: []string{digestOf(secret)}}},
		"no paths":   {Bearer: &Read{Digests: []string{digestOf(secret)}}},
	} {
		if err := m.Provision(caddy.Context{}); err == nil {
			t.Errorf("%s: want refused", name)
		}
	}
}
