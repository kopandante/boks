package config

// server.yml `keys:`: the API keys the apps behind the proxy check themselves. The owner's rule (26.11.2026,
// boks#188) is that bans and filters are for a client without a key, so a request with a valid one passes by
// them all to the app; the proxy holds the keys' digests to tell a valid key from a header anyone writes.

import (
	"fmt"
	"os"
	"regexp"
	"strings"
)

// Key is an API key's header on Domains, each domain and every host under it.
type Key struct {
	Name    string   `yaml:"name"`
	Header  string   `yaml:"header"`
	Domains []string `yaml:"domains"`
	// DigestsEnv names the variable holding the hex SHA-256 of every key let in, comma-separated.
	DigestsEnv string `yaml:"digests_env"`
}

// customHeaderRe is a header of an API's own; forwardedRe are the X- headers proxies and libraries write.
var (
	customHeaderRe = regexp.MustCompile(`(?i)^x-[a-z0-9-]+$`)
	forwardedRe    = regexp.MustCompile(`(?i)^x-(forwarded(-.*)?|real-ip|requested-with)$`)
)

// checkKeyHeader refuses a header that is no key's: one browsers and proxies send of their own accord —
// Accept, Cookie, X-Forwarded-For — in bots.allow would take every block off the host (boks#132).
func checkKeyHeader(h string) error {
	if strings.EqualFold(h, "Authorization") || customHeaderRe.MatchString(h) && !forwardedRe.MatchString(h) {
		return nil
	}
	return fmt.Errorf("header %q is no key's: Authorization, or a header of the API's own such as X-Cars-Key", h)
}

func (s *Server) validateKeys() error {
	names, secrets := map[string]bool{}, map[string]bool{}
	if s.Gate != nil {
		for _, g := range s.Gate.Groups {
			secrets[g.SecretEnv], secrets[g.SecretEnv+"_PREVIOUS"] = true, true
		}
	}
	for i, k := range s.Keys {
		switch {
		case !nameRe.MatchString(k.Name):
			return fmt.Errorf("keys[%d]: name %q must match %s", i, k.Name, nameRe)
		case names[k.Name]:
			return fmt.Errorf("keys[%s]: the name is used twice", k.Name)
		case len(k.Domains) == 0:
			return fmt.Errorf("keys[%s]: domains: at least one, those of the API the key opens", k.Name)
		case !envNameRe.MatchString(k.DigestsEnv):
			return fmt.Errorf("keys[%s]: digests_env %q must name an environment variable (%s)", k.Name, k.DigestsEnv, envNameRe)
		case secrets[k.DigestsEnv]:
			return fmt.Errorf("keys[%s]: %s is a gate group's secret; give the digests their own variable", k.Name, k.DigestsEnv)
		}
		names[k.Name] = true
		if err := checkKeyHeader(k.Header); err != nil {
			return fmt.Errorf("keys[%s]: %w", k.Name, err)
		}
		for _, d := range k.Domains {
			if !domainRe.MatchString(d) {
				return fmt.Errorf("keys[%s]: domains: %q must be a lowercase domain such as example.com — it covers every host under it", k.Name, d)
			}
		}
	}
	return nil
}

// Secrets reads what the gate and the keys need of the environment, by variable name (Gate.Secrets). A
// variable not set is left out: the server keeps what an earlier apply gave it.
func (s *Server) Secrets() (map[string][]string, error) {
	out := map[string][]string{}
	if s.Gate != nil {
		var err error
		if out, err = s.Gate.Secrets(); err != nil {
			return nil, err
		}
	}
	for _, k := range s.Keys {
		raw, ok := os.LookupEnv(k.DigestsEnv)
		if !ok {
			continue
		}
		digests, err := splitDigests(raw)
		if err != nil {
			return nil, fmt.Errorf("keys[%s]: %s: %w", k.Name, k.DigestsEnv, err)
		}
		out[k.DigestsEnv] = digests
	}
	return out, nil
}
