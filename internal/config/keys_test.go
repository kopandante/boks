package config

import (
	"strings"
	"testing"
)

func keysDoc(keys string) string {
	return "servers: [a]\nrevision: 1\nkeys:\n  - " + keys + "\ngate:\n  groups:\n    - {name: shop, app: shop, mode: log, secret_env: SHOP_SECRET}\n"
}

const carsKey = "{name: cars, header: X-Cars-Key, domains: [api.example.com], digests_env: CARS_DIGESTS}"

// The digests come from the environment by the variable's name; one not set is left to the server, and a key
// in place of its digest is refused without being printed.
func TestKeysTakeTheirDigestsFromTheEnvironment(t *testing.T) {
	s, err := ParseServer([]byte(keysDoc(carsKey)))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.Secrets(); err != nil || len(got) != 0 {
		t.Errorf("nothing set: %v %v", got, err)
	}
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	t.Setenv("CARS_DIGESTS", a+", "+b)
	t.Setenv("SHOP_SECRET", strings.Repeat("s", 40))
	got, err := s.Secrets()
	if err != nil || len(got["CARS_DIGESTS"]) != 2 || got["CARS_DIGESTS"][1] != b || len(got["SHOP_SECRET"]) != 1 {
		t.Errorf("the keys' digests beside the gate's secret: %d variables, %v", len(got), err)
	}
	t.Setenv("CARS_DIGESTS", "the-key-itself")
	if _, err := s.Secrets(); err == nil || strings.Contains(err.Error(), "the-key-itself") || !strings.Contains(err.Error(), "keys[cars]: CARS_DIGESTS: entry 1") {
		t.Errorf("a key in place of its digest: %v", err)
	}
}

// What would open more than the API, or could match no key, is refused before any server is asked.
func TestKeysRefused(t *testing.T) {
	for want, keys := range map[string]string{
		`keys[0]: name "" must match`:                   strings.Replace(carsKey, "name: cars, ", "", 1),
		"keys[cars]: the name is used twice":            carsKey + "\n  - " + carsKey,
		"keys[cars]: domains: at least one":             strings.Replace(carsKey, "[api.example.com]", "[]", 1),
		`domains: "*.example.com" must be a lowercase`:  strings.Replace(carsKey, "[api.example.com]", `["*.example.com"]`, 1),
		`digests_env "" must name`:                      strings.Replace(carsKey, ", digests_env: CARS_DIGESTS", "", 1),
		"SHOP_SECRET is a gate group's secret":          strings.Replace(carsKey, "CARS_DIGESTS", "SHOP_SECRET", 1),
		"SHOP_SECRET_PREVIOUS is a gate group's secret": strings.Replace(carsKey, "CARS_DIGESTS", "SHOP_SECRET_PREVIOUS", 1),
		`header "" is no key's`:                         strings.Replace(carsKey, "header: X-Cars-Key, ", "", 1),
		`header "Cookie" is no key's`:                   strings.Replace(carsKey, "X-Cars-Key", "Cookie", 1),
		`header "x-real-ip" is no key's`:                strings.Replace(carsKey, "X-Cars-Key", "x-real-ip", 1),
	} {
		if _, err := ParseServer([]byte(keysDoc(keys))); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
	if _, err := ParseServer([]byte("servers: [a]\nkeys:\n  - " + carsKey + "\n")); err == nil || !strings.Contains(err.Error(), "revision") {
		t.Errorf("keys without a revision: %v", err)
	}
}
