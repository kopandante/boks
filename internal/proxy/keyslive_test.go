package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// keysGolden is a whole config with keys, which the live table loads into Caddy (proxy/gate,
// TestAKeyPassesByTheFiltersExactlyWhereTheGateLetsItInThroughCaddy).
const keysGolden = "../../proxy/gate/testdata/keys/config.json"

// The live table runs the very config boks writes: a gate group on a wildcard, on hosts of its own and on one
// under another app's wildcard, beside another app's exact host, path and plain-HTTP host under its own.
func TestTheLiveTableOfKeysRunsThisConfig(t *testing.T) {
	sum := func(s string) string {
		b := sha256.Sum256([]byte(s))
		return hex.EncodeToString(b[:])
	}
	p := Policy{Revision: 1, Floor: 1, CheckKeys: true, SpareBearer: true, TrustedProxies: []string{"127.0.0.1/32"},
		Ban:   &Ban{Duration: "1h", Rules: []BanRule{{Name: "all", Limit: 3, Window: "1m", Class: "all"}}, DenyRanges: []string{"198.51.100.66/32"}},
		Block: []BotBlock{{Name: "libraries", UserAgent: "(?i)axios"}},
		Keys:  []Key{{Name: "cars", Header: "X-Cars-Key", Domains: []string{"api.test"}, DigestsEnv: "CARS"}},
		Gate: json.RawMessage(`{"groups":[{"name":"shop","app":"shop","mode":"enforce","secret_env":"SECRET",` +
			`"bearer":{"paths":["^/api/catalog$","^/api/encar/"],"digests_env":"SHOP"}}]}`),
		GateSecrets: map[string][]string{"SECRET": {strings.Repeat("s", 32)}, "SHOP": {sum(strings.Repeat("p", 40))}, "CARS": {sum(strings.Repeat("c", 40))}}}
	shop := func(host string, tls bool) Route { return Route{Host: host, Dial: "shop:1", TLS: tls} }
	other := func(host, path string, tls bool) Route {
		return Route{Host: host, Path: path, Dial: "other:1", TLS: tls}
	}
	got, err := Config(p, []Fragment{
		{App: "shop", Routes: []Route{shop("*.w.test", true), shop("exact.test", true), shop("shop.o.test", true), shop("plain.test", false)}},
		{App: "other", Routes: []Route{other("admin.w.test", "", true), other("part.w.test", "/api/encar/own", true), other("bare.w.test", "", false),
			other("*.o.test", "", true), other("api.test", "", true)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("BOKS_UPDATE") == "1" {
		if err := os.WriteFile(keysGolden, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(keysGolden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("the config with keys is not %s (BOKS_UPDATE=1 to rewrite):\n%s", keysGolden, got)
	}
}
