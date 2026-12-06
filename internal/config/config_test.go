package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const minimal = `
app: demo
image: ghcr.io/x/y
servers: [lab]
ports:
  - {name: web, port: 3000, host: demo.example.com}
`

func TestParseDefaults(t *testing.T) {
	cfg, err := Parse([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Network.Kind != 0 || cfg.ProxyImage != DefaultProxyImage ||
		cfg.Keep != DefaultKeep || cfg.DeployTimeout != DefaultDeployTimeout || cfg.DrainTimeout != "30s" {
		t.Errorf("defaults not applied: %+v", cfg)
	}
}

// proxy_image named kamal-proxy's image before boks ran Caddy: one pinned then is refused, in any of
// the ways an image is written; a Caddy image, or another named like it, is not.
func TestProxyImagePinnedToKamalIsRefused(t *testing.T) {
	for _, img := range []string{"basecamp/kamal-proxy:v0.10.0", "basecamp/kamal-proxy", "ghcr.io/basecamp/kamal-proxy@sha256:ab",
		"registry.local:5000/kamal-proxy:v0.9.0"} {
		if _, err := Parse([]byte(minimal + "proxy_image: " + img + "\n")); err == nil || !strings.Contains(err.Error(), "boks runs Caddy now") {
			t.Errorf("%s: want a refusal, got %v", img, err)
		}
	}
	for _, img := range []string{"caddy:2.11.7-alpine", "registry.local:5000/caddy:2", "example/kamal-proxy-caddy:1"} {
		if _, err := Parse([]byte(minimal + "proxy_image: " + img + "\n")); err != nil {
			t.Errorf("%s: want it taken, got %v", img, err)
		}
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string]string{
		"app: Demo\nimage: x\nservers: [a]\nports: [{name: w, port: 1, host: h}]":                              "app:",
		"app: demo\nservers: [a]\nports: [{name: w, port: 1, host: h}]":                                        "image",
		"app: demo\nimage: x\nports: [{name: w, port: 1, host: h}]":                                            "servers",
		"app: demo\nimage: x\nservers: [a]\nports: [{name: w, port: 70000, host: h}]":                          "out of range",
		"app: demo\nimage: x\nservers: [a]\nports: [{name: w, port: 1}]":                                       "host is required",
		"app: demo\nimage: x\nservers: [a]\nports: [{name: w, port: 1, host: h}]\nvolumes: [data]":             "volumes",
		"app: demo\nimage: x\nservers: [a]\nports: [{name: w, port: 1, host: h}]\ndeploy_timeout: soon":        "deploy_timeout",
		"app: demo\nimage: x\nservers: [a]\nports: [{name: w, port: 1, host: h}]\ndrain_timeout: soon":         "drain_timeout",
		"app: demo\nimage: x\nservers: [a]\nports: [{name: w, port: 1, host: h}]\ndrain_timeout: -1s":          "drain_timeout",
		"app: demo\nimage: x\nservers: [a]\nports: [{name: w, port: 1, host: a}, {name: w, port: 2, host: b}]": "duplicate name",
		"app: demo\nimage: x\nservers: [a]\nports: [{name: w, port: 1, host: a}, {name: v, port: 2, host: a}]": "duplicate host",
	}
	for in, want := range cases {
		_, err := Parse([]byte(in))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: want error containing %q, got %v", in, want, err)
		}
	}
}

// Every app has its own network now, so a `network` key would go on saying something that is no
// longer so: it is refused by name, empty or not, rather than left to mean nothing.
func TestParseRefusesTheNetworkKey(t *testing.T) {
	for _, v := range []string{"boks-test", `""`, "", "~"} {
		_, err := Parse([]byte("app: demo\nimage: x\nservers: [a]\nnetwork: " + v + "\n"))
		if err == nil || !strings.Contains(err.Error(), "own network boks-demo") {
			t.Errorf("network: %s: want the refusal naming the app's network, got %v", v, err)
		}
	}
}

// The app's containers start on boks-<app> under the app's name; a recorded release's networks,
// when a rollback sets them, are what they join instead.
func TestNetworksAreTheAppsOwnUnlessRecorded(t *testing.T) {
	cfg, err := Parse([]byte("app: demo\nimage: x\nservers: [a]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if n := cfg.Networks(); len(n) != 1 || n[0].Name != "boks-demo" || len(n[0].Aliases) != 1 || n[0].Aliases[0] != "demo" {
		t.Errorf("want boks-demo with the alias demo, got %v", n)
	}
	cfg.Attach = []Network{{Name: "boks-demo", Aliases: []string{"api"}}}
	if n := cfg.Networks(); len(n) != 1 || n[0].Aliases[0] != "api" {
		t.Errorf("want the recorded networks, got %v", n)
	}
}

// `uses` names apps: an invalid name, the app itself or a name twice is refused; the apps it names
// add their networks after the app's own, in order, without an alias.
func TestUsesNamesOtherApps(t *testing.T) {
	for v, want := range map[string]string{"[Cache]": "must be an app name", "[demo]": "is this app", "[cache, cache]": "named twice"} {
		if _, err := Parse([]byte("app: demo\nimage: x\nservers: [a]\nuses: " + v + "\n")); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("uses: %s: want %q, got %v", v, want, err)
		}
	}
	cfg, err := Parse([]byte("app: demo\nimage: x\nservers: [a]\nuses: [convex, cache]\n"))
	if err != nil {
		t.Fatal(err)
	}
	n := cfg.Networks()
	if len(n) != 3 || n[1].Name != "boks-convex" || n[2].Name != "boks-cache" || len(n[1].Aliases) != 0 {
		t.Errorf("want the app's own network, then boks-convex and boks-cache without aliases: %v", n)
	}
}

// An app that publishes nothing (a bot, a worker) is a valid shape: it is judged by the image's
// own HEALTHCHECK instead of by a route.
func TestParseAcceptsAnAppWithoutPorts(t *testing.T) {
	cfg, err := Parse([]byte("app: bot\nimage: ghcr.io/x/bot\nservers: [lab]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Ports) != 0 {
		t.Errorf("want no ports, got %v", cfg.Ports)
	}
}

func TestParseIsStrict(t *testing.T) {
	cases := map[string]string{
		minimal + "volums: [data:/x]\n":  "volums",
		minimal + "---\n" + minimal:      "more than one",
		minimal + "---\nfoo: 1\n":        "more than one",
		minimal + "---\nfoo\n":           "more than one",
		minimal + "---\n---\n" + minimal: "more than one",
		minimal + "---\n: [\n":           "after the first",
		"":                               "empty",
	}
	for in, want := range cases {
		_, err := Parse([]byte(in))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: want error containing %q, got %v", in, want, err)
		}
	}
}

// A trailing `---` is an empty document, not a second app: nothing in it goes unread, and such
// files parsed before strict decoding.
func TestParseAcceptsEmptyTrailingDocument(t *testing.T) {
	for _, tail := range []string{"---\n", "---\n# end\n", "---\n~\n", "...\n---\n"} {
		if _, err := Parse([]byte(minimal + tail)); err != nil {
			t.Errorf("%q: %v", tail, err)
		}
	}
}

// The shipped example has to keep parsing: strict decoding turns any drift between it and the
// schema into a failure here rather than into a surprise on someone's first deploy.
func TestExampleParses(t *testing.T) {
	if _, err := Load(filepath.Join("..", "..", "examples", "convex-lab", "boks.yml")); err != nil {
		t.Fatal(err)
	}
}

func TestCertCovers(t *testing.T) {
	c := &Cert{Domains: []string{"*.lab.example.com", "plain.example.com"}}
	covered := []string{"api.lab.example.com", "actions.lab.example.com", "plain.example.com"}
	for _, h := range covered {
		if !c.Covers(h) {
			t.Errorf("%s must be covered", h)
		}
	}
	// A wildcard matches exactly one label: the bare domain and a deeper name are not covered,
	// and neither is an unrelated host — those keep the proxy's automatic HTTPS.
	for _, h := range []string{"lab.example.com", "a.b.lab.example.com", "other.example.com", ""} {
		if c.Covers(h) {
			t.Errorf("%q must not be covered", h)
		}
	}
	if (*Cert)(nil).Covers("anything") {
		t.Error("no cert block covers nothing")
	}
}

func TestCertSlug(t *testing.T) {
	if got := (&Cert{Domains: []string{"*.lab.example.com"}}).Slug(); got != "_.lab.example.com" {
		t.Errorf("got %s, want lego's own naming", got)
	}
	// lego names the files of a domain in Unicode in punycode (#77).
	if got := (&Cert{Domains: []string{"*.пример.рф", "пример.рф"}}).Slug(); got != "_.xn--e1afmkfd.xn--p1ai" {
		t.Errorf("got %s, want lego's punycode name", got)
	}
}

func TestCertRejects(t *testing.T) {
	base := "app: demo\nimage: x\nservers: [a]\nports: [{name: w, port: 1, host: h}]\ncert:\n"
	cases := map[string]string{
		"  dns: cloudflare\n  email: a@b.c\n":                                "cert.domains",
		"  domains: ['*.x.y']\n  email: a@b.c\n":                             "cert.dns",
		"  domains: ['*.x.y']\n  dns: cloudflare\n":                          "cert.email",
		"  domains: ['*.x.y']\n  dns: c\n  email: a@b.c\n  renew_days: -1\n": "renew_days",
	}
	for tail, want := range cases {
		if _, err := Parse([]byte(base + tail)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: want %q, got %v", tail, want, err)
		}
	}
}

func TestEnvContent(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("A=1"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Dir: dir, EnvFile: ".env", Env: map[string]string{"C": "3", "B": "2"}}
	got, err := cfg.EnvContent()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "A=1\nB=2\nC=3\n" {
		t.Errorf("got %q", got)
	}
}

func TestEnvContentEmpty(t *testing.T) {
	got, err := (&Config{}).EnvContent()
	if err != nil || len(got) != 0 {
		t.Errorf("want empty, got %q %v", got, err)
	}
}

// cpus is a number of CPUs down to docker's hundredth, written bare or quoted; pids_limit is a positive
// count or -1 for none, and without the key the default.
func TestParseLimits(t *testing.T) {
	const routed = "app: demo\nimage: x\nservers: [a]\nports: [{name: w, port: 1, host: h}]\n"
	for in, want := range map[string]string{
		"cpus: 0":          "below docker's minimum",
		"cpus: 0.001":      "not a number of CPUs",
		"cpus: -1":         "not a number of CPUs",
		"cpus: 2c":         "not a number of CPUs",
		"cpus: 1e3":        "not a number of CPUs",
		"pids_limit: 0":    "pids_limit: 0 must be a positive number, or -1",
		"pids_limit: -2":   "pids_limit: -2",
		"pids_limit: lot":  "not a whole number",
		"pids_limit: -1.5": "not a whole number", // YAML would truncate it to -1, no limit
		"pids_limit: 2.0":  "not a whole number",
	} {
		if _, err := Parse([]byte(routed + in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: want error containing %q, got %v", in, want, err)
		}
	}
	for in, want := range map[string]struct {
		cpus string
		pids int
	}{
		"":                            {"", DefaultPidsLimit},
		"cpus: 0.5":                   {"0.5", DefaultPidsLimit},
		"cpus: \"2\"\npids_limit: 64": {"2", 64},
		"cpus: 0.01\npids_limit: -1":  {"0.01", -1},
	} {
		cfg, err := Parse([]byte(routed + in))
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		if cfg.CPUs != want.cpus || cfg.Pids() != want.pids {
			t.Errorf("%q: got cpus %q, pids %d; want %+v", in, cfg.CPUs, cfg.Pids(), want)
		}
	}
}

// memory is docker's format narrowed to what cannot be misread, and replace names one of two modes;
// an app without routes has no handover to overlap, so saying it would is a mistake in the config.
func TestParseResources(t *testing.T) {
	const routed = "app: demo\nimage: x\nservers: [a]\nports: [{name: w, port: 1, host: h}]\n"
	const bot = "app: bot\nimage: x\nservers: [a]\n"
	rejects := map[string]string{
		routed + "memory: 512":                            "not a memory size", // docker would read bytes
		routed + "memory: 512mb":                          "not a memory size", // a suffix that means different things to different parsers
		routed + "memory: 1.5g":                           "not a memory size", // fractions
		routed + "memory: -1g":                            "not a memory size",
		routed + "memory: 0m":                             "not a memory size",
		routed + "memory: 5m":                             "below docker's minimum",
		routed + "memory: 99999999999g":                   "too large",
		routed + "replace: rolling":                       "replace:",
		routed + "memory: 1g\nmemory_reservation: 512":    "memory_reservation: \"512\" is not a memory size",
		routed + "memory: 1g\nmemory_reservation: 5m":     "memory_reservation: \"5m\" is below docker's minimum",
		routed + "memory: 256m\nmemory_reservation: 257m": "is above memory 256m",
		routed + "memory_reservation: 128m":               "needs memory",
		bot + "replace: overlap":                          "always replaced stop-first",
	}
	for in, want := range rejects {
		if _, err := Parse([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: want error containing %q, got %v", in, want, err)
		}
	}
	for _, in := range []string{"memory: 1g\nmemory_reservation: 128m", "memory: 256m\nmemory_reservation: 256m", "memory: 1g\nmemory_reservation: 6m"} {
		cfg, err := Parse([]byte(routed + in))
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		if cfg.MemoryReservation == "" {
			t.Errorf("%q: the reservation is lost", in)
		}
	}
	accepts := map[string]int64{"6m": 6 << 20, "512m": 512 << 20, "1g": 1 << 30, "2G": 2 << 30, "65536k": 64 << 20, "8388608b": 8 << 20}
	for in, bytes := range accepts {
		cfg, err := Parse([]byte(routed + "memory: " + in))
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if n, _ := MemoryBytes(cfg.Memory); n != bytes {
			t.Errorf("%s: want %d bytes, got %d", in, bytes, n)
		}
	}
}

func TestReplaceMode(t *testing.T) {
	cases := map[string]string{
		"app: demo\nimage: x\nservers: [a]\nports: [{name: w, port: 1, host: h}]\n":                      ReplaceOverlap,
		"app: demo\nimage: x\nservers: [a]\nports: [{name: w, port: 1, host: h}]\nreplace: overlap\n":    ReplaceOverlap,
		"app: demo\nimage: x\nservers: [a]\nports: [{name: w, port: 1, host: h}]\nreplace: stop-first\n": ReplaceStopFirst,
		"app: bot\nimage: x\nservers: [a]\n":                                                             ReplaceStopFirst,
		"app: bot\nimage: x\nservers: [a]\nreplace: stop-first\n":                                        ReplaceStopFirst,
	}
	for in, want := range cases {
		cfg, err := Parse([]byte(in))
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if got := cfg.ReplaceMode(); got != want {
			t.Errorf("%q: want %s, got %s", in, want, got)
		}
	}
}

// The shipped example is what people copy: it must parse, and Convex on SQLite in it is replaced
// stop-first.
func TestTheExampleParses(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "examples", "convex-lab", "boks.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ReplaceMode() != ReplaceStopFirst {
		t.Errorf("convex-lab keeps SQLite on its volume: want stop-first, got %s", cfg.ReplaceMode())
	}
}

const depot = "app: demo\nimage: registry.depot.dev/nfj4ttf4bx\nservers: [a]\n"

func TestParseRegistry(t *testing.T) {
	cfg, err := Parse([]byte(depot + "registry: {host: registry.depot.dev, token_env: DEPOT_TOKEN}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if r := cfg.Registry; r == nil || r.Host != "registry.depot.dev" || r.TokenEnv != "DEPOT_TOKEN" || r.User != DefaultRegistryUser {
		t.Errorf("registry: %+v", cfg.Registry)
	}
	cfg, err = Parse([]byte("app: demo\nimage: ghcr.io/me/app\nservers: [a]\nregistry: {host: ghcr.io, user: me, token_env: GHCR_TOKEN}\n"))
	if err != nil || cfg.Registry.User != "me" {
		t.Errorf("an explicit user is kept: %+v, %v", cfg.Registry, err)
	}
	// Docker Hub files its login under another key than its logout looks for: the token would stay.
	for _, hub := range []string{"docker.io", "index.docker.io", "registry-1.docker.io"} {
		_, err := Parse([]byte("app: demo\nimage: " + hub + "/myorg/private\nservers: [a]\nregistry: {host: " + hub + ", token_env: HUB_TOKEN}\n"))
		if err == nil || !strings.Contains(err.Error(), "is Docker Hub") {
			t.Errorf("%s: want Docker Hub refused, got %v", hub, err)
		}
	}
	if cfg, err := Parse([]byte(depot)); err != nil || cfg.Registry != nil {
		t.Errorf("without the block the image is public: %+v, %v", cfg, err)
	}
}

func TestParseRejectsRegistry(t *testing.T) {
	cases := map[string]string{
		"registry:\n":    "the block is empty",
		"registry: ~\n":  "the block is empty",
		"registry: {}\n": "registry.host is required",
		"registry: {host: http://registry.depot.dev, token_env: T}\n":                                            "HTTP registries are not supported",
		"registry: {host: HTTP://registry.depot.dev, token_env: T}\n":                                            "HTTP registries are not supported",
		"registry: {host: https://registry.depot.dev, token_env: T}\n":                                           "write the host alone",
		"registry: {host: registry.depot.dev/nfj4ttf4bx, token_env: T}\n":                                        "without a path",
		"registry: {host: Registry.Depot.dev, token_env: T}\n":                                                   "is not a registry host",
		"registry: {host: depot, token_env: T}\n":                                                                "is not a registry host",
		"registry: {host: 127.0.0.1:5000, token_env: T}\n":                                                       "loopback",
		"registry: {host: registry.depot.dev}\n":                                                                 "registry.token_env",
		"registry: {host: registry.depot.dev, token_env: depot_token}\n":                                         "registry.token_env",
		"registry: {host: registry.depot.dev, token_env: \"$DEPOT_TOKEN\"}\n":                                    "registry.token_env",
		"registry: {host: registry.depot.dev, token_env: T, user: \"a b\"}\n":                                    "registry.user",
		"registry: {host: registry.depot.dev, token_env: T, token: abc}\n":                                       "field token not found",
		"registry: {host: ghcr.io, token_env: T}\n":                                                              "not on registry.host ghcr.io",
		"registry: {host: registry.depot.dev, token_env: T}\nproxy_image: registry.depot.dev/nfj4ttf4bx:proxy\n": "proxy_image",
	}
	for in, want := range cases {
		_, err := Parse([]byte(depot + in))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: want error containing %q, got %v", in, want, err)
		}
	}
	// localhost has no dot and fails the host form before the loopback check; either way it is refused.
	if _, err := Parse([]byte("app: demo\nimage: localhost:5000/x\nservers: [a]\nregistry: {host: localhost:5000, token_env: T}\n")); err == nil {
		t.Error("a registry on localhost must be refused")
	}
}

func TestRegistryToken(t *testing.T) {
	r := &Registry{Host: "registry.depot.dev", TokenEnv: "DEPOT_TOKEN"}
	env := func(m map[string]string) func(string) (string, bool) {
		return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
	}
	if _, err := r.Token(env(nil)); err == nil || !strings.Contains(err.Error(), "DEPOT_TOKEN is not set") {
		t.Errorf("unset: %v", err)
	}
	if _, err := r.Token(env(map[string]string{"DEPOT_TOKEN": " \n"})); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Errorf("blank: %v", err)
	}
	// A space or \r pasted with the token would reach the registry and read as a wrong token.
	if v, err := r.Token(env(map[string]string{"DEPOT_TOKEN": " tok\r\n"})); err != nil || v != "tok" {
		t.Errorf("set: %q, %v", v, err)
	}
}

func TestImageHost(t *testing.T) {
	for ref, want := range map[string]string{
		"registry.depot.dev/nfj4ttf4bx:v1":        "registry.depot.dev",
		"registry.depot.dev/nfj4ttf4bx@sha256:ab": "registry.depot.dev",
		"ghcr.io/x/y":                  "ghcr.io",
		"10.0.0.5:5000/app":            "10.0.0.5:5000",
		"localhost/app":                "localhost",
		"basecamp/kamal-proxy:v0.10.0": "docker.io",
		"redis:8":                      "docker.io",
	} {
		if got := ImageHost(ref); got != want {
			t.Errorf("ImageHost(%q) = %q, want %q", ref, got, want)
		}
	}
	r := &Registry{Host: "registry.depot.dev"}
	if !r.Logs("registry.depot.dev/p:v1") || r.Logs("ghcr.io/x/y:v1") || (*Registry)(nil).Logs("registry.depot.dev/p:v1") {
		t.Error("Logs must hold for images on the host only, and never without a registry")
	}
}

// healthcheck gives a stock image the health check an app without routes is judged by. The interval
// is filled in, so a release records what it ran with; one the deploy could never wait out is refused.
func TestParseHealthcheck(t *testing.T) {
	const bot = "app: bot\nimage: postgres\nservers: [a]\n"
	cfg, err := Parse([]byte(bot + "healthcheck: {cmd: pg_isready -U postgres}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if h := cfg.Healthcheck; h == nil || h.Cmd != "pg_isready -U postgres" || h.Interval != "5s" {
		t.Errorf("want the command and the default interval, got %+v", h)
	}
	rejects := map[string]string{
		bot + "healthcheck:\n":                                              "the block is empty",
		bot + "healthcheck: {interval: 5s}\n":                               "healthcheck.cmd is required",
		bot + "healthcheck: {cmd: \"  \"}\n":                                "healthcheck.cmd is required",
		bot + "healthcheck: {cmd: x, interval: 5}\n":                        "at least 1ms",
		bot + "healthcheck: {cmd: x, interval: 0s}\n":                       "at least 1ms",
		bot + "healthcheck: {cmd: x, interval: -1s}\n":                      "at least 1ms",
		bot + "healthcheck: {cmd: x, interval: 500us}\n":                    "at least 1ms", // docker's minimum
		bot + "healthcheck: {cmd: x, interval: 60s}\n":                      "not shorter than deploy_timeout",
		bot + "deploy_timeout: 10s\nhealthcheck: {cmd: x, interval: 30s}\n": "not shorter than deploy_timeout",
		bot + "healthcheck: {cmd: x, test: y}\n":                            "test", // strict inside the block too
	}
	for in, want := range rejects {
		if _, err := Parse([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: want error containing %q, got %v", in, want, err)
		}
	}
}

// files mount a file of the repository at a path in the container: the path goes to `docker run -v`,
// so it is clean and absolute, without the colon -v splits on, and no two files share it.
func TestParseFiles(t *testing.T) {
	const bot = "app: bot\nimage: nginx\nservers: [a]\nports: [{name: w, port: 80, host: h}]\n"
	if _, err := Parse([]byte(bot + "files: [nginx.conf:/etc/nginx/conf.d/default.conf]\n")); err != nil {
		t.Fatal(err)
	}
	rejects := map[string]string{
		bot + "files: [nginx.conf]\n":         "must be local/path:/absolute",
		bot + "files: [\":/etc/x\"]\n":        "must be local/path:/absolute",
		bot + "files: [a:etc/x]\n":            "clean absolute path",
		bot + "files: [a:/]\n":                "clean absolute path",
		bot + "files: [a:/etc/../x]\n":        "clean absolute path",
		bot + "files: [a:/etc/x/]\n":          "clean absolute path",
		bot + "files: [\"a:/etc/x:ro\"]\n":    "cannot contain a colon",
		bot + "files: [a:/etc/x, b:/etc/x]\n": "target of two files",
	}
	for in, want := range rejects {
		if _, err := Parse([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: want error containing %q, got %v", in, want, err)
		}
	}
}

// The files are read from beside boks.yml, and two sources with one base name stay apart on the server.
func TestFileContents(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{"a/site.conf": "A", "b/site.conf": "B"} {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &Config{Dir: dir, Files: []string{"a/site.conf:/etc/a.conf", "b/site.conf:/etc/b.conf"}}
	got, err := cfg.FileContents()
	if err != nil {
		t.Fatal(err)
	}
	want := []FileContent{{Name: "0-site.conf", Target: "/etc/a.conf", Body: []byte("A")}, {Name: "1-site.conf", Target: "/etc/b.conf", Body: []byte("B")}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("want each file under a distinct name with its own body and target, got %+v", got)
	}
	cfg.Files = []string{"missing.conf:/etc/m.conf"}
	if _, err := cfg.FileContents(); err == nil || !strings.Contains(err.Error(), "missing.conf") {
		t.Errorf("a file that cannot be read must refuse the deploy, got %v", err)
	}
}

// command replaces the image's CMD in exec form, and stop_signal is a signal docker understands; a
// key written with nothing after it would quietly keep the image's own CMD.
func TestParseCommandAndStopSignal(t *testing.T) {
	const bot = "app: cache\nimage: redis\nservers: [a]\nhealthcheck: {cmd: redis-cli ping}\n"
	cfg, err := Parse([]byte(bot + "command: [sh, -c, 'redis-server --requirepass \"$P\"']\nstop_signal: SIGINT\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Command) != 3 || cfg.Command[2] != `redis-server --requirepass "$P"` || cfg.StopSignal != "SIGINT" {
		t.Errorf("want the command verbatim and the signal, got %q %q", cfg.Command, cfg.StopSignal)
	}
	if cfg, err = Parse([]byte(bot + "command: [redis-server, --save, \"\"]\n")); err != nil || len(cfg.Command) != 3 || cfg.Command[2] != "" {
		t.Errorf("an empty argument written \"\" is kept: %q %v", cfg.Command, err)
	}
	rejects := map[string]string{
		bot + "command:\n":                              "give the program",
		bot + "command: []\n":                           "give the program",
		bot + "command: [\"\", x]\n":                    "cannot be empty",
		bot + "command: [null, x]\n":                    "is null",
		bot + "command: [x, --save, ~, y]\n":            "is null",
		bot + "command:\n  -\n  - x\n":                  "is null",
		bot + "<<: {command: &c [x, ~]}\ncommand: *c\n": "is null",
		bot + "command: [~]\n":                          "is null",
		bot + "stop_signal: int\n":                      "signal name",
		bot + "stop_signal: 2\n":                        "signal name",
		bot + "stop_signal: SIGINT x\n":                 "signal name",
	}
	for in, want := range rejects {
		if _, err := Parse([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: want error containing %q, got %v", in, want, err)
		}
	}
}

// A schedule is a named five-field cron in the form every cron reads, and a command.
func TestParseSchedules(t *testing.T) {
	const app = "app: demo\nimage: x\nservers: [a]\nports: [{name: w, port: 1, host: h}]\n"
	cfg, err := Parse([]byte(app + "schedules:\n  - {name: warm, cron: '*/4 * * * *', command: 'cd /app && ./warm'}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Schedules) != 1 || cfg.Schedules[0].Cron != "*/4 * * * *" || cfg.Schedules[0].Command != "cd /app && ./warm" {
		t.Errorf("want the schedule verbatim, got %+v", cfg.Schedules)
	}
	rejects := map[string]string{
		app + "schedules: [{name: Warm, cron: '* * * * *', command: x}]\n":                                        "name",
		app + "schedules: [{name: w, cron: '* * * *', command: x}]\n":                                             "five fields",
		app + "schedules: [{name: w, cron: '* * * * * *', command: x}]\n":                                         "five fields",
		app + "schedules: [{name: w, cron: '0 9 * * MON', command: x}]\n":                                         "numbers, *",
		app + "schedules: [{name: w, cron: '@hourly', command: x}]\n":                                             "five fields",
		app + "schedules: [{name: w, cron: '* * * * *', command: ' '}]\n":                                         "command is required",
		app + "schedules: [{name: w, cron: '* * * * *', command: x}, {name: w, cron: '* * * * *', command: y}]\n": "named twice",
	}
	multi := "app: demo\nimage: x\nservers: [a, b]\nports: [{name: w, port: 1, host: h}]\nschedules: [{name: w, cron: '* * * * *', command: x}]\n"
	if _, err := Parse([]byte(multi)); err == nil || !strings.Contains(err.Error(), "one server") ||
		!strings.Contains(err.Error(), "split the jobs into an app of their own") || !strings.Contains(err.Error(), "run them from outside") {
		t.Errorf("an app with schedules on two servers would run each job twice, and the refusal says what to do: got %v", err)
	}
	// What the server's crontab would refuse is refused here: the crontab is installed only after the
	// release already serves.
	for cron, want := range map[string]string{
		"60 * * * *":    "within 0-59",
		"0 24 * * *":    "within 0-23",
		"0 0 0 * *":     "within 1-31",
		"0 0 * 13 *":    "within 1-12",
		"0 0 * * 8":     "within 0-7",
		"*/ * * * *":    "numbers, *",
		"*/0 * * * *":   "step 0",
		"5/10 * * * *":  "single number",
		"10-5 * * * *":  "backwards",
		"1,,2 * * * *":  "numbers, *",
		"- * * * *":     "numbers, *",
		"1-2-3 * * * *": "numbers, *",
	} {
		in := app + "schedules: [{name: w, cron: '" + cron + "', command: x}]\n"
		if _, err := Parse([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("cron %q: want error containing %q, got %v", cron, want, err)
		}
	}
	for _, cron := range []string{"0 9 * * 1-5", "*/15 0-6,22-23 1,15 */2 0", "0-59/5 * * * 7", "00 09 * * *"} {
		if _, err := Parse([]byte(app + "schedules: [{name: w, cron: '" + cron + "', command: x}]\n")); err != nil {
			t.Errorf("cron %q: want it accepted, got %v", cron, err)
		}
	}
	for in, want := range rejects {
		if _, err := Parse([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: want error containing %q, got %v", in, want, err)
		}
	}
}

// A port may serve a path of a host, rewrite it, change headers, or serve a wildcard — each in the
// one form that cannot be misread.
func TestParsePortRouting(t *testing.T) {
	const app = "app: gw\nimage: x\nservers: [a]\n"
	ok := app + `ports:
  - {name: img, port: 8080, host: cars.example.com, path: /api/cn/images, path_rewrite: /img,
     headers: {request: {Cookie: ""}, response: {Set-Cookie: "", X-Content-Type-Options: nosniff}}}
  - {name: old, port: 8081, host: cars.example.com, path: /old, strip_path: true}
  - {name: site, port: 3000, host: cars.example.com}
`
	cfg, err := Parse([]byte(ok))
	if err != nil {
		t.Fatal(err)
	}
	if p := cfg.Ports[0]; p.Path != "/api/cn/images" || p.PathRewrite != "/img" || p.Headers.Request["Cookie"] != "" || p.Headers.Response["X-Content-Type-Options"] != "nosniff" {
		t.Errorf("want the routing verbatim, got %+v", p)
	}
	wild := app + "tls: true\ncert: {domains: ['*.example.com'], dns: cloudflare, email: a@b.c}\nports: [{name: w, port: 1, host: '*.example.com'}]\n"
	if _, err := Parse([]byte(wild)); err != nil {
		t.Errorf("a wildcard under the cert must parse: %v", err)
	}
	if _, err := Parse([]byte(app + "ports: [{name: w, port: 1, host: '*.example.com'}]\n")); err != nil {
		t.Errorf("a wildcard without TLS needs no certificate: %v", err)
	}
	port := func(extra string) string {
		return app + "ports: [{name: p, port: 1, host: h.example.com, " + extra + "}]\n"
	}
	rejects := map[string]string{
		port("path: api"):                       "absolute prefix",
		port("path: /api/"):                     "absolute prefix",
		port("path: '/a b'"):                    "absolute prefix",
		port("path: /a%20b"):                    "escape",
		port("path: /a/./b"):                    ". or .. segment",
		port("path: /a/.."):                     ". or .. segment",
		port("path: /a, path_rewrite: /x/../y"): ". or .. segment",
		app + "tls: true\ncert: {domains: ['*.other.com'], dns: cloudflare, email: a@b.c}\nports: [{name: w, port: 1, host: '*.example.com'}]\n": "needs a cert",
		port("strip_path: true"):                                                                        "need path",
		port("path_rewrite: /x"):                                                                        "need path",
		port("path: /a, strip_path: true, path_rewrite: /b"):                                            "give one",
		port("path: /a, path_rewrite: b"):                                                               "path_rewrite",
		port("headers: {request: {'Bad Name': x}}"):                                                     "not a header name",
		port("headers: {request: {X-Forwarded-For: x}}"):                                                "set by the proxy",
		port("headers: {request: {Forwarded: x}}"):                                                      "set by the proxy",
		port("headers: {request: {x-forwarded-proto: x}}"):                                              "set by the proxy",
		port("headers: {request: {forwarded: ''}}"):                                                     "set by the proxy",
		port("headers: {response: {X-Forwarded-For: x}}"):                                               "set by the proxy",
		port("headers: {request: {X-Real-IP: x}}"):                                                      "set by the proxy",
		port("headers: {request: {cf-connecting-ip: x}}"):                                               "set by the proxy",
		port("headers: {request: {True-Client-IP: ''}}"):                                                "set by the proxy",
		port("headers: {request: {X-Gw: \"images\\n\"}}"):                                               "control character",
		app + "ports: [{name: p, port: 1, host: ПРИМЕР.РФ}]\n":                                          "capitals outside ASCII",
		port("headers: {response: {X-A: \"a\\rb\"}}"):                                                   "control character",
		app + "ports: [{name: a, port: 1, host: h, path: /x}, {name: b, port: 2, host: H, path: /X}]\n": "duplicate host",
		app + "ports: [{name: a, port: 1, host: 'a.*.example.com'}]\n":                                  "wildcard",
		app + "ports: [{name: a, port: 1, host: '*.*.example.com'}]\n":                                  "wildcard",
		app + "tls: true\nports: [{name: w, port: 1, host: '*.example.com'}]\n":                         "needs a cert",
		app + "ports: [{name: a, port: 1, host: h, path: /x}, {name: b, port: 2, host: h, path: /x}]\n": "duplicate host",
	}
	for in, want := range rejects {
		if _, err := Parse([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: want error containing %q, got %v", in, want, err)
		}
	}
	// A certificate covers a host whatever the case of either.
	if _, err := Parse([]byte(app + "tls: true\ncert: {domains: ['*.Example.com'], dns: cloudflare, email: a@b.c}\nports: [{name: w, port: 1, host: '*.EXAMPLE.com'}]\n")); err != nil {
		t.Errorf("a covered wildcard in other letters must parse: %v", err)
	}
	// A tab is allowed in a header value.
	if _, err := Parse([]byte(port("headers: {response: {X-A: \"a\\tb\"}}"))); err != nil {
		t.Errorf("a tab in a header value must parse: %v", err)
	}
	// A dot inside a segment is a name, not a dot segment.
	if _, err := Parse([]byte(port("path: /.well-known/x..y, path_rewrite: /v1.0"))); err != nil {
		t.Errorf("dots inside segments must parse: %v", err)
	}
	// One host on different paths is fine within an app.
	if _, err := Parse([]byte(app + "ports: [{name: a, port: 1, host: h, path: /x}, {name: b, port: 2, host: h}]\n")); err != nil {
		t.Errorf("one host on two paths must parse: %v", err)
	}
}

// A host in Unicode and in punycode is one host, as it is to the proxy: two ports of one app cannot
// both route it, and a certificate for one covers the other.
func TestHostsCompareAsTheProxyDoes(t *testing.T) {
	const app = "app: gw\nimage: x\nservers: [a]\n"
	two := app + "ports: [{name: a, port: 1, host: пример.рф}, {name: b, port: 2, host: XN--E1AFMKFD.xn--p1ai}]\n"
	if _, err := Parse([]byte(two)); err == nil {
		t.Error("want one host in two spellings refused")
	}
	c := &Cert{Domains: []string{"*.пример.рф"}}
	if !c.Covers("api.xn--e1afmkfd.xn--p1ai") || !c.Covers("API.пример.рф") || c.Covers("api.example.com") {
		t.Error("want the certificate to cover the punycode spelling and nothing else")
	}
	if _, err := Parse([]byte(app + "ports: [{name: a, port: 1, host: пример.рф}]\n")); err != nil {
		t.Errorf("a lower-case Unicode host is fine: %v", err)
	}
}

// A copy is named app-tag-time and dialled by that name: an app name past 51 characters would make it
// more than one DNS label, which Docker's resolver does not answer.
func TestAppNameFitsTheCopysName(t *testing.T) {
	doc := func(app string) []byte {
		return []byte("app: " + app + "\nimage: x\nservers: [a]\n")
	}
	if _, err := Parse(doc(strings.Repeat("a", MaxAppLen))); err != nil {
		t.Errorf("an app of %d: %v", MaxAppLen, err)
	}
	if _, err := Parse(doc(strings.Repeat("a", MaxAppLen+1))); err == nil || !strings.Contains(err.Error(), "would not resolve") {
		t.Errorf("an app of %d: %v", MaxAppLen+1, err)
	}
}

// listen publishes on a private address only, and only in the shape one host port allows: Docker
// publishes past the host's firewall, so the address is the whole of the protection.
func TestParseListen(t *testing.T) {
	const db = "app: db\nimage: postgres:18\nservers: [pool]\nhealthcheck: {cmd: pg_isready}\n"
	for _, addr := range []string{"10.88.0.3", "172.16.0.1", "172.31.255.254", "192.168.1.1", "100.64.0.1", "100.127.255.254", "fd00::3", "fc00::1"} {
		cfg, err := Parse([]byte(db + "listen: [{port: 5432, address: \"" + addr + "\"}]\n"))
		if err != nil {
			t.Errorf("%s: want it taken, got %v", addr, err)
			continue
		}
		if l := cfg.Listen[0]; l.Published() != 5432 || l.Address != addr {
			t.Errorf("%s: want port 5432 on it, got %+v", addr, l)
		}
	}
	cfg, err := Parse([]byte(db + "listen: [{port: 6379, address: 10.88.0.5, host_port: 6390}, {port: 5432, address: \"fd00::5\"}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if b := cfg.Listen[0].Bind(); b != "10.88.0.5:6390" {
		t.Errorf("host_port is the host's side: %s", b)
	}
	if b := cfg.Listen[1].Bind(); b != "[fd00::5]:5432" {
		t.Errorf("an IPv6 address is bracketed for docker: %s", b)
	}
	// A routed app overlaps by default, and says stop-first to publish.
	routed := "app: web\nimage: x\nservers: [a]\nports: [{name: w, port: 3000, host: w.example.com}]\n"
	if _, err := Parse([]byte(routed + "replace: stop-first\nlisten: [{port: 3000, address: 10.88.0.1}]\n")); err != nil {
		t.Errorf("a routed app with stop-first may publish: %v", err)
	}
	rejects := map[string]string{
		db + "listen: [{port: 5432, address: 0.0.0.0}]\n":                                                      "every address of the server",
		db + "listen: [{port: 5432, address: \"::\"}]\n":                                                       "every address of the server",
		db + "listen: [{port: 5432, address: 136.234.12.162}]\n":                                               "is not private",
		db + "listen: [{port: 5432, address: 8.8.8.8}]\n":                                                      "is not private",
		db + "listen: [{port: 5432, address: 172.32.0.1}]\n":                                                   "is not private",
		db + "listen: [{port: 5432, address: 100.128.0.1}]\n":                                                  "is not private",
		db + "listen: [{port: 5432, address: 127.0.0.1}]\n":                                                    "is not private",
		db + "listen: [{port: 5432, address: 169.254.1.1}]\n":                                                  "is not private",
		db + "listen: [{port: 5432, address: \"2a01:4f8::1\"}]\n":                                              "is not private",
		db + "listen: [{port: 5432, address: \"fe80::1\"}]\n":                                                  "is not private",
		db + "listen: [{port: 5432}]\n":                                                                        "address is required",
		db + "listen: [{port: 5432, address: \"\"}]\n":                                                         "address is required",
		db + "listen: [{port: 5432, address: db.internal}]\n":                                                  "not an IP address",
		db + "listen: [{port: 5432, address: 10.88.0.3/24}]\n":                                                 "not an IP address",
		db + "listen: [{port: 5432, address: \"::ffff:10.88.0.3\"}]\n":                                         "plainly",
		db + "listen: [{port: 5432, address: \"fd00::1%wg0\"}]\n":                                              "plainly",
		db + "listen: [{port: 0, address: 10.88.0.3}]\n":                                                       "out of range",
		db + "listen: [{port: 70000, address: 10.88.0.3}]\n":                                                   "out of range",
		db + "listen: [{port: 5432, address: 10.88.0.3, host_port: 70000}]\n":                                  "out of range",
		db + "listen: [{port: 5432, address: 10.88.0.3, host_port: -1}]\n":                                     "out of range",
		db + "listen: [{port: 5432, address: 10.88.0.3}, {port: 5433, address: 10.88.0.3, host_port: 5432}]\n": "published twice",
		routed + "listen: [{port: 3000, address: 10.88.0.1}]\n":                                                "replace: stop-first",
		routed + "replace: overlap\nlisten: [{port: 3000, address: 10.88.0.1}]\n":                              "replace: stop-first",
		strings.Replace(db, "[pool]", "[pool, pool2]", 1) + "listen: [{port: 5432, address: 10.88.0.3}]\n":     "lives on one server",
	}
	for in, want := range rejects {
		if _, err := Parse([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: want error containing %q, got %v", in, want, err)
		}
	}
}

// proxy upgrade refuses a file that does not name proxy_image (boks#178): the built-in image is filled in
// either way, so only ProxyImageNamed tells a chosen proxy from the default. A key written with no value
// is not a choice either.
func TestProxyImageNamedTellsChosenFromDefault(t *testing.T) {
	img := "ghcr.io/kopandante/boks-caddy:2.11.7-fp0aab84d-ban10-gate16-go1.27.3@sha256:94b21bdff8f1ba138cf70ac5612426055c01dabe9fe1047a5b686aff42d1aab4"
	cases := []struct {
		name, extra string
		named       bool
	}{
		{"no key", "", false},
		{"key with no value", "proxy_image:\n", false},
		{"empty string", "proxy_image: \"\"\n", false},
		{"named", "proxy_image: " + img + "\n", true},
		{"named like the default", "proxy_image: " + DefaultProxyImage + "\n", true},
	}
	for _, c := range cases {
		cfg, err := Parse([]byte(minimal + c.extra))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if cfg.ProxyImageNamed != c.named {
			t.Errorf("%s: ProxyImageNamed = %v, want %v", c.name, cfg.ProxyImageNamed, c.named)
		}
		err = cfg.RequireProxyImage()
		if c.named && err != nil {
			t.Errorf("%s: a named proxy_image was refused: %v", c.name, err)
		}
		if !c.named && (err == nil || !strings.Contains(err.Error(), "proxy_image")) {
			t.Errorf("%s: want a refusal naming proxy_image, got %v", c.name, err)
		}
		if cfg.ProxyImage == "" {
			t.Errorf("%s: the built-in image must still fill ProxyImage for boot and deploy", c.name)
		}
	}
}

// A database's image is pinned in boks.yml by digest (kopandante/todo#395): the digest is split off
// image, which stays the repository, and a tag or a short digest written into image is refused.
func TestParseImageDigest(t *testing.T) {
	const pin = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cfg, err := Parse([]byte(strings.Replace(minimal, "image: ghcr.io/x/y", "image: ghcr.io/x/y@"+pin, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Image != "ghcr.io/x/y" || cfg.ImageDigest != pin {
		t.Errorf("image %q digest %q, want ghcr.io/x/y and %s", cfg.Image, cfg.ImageDigest, pin)
	}
	if cfg, err := Parse([]byte(minimal)); err != nil || cfg.ImageDigest != "" {
		t.Errorf("unpinned image: digest %q, err %v", cfg.ImageDigest, err)
	}
	for _, img := range []string{"ghcr.io/x/y:18@" + pin, "ghcr.io/x/y@sha256:abc", "ghcr.io/x/y@md5:" + pin[7:], "@" + pin,
		"ghcr.io/x/y@" + strings.ToUpper(pin)} {
		_, err := Parse([]byte(strings.Replace(minimal, "image: ghcr.io/x/y", "image: '"+img+"'", 1)))
		if err == nil || !strings.Contains(err.Error(), "<repository>@sha256:") {
			t.Errorf("%s: want a refusal, got %v", img, err)
		}
	}
	if cfg, err := Parse([]byte(strings.Replace(minimal, "image: ghcr.io/x/y", "image: registry.local:5000/y@"+pin, 1))); err != nil || cfg.Image != "registry.local:5000/y" {
		t.Errorf("registry with a port: %+v, %v", cfg, err)
	}
}

func TestParseStopTimeout(t *testing.T) {
	const bot = "app: cache\nimage: redis\nservers: [a]\nhealthcheck: {cmd: redis-cli ping}\n"
	cfg, err := Parse([]byte(bot + "stop_timeout: 30s\n"))
	if err != nil || cfg.StopSeconds() != "30" {
		t.Fatalf("want 30 seconds, got %q %v", cfg.StopSeconds(), err)
	}
	if cfg, err = Parse([]byte(bot)); err != nil || cfg.StopSeconds() != "" {
		t.Errorf("unset leaves docker's own: %q %v", cfg.StopSeconds(), err)
	}
	for _, v := range []string{"0s", "-5s", "1500ms", "30", "61s", "x"} {
		if _, err := Parse([]byte(bot + "stop_timeout: " + v + "\n")); err == nil || !strings.Contains(err.Error(), "stop_timeout") {
			t.Errorf("stop_timeout %s: want a refusal, got %v", v, err)
		}
	}
}

// A stop-first app's stop and health wait together stay under the server's admission budget.
func TestStopTimeoutFitsTheStopFirstLock(t *testing.T) {
	const bot = "app: cache\nimage: redis\nservers: [a]\nhealthcheck: {cmd: redis-cli ping}\nreplace: stop-first\n"
	if _, err := Parse([]byte(bot + "stop_timeout: 60s\ndeploy_timeout: 3m\n")); err != nil {
		t.Errorf("60s + 3m fits 4m: %v", err)
	}
	if _, err := Parse([]byte(bot + "stop_timeout: 60s\ndeploy_timeout: 3m1s\n")); err == nil || !strings.Contains(err.Error(), "admission lock") {
		t.Errorf("60s + 3m1s must be refused, got %v", err)
	}
}
