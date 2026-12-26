package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kopandante/boks/internal/config"
	"github.com/kopandante/boks/internal/remote"
)

// recorder is a server that also remembers what it was asked to run.
type recorder struct {
	server
	calls []string
	stdin []string // what each piped command was given, in order
	// seq, when set, is shared by the servers of a test: every call of each, as "<name> <command>", in
	// the order the fleet made them.
	seq  *[]string
	name string
	// admission is the token in the server's admission lock.
	admission string
}

func (r *recorder) Run(ctx context.Context, args ...string) (string, error) {
	r.calls = append(r.calls, strings.Join(args, " "))
	if r.seq != nil {
		*r.seq = append(*r.seq, r.name+" "+strings.Join(args, " "))
	}
	out, err := r.server.Run(ctx, args...)
	if cmd := strings.Join(args, " "); err == nil && strings.HasPrefix(cmd, "ln -sn ") {
		r.admission = args[2]
	} else if err == nil && out == "" && strings.HasPrefix(cmd, "sh -c readlink /tmp/boks.admit.lock") {
		out = r.admission
	}
	return out, err
}

func (r *recorder) Pipe(ctx context.Context, stdin []byte, args ...string) (string, error) {
	r.stdin = append(r.stdin, string(stdin))
	return r.Run(ctx, args...)
}

func (r *recorder) ran(prefix string) bool {
	for _, c := range r.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

// fleet points the command at fake servers by host and fixes the clock, for the test's duration.
func fleet(t *testing.T, servers map[string]*recorder, clock func() time.Time) {
	t.Helper()
	connect0, now0 := connect, now
	connect = func(host string) remote.Runner { return servers[host] }
	now = clock
	t.Cleanup(func() { connect, now = connect0, now0 })
}

// noNetwork is the check of the app's network, answered as docker does for one not made yet.
const noNetwork = "sh -c out=$(docker network inspect"

const twoServers = `
app: bot
image: ghcr.io/x/bot
servers: [a, b]
deploy_timeout: 2s
`

func botServer(current, previous string) *recorder {
	s := server{
		"sh -c ls -1":                       "bot-v1-1.json\nbot-v2-2.json\nbot-v3-3.json\n",
		"sh -c cat '.boks/bot/current'":     current + "\n",
		"cat .boks/bot/releases/" + current: `{"id":"` + current + `","previous":"` + previous + `"}`,
		"cat .boks/bot/releases/bot-v1-1":   `{"id":"bot-v1-1","app":"bot","image":"ghcr.io/x/bot","tag":"v1","ports":[]}`,
		"cat .boks/bot/releases/bot-v2-2":   `{"id":"bot-v2-2","app":"bot","image":"ghcr.io/x/bot","tag":"v2","ports":[]}`,
		noNetwork:                           "absent",
	}
	return &recorder{server: s}
}

func parseConfig(t *testing.T, yaml string) *config.Config {
	t.Helper()
	cfg, err := config.Parse([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// changed says whether the server was touched: a lock taken or a docker command other than a read. The
// checks a multi-server command asks first read the proxy's state with `docker ps`, and change nothing.
func (r *recorder) changed() bool {
	if r.ran("mkdir") {
		return true
	}
	for _, c := range r.calls {
		if strings.HasPrefix(c, "docker ") && !strings.HasPrefix(c, "docker ps ") {
			return true
		}
	}
	return false
}

// After a deploy that reached only server a, a plain rollback would take a back to v2 and the
// healthy b back to v1. Every server is asked first, and nothing is touched on either.
func TestRollbackRefusesWhenServersWouldDiverge(t *testing.T) {
	a, b := botServer("bot-v3-3", "bot-v2-2"), botServer("bot-v2-2", "bot-v1-1")
	fleet(t, map[string]*recorder{"a": a, "b": b}, time.Now)
	err := dispatch(context.Background(), parseConfig(t, twoServers), []string{"rollback"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "different releases") {
		t.Fatalf("want a refusal naming the divergence, got %v", err)
	}
	for name, s := range map[string]*recorder{"a": a, "b": b} {
		if s.changed() {
			t.Errorf("server %s must be left alone: %v", name, s.calls)
		}
	}
}

// A release missing on the second server stops the rollback before the first one changes.
func TestRollbackRefusesWhenAServerLacksTheRelease(t *testing.T) {
	a, b := botServer("bot-v3-3", "bot-v2-2"), botServer("bot-v3-3", "bot-v2-2")
	delete(b.server, "cat .boks/bot/releases/bot-v1-1")
	fleet(t, map[string]*recorder{"a": a, "b": b}, time.Now)
	err := dispatch(context.Background(), parseConfig(t, twoServers), []string{"rollback", "bot-v1-1"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "no server was rolled back") {
		t.Fatalf("want a refusal before anything changed, got %v", err)
	}
	if a.changed() {
		t.Errorf("server a must be left alone: %v", a.calls)
	}
}

// A release whose files are gone on the second server stops the rollback before the first one changes.
func TestRollbackRefusesWhenAServerLacksTheReleasesFiles(t *testing.T) {
	const v2 = `{"version":6,"id":"bot-v2-2","app":"bot","image":"ghcr.io/x/bot","tag":"v2","ports":[],"networks":[{"name":"boks-bot","aliases":["bot"]}],"files":[{"name":"0-site.conf","target":"/etc/site.conf"}]}`
	a, b := botServer("bot-v3-3", "bot-v2-2"), botServer("bot-v3-3", "bot-v2-2")
	a.server["cat .boks/bot/releases/bot-v2-2"], b.server["cat .boks/bot/releases/bot-v2-2"] = v2, v2
	a.server["sh -c for f in"], b.server["sh -c for f in"] = "present", ".boks/bot/files/bot-v2-2/0-site.conf"
	fleet(t, map[string]*recorder{"a": a, "b": b}, time.Now)
	err := dispatch(context.Background(), parseConfig(t, twoServers), []string{"rollback"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "no server was rolled back") || !strings.Contains(err.Error(), "0-site.conf") {
		t.Fatalf("want a refusal naming the missing file before anything changed, got %v", err)
	}
	if a.changed() {
		t.Errorf("server a must be left alone: %v", a.calls)
	}
}

// The files are read from beside boks.yml and go to every server; one that cannot be read refuses
// the deploy before any server is reached.
func TestDeployCarriesTheFilesOfTheConfig(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "site.conf"), []byte("server {}"), 0o644); err != nil {
		t.Fatal(err)
	}
	newServer := func() *recorder {
		return &recorder{server: server{"docker inspect --type image": "[]", "docker image inspect": `["CMD","true"]`,
			"docker inspect --format": "healthy", noNetwork: "absent", "sh -c cd": "/home/u/.boks/bot/files/x"}}
	}
	a, b := newServer(), newServer()
	fleet(t, map[string]*recorder{"a": a, "b": b}, func() time.Time { return time.Unix(1600000000, 0) })
	cfg := parseConfig(t, twoServers+"files: [site.conf:/etc/site.conf]\n")
	cfg.Dir = dir
	if err := dispatch(context.Background(), cfg, []string{"deploy", "v4"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]*recorder{"a": a, "b": b} {
		if !slices.Contains(s.stdin, "server {}") || !s.ran("docker run -d --name bot-v4-1600000000 ") {
			t.Errorf("server %s must get the file and start the release: %v", name, s.calls)
		}
	}

	c := newServer()
	fleet(t, map[string]*recorder{"a": c, "b": c}, time.Now)
	cfg.Files = []string{"missing.conf:/etc/site.conf"}
	if err := dispatch(context.Background(), cfg, []string{"deploy", "v5"}, io.Discard); err == nil || !strings.Contains(err.Error(), "missing.conf") {
		t.Fatalf("want a refusal naming the file, got %v", err)
	}
	if len(c.calls) != 0 {
		t.Errorf("no server may be reached before the files are read: %v", c.calls)
	}
}

// One deploy is one release id on every server, however long the first server takes: the clock
// moves on between them, the stamp does not.
func TestDeployNamesTheReleaseOnceForAllServers(t *testing.T) {
	a := &recorder{server: server{"docker inspect --type image": "[]", "docker image inspect": `["CMD","true"]`, "docker inspect --format": "healthy", noNetwork: "absent"}}
	b := &recorder{server: server{"docker inspect --type image": "[]", "docker image inspect": `["CMD","true"]`, "docker inspect --format": "healthy", noNetwork: "absent"}}
	tick := time.Unix(1600000000, 0)
	fleet(t, map[string]*recorder{"a": a, "b": b}, func() time.Time { tick = tick.Add(5 * time.Second); return tick })
	if err := dispatch(context.Background(), parseConfig(t, twoServers), []string{"deploy", "v4"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]*recorder{"a": a, "b": b} {
		if !s.ran("docker run -d --name bot-v4-1600000005 ") {
			t.Errorf("server %s: want the release named by the command's one stamp: %v", name, s.calls)
		}
	}
}

// `boks proxy boot` changes what every app on the server shares — the proxy and its networks — so it
// takes the server's admission lock around the boot, under a holder no deploy mistakes for its own.
func TestProxyBootTakesTheAdmissionLock(t *testing.T) {
	a := &recorder{server: server{"docker ps -a --filter name=^boks-proxy$": "running\tcaddy", "docker exec boks-proxy cat /proc/sys/net/ipv4/tcp_migrate_req": "1"}}
	fleet(t, map[string]*recorder{"a": a}, time.Now)
	if err := dispatch(context.Background(), parseConfig(t, "app: bot\nimage: x\nservers: [a]\n"), []string{"proxy", "boot"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	took, booted, gave := -1, -1, -1
	for i, c := range a.calls {
		switch {
		case strings.HasPrefix(c, "ln -sn _proxy.") && took < 0:
			took = i
		case strings.HasPrefix(c, "docker ps -a --filter name=^boks-proxy$") && booted < 0:
			booted = i
		case strings.HasPrefix(c, "sh -c [ \"$(readlink /tmp/boks.admit.lock)\" = '_proxy."):
			gave = i
		}
	}
	if took < 0 || booted < took || gave < booted {
		t.Errorf("want the lock taken, the proxy booted, the lock given back: %d %d %d %v", took, booted, gave, a.calls)
	}
}

// `boks proxy list` shows every app's routes from the fragments on the server: host, the copy it
// dials, how TLS is served, and for a route under a path the path and what the app sees.
func TestProxyListShowsTheRoutesOfEveryApp(t *testing.T) {
	a := &recorder{server: server{"sh -c for f in": `{"app":"bot","routes":[{"host":"b.example.com","dial":"bot-v1-1:80"},` +
		`{"host":"b.example.com","path":"/api/images","path_rewrite":"/img","dial":"bot-v1-1:81"},{"host":"b.example.com","path":"/s","strip_path":true,"dial":"bot-v1-1:82"}]}` + "\n" +
		`{"app":"demo","routes":[{"host":"a.example.com","dial":"demo-v2-2:3000","tls":true},` +
		`{"host":"w.example.com","dial":"demo-v2-2:3001","tls":true,"cert":{"certificate":"/certs/boks/_.example.com.crt","key":"k"}}]}`}}
	fleet(t, map[string]*recorder{"a": a}, time.Now)
	var out strings.Builder
	if err := dispatch(context.Background(), parseConfig(t, "app: bot\nimage: x\nservers: [a]\n"), []string{"proxy", "list"}, &out); err != nil {
		t.Fatal(err)
	}
	want := "== a\nbot\tb.example.com → bot-v1-1:80\thttp\nbot\tb.example.com/api/images (as /img) → bot-v1-1:81\thttp\n" +
		"bot\tb.example.com/s (stripped) → bot-v1-1:82\thttp\ndemo\ta.example.com → demo-v2-2:3000\ttls acme\n" +
		"demo\tw.example.com → demo-v2-2:3001\ttls /certs/boks/_.example.com.crt\n"
	if out.String() != want {
		t.Errorf("got\n%s\nwant\n%s", out.String(), want)
	}
}

// On a server still on kamal-proxy there are no fragments while kamal-proxy serves every app's routes:
// `boks proxy list` and `boks ps` say to migrate rather than print an empty list.
func TestRoutesOnAKamalServerAreNotShownAsNone(t *testing.T) {
	a := &recorder{server: server{"docker ps -a --filter name=^boks-proxy$": "running\t"}}
	fleet(t, map[string]*recorder{"a": a}, time.Now)
	cfg := parseConfig(t, "app: bot\nimage: x\nservers: [a]\nports: [{name: web, port: 80, host: b.example.com}]\n")
	for _, args := range [][]string{{"proxy", "list"}, {"ps"}} {
		if err := dispatch(context.Background(), cfg, args, io.Discard); err == nil || !strings.Contains(err.Error(), "boks proxy migrate") {
			t.Errorf("%v: want the migration asked for, got %v", args, err)
		}
	}
}

// `boks proxy migrate` changes the whole server: it runs under the admission lock like a proxy boot.
func TestProxyMigrateTakesTheAdmissionLock(t *testing.T) {
	a := &recorder{server: server{"docker ps -a --filter name=^boks-proxy$": "running\tcaddy", "docker exec boks-proxy cat /proc/sys/net/ipv4/tcp_migrate_req": "1"}}
	fleet(t, map[string]*recorder{"a": a}, time.Now)
	var out strings.Builder
	if err := dispatch(context.Background(), parseConfig(t, "app: bot\nimage: x\nservers: [a]\n"), []string{"proxy", "migrate"}, &out); err != nil {
		t.Fatal(err)
	}
	if !a.ran("ln -sn _proxy.") || !strings.Contains(out.String(), "Caddy already") {
		t.Errorf("want the migration run under the lock: %q %v", out.String(), a.calls)
	}
}

// A token the config declares and the environment lacks refuses a deploy before any server is reached
// (E6): not one command runs, not even the lock.
func TestAMissingRegistryTokenReachesNoServer(t *testing.T) {
	a, b := &recorder{server: server{}}, &recorder{server: server{}}
	fleet(t, map[string]*recorder{"a": a, "b": b}, time.Now)
	lookup0 := lookupEnv
	lookupEnv = func(string) (string, bool) { return "", false }
	t.Cleanup(func() { lookupEnv = lookup0 })
	cfg := parseConfig(t, "app: bot\nimage: registry.depot.dev/p\nservers: [a, b]\n"+
		"registry: {host: registry.depot.dev, token_env: DEPOT_TOKEN}\n")
	if err := dispatch(context.Background(), cfg, []string{"deploy", "v2"}, io.Discard); err == nil || !strings.Contains(err.Error(), "DEPOT_TOKEN is not set") {
		t.Errorf("want the missing token named, got %v", err)
	}
	if len(a.calls)+len(b.calls) != 0 {
		t.Errorf("no server is reached: %v %v", a.calls, b.calls)
	}
}

// Without the token a rollback goes through where the images are kept, and is refused before any server
// changes when one of them would have to pull (boks#59).
func TestRollbackNeedsTheTokenOnlyToPull(t *testing.T) {
	lookup0 := lookupEnv
	lookupEnv = func(string) (string, bool) { return "", false }
	t.Cleanup(func() { lookupEnv = lookup0 })
	const image = "sh -c out=$(docker image inspect"
	for _, servers := range []string{"[a]", "[a, b]"} {
		for _, kept := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s kept=%v", servers, kept), func(t *testing.T) {
				boxes := map[string]*recorder{"a": botServer("bot-v2-2", "bot-v1-1"), "b": botServer("bot-v2-2", "bot-v1-1")}
				for _, s := range boxes {
					s.server["cat .boks/bot/releases/bot-v1-1"] = `{"id":"bot-v1-1","app":"bot","image":"registry.depot.dev/p","tag":"v1","ports":[]}`
					s.server["docker image inspect"] = `["CMD","true"]`
					s.server["docker inspect --format"] = "healthy"
					s.server[image] = "present"
				}
				last := boxes[strings.Trim(servers[len(servers)-2:], "]")]
				if !kept {
					last.server[image] = "absent"
				}
				fleet(t, boxes, func() time.Time { return time.Unix(1700000000, 0) })
				cfg := parseConfig(t, "app: bot\nimage: registry.depot.dev/p\nservers: "+servers+"\ndeploy_timeout: 2s\n"+
					"registry: {host: registry.depot.dev, token_env: DEPOT_TOKEN}\n")
				err := dispatch(context.Background(), cfg, []string{"rollback"}, io.Discard)
				if kept {
					if err != nil || !last.ran("docker run -d --name bot-v1-1700000000") {
						t.Errorf("want the rollback done without a token: %v %v", err, last.calls)
					}
					return
				}
				if err == nil || !strings.Contains(err.Error(), "DEPOT_TOKEN is not set") || !strings.Contains(err.Error(), "has to be pulled") {
					t.Errorf("want the missing token and the reason named, got %v", err)
				}
				for name, s := range boxes {
					if s.ran("docker run") || s.ran("docker stop") || s.ran("sh -c conf=") {
						t.Errorf("%s must be left as it was: %v", name, s.calls)
					}
				}
			})
		}
	}
}

// Not knowing whether the image is there is not having it: without a token the rollback is refused while
// every server is as it was, whether the last one answers unclearly or not at all (boks#215).
func TestRollbackWithoutATokenRefusesAnUnknownImage(t *testing.T) {
	lookup0 := lookupEnv
	lookupEnv = func(string) (string, bool) { return "", false }
	t.Cleanup(func() { lookupEnv = lookup0 })
	const image = "sh -c out=$(docker image inspect"
	for _, servers := range []string{"[a]", "[a, b]"} {
		for _, answer := range []string{"unknown", "error"} {
			t.Run(servers+" "+answer, func(t *testing.T) {
				boxes := map[string]*recorder{"a": botServer("bot-v2-2", "bot-v1-1"), "b": botServer("bot-v2-2", "bot-v1-1")}
				for _, s := range boxes {
					s.server["cat .boks/bot/releases/bot-v1-1"] = `{"id":"bot-v1-1","app":"bot","image":"registry.depot.dev/p","tag":"v1","ports":[]}`
					s.server["docker image inspect"] = `["CMD","true"]`
					s.server["docker inspect --format"] = "healthy"
					s.server[image] = "present"
				}
				last := boxes["a"]
				if servers == "[a, b]" {
					last = boxes["b"]
				}
				if last.server[image] = answer; answer == "error" {
					delete(last.server, image)
					last.server["fail"] = image
				}
				fleet(t, boxes, func() time.Time { return time.Unix(1700000000, 0) })
				cfg := parseConfig(t, "app: bot\nimage: registry.depot.dev/p\nservers: "+servers+"\ndeploy_timeout: 2s\n"+
					"registry: {host: registry.depot.dev, token_env: DEPOT_TOKEN}\n")
				err := dispatch(context.Background(), cfg, []string{"rollback"}, io.Discard)
				if err == nil || !strings.Contains(err.Error(), "DEPOT_TOKEN is not set") || !strings.Contains(err.Error(), "could not tell whether") {
					t.Errorf("want the doubt and the missing token named, got %v", err)
				}
				for name, s := range boxes {
					if s.changed() {
						t.Errorf("%s must be left as it was: %v", name, s.calls)
					}
				}
			})
		}
	}
}

// The token the environment holds is what deploy and rollback hand to the login on the server:
// through dispatch, not only through a test that builds the options itself.
func TestTheRegistryTokenReachesTheLogin(t *testing.T) {
	const login = "sh -c conf=${DOCKER_CONFIG:-$HOME/.docker}"
	registry := map[string]string{
		"docker info --format":             `{"InsecureRegistryCIDRs":["127.0.0.0/8"],"IndexConfigs":{}}`,
		"getent ahosts":                    "34.1.2.3 STREAM registry.depot.dev",
		"sh -c out=$(docker image inspect": "absent",
	}
	a := botServer("bot-v2-2", "bot-v1-1")
	for k, v := range registry {
		a.server[k] = v
	}
	a.server["cat .boks/bot/releases/bot-v1-1"] = `{"id":"bot-v1-1","app":"bot","image":"registry.depot.dev/p","tag":"v1","ports":[]}`
	fleet(t, map[string]*recorder{"a": a}, func() time.Time { return time.Unix(1700000000, 0) })
	lookup0 := lookupEnv
	lookupEnv = func(k string) (string, bool) { return "tok", k == "DEPOT_TOKEN" }
	t.Cleanup(func() { lookupEnv = lookup0 })
	cfg := parseConfig(t, "app: bot\nimage: registry.depot.dev/p\nservers: [a]\ndeploy_timeout: 2s\n"+
		"registry: {host: registry.depot.dev, token_env: DEPOT_TOKEN}\n")
	for _, args := range [][]string{{"deploy", "v2"}, {"rollback"}} {
		a.calls, a.stdin = nil, nil
		_ = dispatch(context.Background(), cfg, args, io.Discard) // how the rest of the run goes is not the question
		if !slices.Contains(a.stdin, "tok") || !a.ran(login) {
			t.Errorf("%v: the token must reach the login script: %q %v", args, a.stdin, a.calls)
		}
		if a.ran("docker pull") {
			t.Errorf("%v: no pull goes around the login: %v", args, a.calls)
		}
	}
}

// The environment is read once, before any server is reached: an env_file that is not there
// refuses the deploy with every server untouched, not after the first one was deployed.
func TestAMissingEnvFileReachesNoServer(t *testing.T) {
	a, b := &recorder{server: server{}}, &recorder{server: server{}}
	fleet(t, map[string]*recorder{"a": a, "b": b}, time.Now)
	cfg := parseConfig(t, twoServers+"env_file: missing.env\n")
	cfg.Dir = t.TempDir()
	if err := dispatch(context.Background(), cfg, []string{"deploy", "v2"}, io.Discard); err == nil || !strings.Contains(err.Error(), "missing.env") {
		t.Errorf("want the missing env file named, got %v", err)
	}
	if len(a.calls)+len(b.calls) != 0 {
		t.Errorf("no server is reached: %v %v", a.calls, b.calls)
	}
}

// After the release serves on every server, each TLS host is asked from a container on every server:
// a's containers get no answer, and b, deployed and asked all the same, answers; the error names a.
func TestDeployAsksTheHairpinOnEveryServer(t *testing.T) {
	var seq []string
	answers := func(name, hairpin string) *recorder {
		return &recorder{seq: &seq, name: name, server: server{
			"docker inspect --type image": "[]", "docker image inspect": `["CMD","true"]`, "docker inspect --format": "healthy", noNetwork: "absent",
			"docker ps -a --filter name=^boks-proxy$": "running\tcaddy", "docker exec boks-proxy cat /proc/sys/net/ipv4/tcp_migrate_req": "1",
			"docker exec boks-proxy sh -c curl -q -g -sS": "\nboks-probe 200 0", "docker exec boks-proxy wget -q -O - http://127.0.0.1:2019/reverse_proxy/upstreams": "[]",
			"sh -c if [ -f '.boks/_proxy/caddy.json' ]": "absent", "sh -c cd '.boks/_proxy' && pwd -P": "/home/u/.boks/_proxy",
			"docker inspect -f {{.Image}} boks-proxy": "sha256:abc", "ip -4 route get 1.1.1.1": "1.1.1.1 via 203.0.113.1 dev eth0 src 203.0.113.7",
			"docker run --rm --pull never --network boks-web": "boks-hairpin https://web.example.com/\n" + hairpin,
		}}
	}
	a, b := answers("a", "Connecting to web.example.com (1.2.3.4:443)\nwget: download timed out"), answers("b", "  HTTP/1.1 200 OK")
	fleet(t, map[string]*recorder{"a": a, "b": b}, time.Now)
	cfg := parseConfig(t, "app: web\nimage: ghcr.io/x/web\nservers: [a, b]\ntls: true\nports:\n  - {name: web, port: 3000, host: web.example.com}\n")
	err := dispatch(context.Background(), cfg, []string{"deploy", "v1"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "a: the release serves, but a container on boks-web gets no answer from this server's proxy") || strings.Contains(err.Error(), "b:") {
		t.Fatalf("want a named, b not: %v", err)
	}
	// Fleet-wide: both releases run before the first probe, and each server is probed.
	lastRun, firstProbe, probed := -1, -1, map[string]bool{}
	for i, c := range seq {
		name, cmd, _ := strings.Cut(c, " ")
		if strings.HasPrefix(cmd, "docker run -d --name web-v1-") {
			lastRun = i
		}
		if strings.HasPrefix(cmd, "docker run --rm --pull never --network boks-web") {
			probed[name] = true
			if firstProbe < 0 {
				firstProbe = i
			}
		}
	}
	if lastRun < 0 || firstProbe < lastRun || !probed["a"] || !probed["b"] {
		t.Errorf("want every release run before any probe, and both servers probed: %v", seq)
	}
}

// A rollback asks the hairpin as a deploy does: after the restored release serves on every server, on
// every server; a's containers get no answer, b answers, and the error names a.
func TestRollbackAsksTheHairpinOnEveryServer(t *testing.T) {
	var seq []string
	answers := func(name, hairpin string) *recorder {
		s := botServer("bot-v2-2", "bot-v1-1")
		s.seq, s.name = &seq, name
		const v1 = `{"id":"bot-v1-1","app":"bot","image":"ghcr.io/x/bot","tag":"v1","ports":[{"name":"web","port":3000,"host":"bot.example.com"}],` +
			`"env_path":".boks/bot/bot-v1-1.env"}`
		for k, v := range map[string]string{
			"cat .boks/bot/releases/bot-v1-1": v1, "cat .boks/bot/releases/bot-v2-2": strings.Replace(strings.Replace(v1, "v1-1", "v2-2", 2), `"tag":"v1"`, `"tag":"v2","previous":"bot-v1-1"`, 1),
			"sh -c test -f": "present", "docker inspect --type image": "[]", "docker image inspect": `["CMD","true"]`, "docker inspect --format": "healthy",
			"docker ps -a --filter name=^boks-proxy$": "running\tcaddy", "docker exec boks-proxy cat /proc/sys/net/ipv4/tcp_migrate_req": "1",
			"docker exec boks-proxy sh -c curl -q -g -sS": "\nboks-probe 200 0", "docker exec boks-proxy wget -q -O - http://127.0.0.1:2019/reverse_proxy/upstreams": "[]",
			"sh -c if [ -f '.boks/_proxy/caddy.json' ]": "absent", "sh -c cd '.boks/_proxy' && pwd -P": "/home/u/.boks/_proxy",
			"docker inspect -f {{.Image}} boks-proxy": "sha256:abc", "ip -4 route get 1.1.1.1": "1.1.1.1 via 203.0.113.1 dev eth0 src 203.0.113.7",
			"docker run --rm --pull never --network boks-bot": "boks-hairpin https://bot.example.com/\n" + hairpin,
		} {
			s.server[k] = v
		}
		return s
	}
	a, b := answers("a", "Connecting to bot.example.com (1.2.3.4:443)\nwget: download timed out"), answers("b", "  HTTP/1.1 200 OK")
	fleet(t, map[string]*recorder{"a": a, "b": b}, time.Now)
	// Today's config names another host: the probe asks the one the restored release serves.
	cfg := parseConfig(t, twoServers+"tls: true\nports:\n  - {name: web, port: 3000, host: bot-new.example.com}\n")
	err := dispatch(context.Background(), cfg, []string{"rollback"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "a: the release serves, but a container on boks-bot gets no answer from this server's proxy") || strings.Contains(err.Error(), "b:") {
		t.Fatalf("want a named, b not: %v", err)
	}
	lastRun, firstProbe, probed := -1, -1, map[string]bool{}
	for i, c := range seq {
		name, cmd, _ := strings.Cut(c, " ")
		if strings.HasPrefix(cmd, "docker run -d --name bot-v1-") {
			lastRun = i
		}
		if strings.HasPrefix(cmd, "docker run --rm --pull never --network boks-bot") {
			if !strings.Contains(cmd, "--add-host bot.example.com:") || strings.Contains(cmd, "bot-new.example.com") {
				t.Errorf("want the restored release's host asked, not today's: %s", c)
			}
			probed[name] = true
			if firstProbe < 0 {
				firstProbe = i
			}
		}
	}
	if lastRun < 0 || firstProbe < lastRun || !probed["a"] || !probed["b"] {
		t.Errorf("want every restored release run before any probe, and both servers probed: %v", seq)
	}
}

// A CPU cap one server cannot give is found before any server changes: b has 2 CPUs, and a is not
// even pulled to.
func TestDeployAsksEveryServerForTheCPUsFirst(t *testing.T) {
	a := &recorder{server: server{"docker info --format {{.NCPU}}": "8", noNetwork: "absent"}}
	b := &recorder{server: server{"docker info --format {{.NCPU}}": "2", noNetwork: "absent"}}
	fleet(t, map[string]*recorder{"a": a, "b": b}, time.Now)
	cfg := parseConfig(t, twoServers+"cpus: 4\n")
	err := dispatch(context.Background(), cfg, []string{"deploy", "v2"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "b: cpus: 4 is more than the 2 CPUs") || !strings.Contains(err.Error(), "no server was deployed") {
		t.Fatalf("want b named before anything changes: %v", err)
	}
	if a.ran("docker pull") || a.ran("mkdir") || b.ran("docker pull") {
		t.Errorf("no server may change: a %v, b %v", a.calls, b.calls)
	}
}

// What b would refuse for — memory, a name taken on the app's network, an app it uses that is not
// there — is found before a, which refuses nothing, is touched (boks#57).
func TestDeployAsksEveryServerBeforeTheFirstChanges(t *testing.T) {
	const boxes = "sh -c ids=$(docker ps -aq --no-trunc)"
	box := func(owner, network, alias string) string {
		return `{"id":"0123456789abcdef","name":"/` + owner + `-v1-1","hostname":"h","labels":{"boks.app":"` + owner + `"},"networks":{"` + network +
			`":{"Aliases":["` + alias + `"],"DNSNames":null}},"running":true,"health":"healthy"}`
	}
	healthy := func() *recorder {
		return &recorder{server: server{"docker inspect --type image": "[]", "docker image inspect": `["CMD","true"]`, "docker inspect --format": "healthy",
			"cat /proc/meminfo": "MemAvailable: 8000000 kB"}}
	}
	for name, c := range map[string]struct {
		cfg, want string
		a, b      map[string]string
	}{
		"memory": {"memory: 1g\n", "b: preliminary memory check: bot needs 1g",
			map[string]string{noNetwork: "absent"}, map[string]string{noNetwork: "absent", "cat /proc/meminfo": "MemAvailable: 500000 kB"}},
		"network": {"", "b: other-v1-1 answers to bot",
			map[string]string{noNetwork: "absent"}, map[string]string{noNetwork: "absent", boxes: box("other", "boks-bot", "bot")}},
		"uses": {"uses: [cache]\n", "b: uses: cache: network boks-cache does not exist",
			map[string]string{boxes: box("cache", "boks-cache", "cache"), noNetwork + " --format '{{json .Labels}}' 'boks-bot'": "absent",
				noNetwork + " --format '{{json .Labels}}' 'boks-cache'": `{"boks.app":"cache"}`}, map[string]string{noNetwork: "absent"}},
	} {
		t.Run(name, func(t *testing.T) {
			a, b := healthy(), healthy()
			for k, v := range c.a {
				a.server[k] = v
			}
			for k, v := range c.b {
				b.server[k] = v
			}
			fleet(t, map[string]*recorder{"a": a, "b": b}, time.Now)
			err := dispatch(context.Background(), parseConfig(t, twoServers+c.cfg), []string{"deploy", "v2"}, io.Discard)
			if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "no server was deployed") {
				t.Errorf("want %q and no server deployed, got %v", c.want, err)
			}
			for n, s := range map[string]*recorder{"a": a, "b": b} {
				if s.ran("mkdir") || s.ran("docker pull") || s.ran("docker run") || s.ran("docker create") || len(s.stdin) > 0 {
					t.Errorf("server %s must be left alone: %v", n, s.calls)
				}
			}
		})
	}
}

// One server has none before it to protect: its deploy asks nothing twice, and takes no longer.
func TestDeployToOneServerAsksNoCheckFirst(t *testing.T) {
	a := &recorder{server: server{"docker inspect --type image": "[]", "docker image inspect": `["CMD","true"]`, "docker inspect --format": "healthy",
		noNetwork: "absent", "cat /proc/meminfo": "MemAvailable: 8000000 kB"}}
	fleet(t, map[string]*recorder{"a": a}, time.Now)
	cfg := parseConfig(t, strings.Replace(twoServers, "[a, b]", "[a]", 1)+"memory: 1g\n")
	if err := dispatch(context.Background(), cfg, []string{"deploy", "v2"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if len(a.calls) < 2 || !strings.HasPrefix(a.calls[0], "docker ps -a --filter label=boks.app=bot ") || !strings.HasPrefix(a.calls[1], "sh -c [ ! -d /tmp/boks-bot.lock ]") {
		t.Errorf("want the deploy itself to come first, got %v", a.calls)
	}
}

// `boks proxy upgrade` with a proxy_image older than the proxy the server runs refuses and pulls
// nothing; --force goes on to the pull (boks#145).
func TestProxyUpgradeRefusesAnOlderImageWithoutForce(t *testing.T) {
	running := "ghcr.io/kopandante/boks-caddy:2.11.7-fp0aab84d-ban10-gate9-go1.27.3"
	cfg := "app: bot\nimage: x\nservers: [a]\nproxy_image: ghcr.io/kopandante/boks-caddy:2.11.7-fp0aab84d-ban9-gate4-go1.27.3\n"
	for _, args := range [][]string{{"proxy", "upgrade"}, {"proxy", "upgrade", "--force"}} {
		a := &recorder{server: server{"docker ps -a --filter name=^boks-proxy$": "running\tcaddy", "sh -c docker inspect -f": running}}
		fleet(t, map[string]*recorder{"a": a}, time.Now)
		err := dispatch(context.Background(), parseConfig(t, cfg), args, io.Discard)
		forced := len(args) == 3
		if refused := err != nil && strings.Contains(err.Error(), "older than the running"); refused == forced {
			t.Errorf("%v: %v", args, err)
		}
		if pulled := a.ran("docker pull"); pulled != forced {
			t.Errorf("%v: pulled %v: %v", args, pulled, a.calls)
		}
	}
}
