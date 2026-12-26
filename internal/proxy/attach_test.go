package proxy

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// answering is a server whose proxy is on boks and whose every container is its app's, on the app's own
// network; it keeps the calls.
type answering struct{ calls [][]string }

func (a *answering) Run(_ context.Context, args ...string) (string, error) {
	a.calls = append(a.calls, args)
	var b strings.Builder
	switch args[3] {
	case readName:
		b.WriteString("proxy\tboks\n")
		for i := 5; i+1 < len(args); i += 2 {
			app := strings.TrimSuffix(args[i], "-v1-1")
			fmt.Fprintf(&b, "on\t%s\t%s|boks-%s boks-cache\n", args[i], app, app)
		}
	case joinName:
		for i := 5; i+2 < len(args); i += 3 {
			fmt.Fprintf(&b, "joined\t%s\n", args[i])
		}
	}
	return b.String(), nil
}

func (a *answering) Pipe(ctx context.Context, _ []byte, args ...string) (string, error) {
	return a.Run(ctx, args...)
}

// manyRoutes is n apps, each with two routes to its one container.
func manyRoutes(n int) []Fragment {
	fs := make([]Fragment, n)
	for i := range fs {
		app := fmt.Sprintf("app%d", i)
		fs[i] = Fragment{App: app, Routes: []Route{
			{Host: app + ".example.com", Dial: app + "-v1-1:3000"},
			{Host: "api." + app + ".example.com", Dial: app + "-v1-1:3001"},
		}}
	}
	return fs
}

// The proxy joins its routes' networks in two calls over SSH however many apps it routes to — one reads,
// one joins, and none joins when nothing is missing: in an upgrade the joins run while 80 and 443 are
// down, and a call each cost hb-sites about 40 s on 22.11. The read names each container once, with the
// host of its first route; the join names each network the proxy misses once, with its route.
func TestReattachIsTwoCalls(t *testing.T) {
	for _, n := range []int{0, 1, 5, 20} {
		a := &answering{}
		var log strings.Builder
		if err := reattach(context.Background(), a, &log, Container, manyRoutes(n)); err != nil {
			t.Fatal(err)
		}
		if want := min(n, 1) + 1; len(a.calls) != want {
			t.Fatalf("%d apps: want %d calls, got %d: %v", n, want, len(a.calls), a.calls)
		}
		read := []string{"sh", "-c", readScript, readName, Container}
		join := []string{"sh", "-c", joinScript, joinName, Container}
		for i := range n {
			app := fmt.Sprintf("app%d", i)
			read = append(read, app+"-v1-1", app+".example.com")
			join = append(join, "boks-"+app, app+".example.com", app+"-v1-1")
		}
		if !slices.Equal(a.calls[0], read) {
			t.Errorf("%d apps: want the read %q, got %q", n, read[3:], a.calls[0][3:])
		}
		if n > 0 && !slices.Equal(a.calls[1], join) {
			t.Errorf("%d apps: want the join %q, got %q", n, join[3:], a.calls[1][3:])
		}
		if got := strings.Count(log.String(), "proxy: joined network boks-app"); got != n {
			t.Errorf("%d apps: want each join said, got %d: %q", n, got, log.String())
		}
	}
}

// A route host reaches the scripts without control characters: an argument of a process cannot carry
// a NUL, and the host is only named in their messages.
func TestReattachHostsWithoutControlCharacters(t *testing.T) {
	a := &answering{}
	fs := []Fragment{{App: "app0", Routes: []Route{{Host: "api.example.com{x\x00}\n", Dial: "app0-v1-1:80"}}}}
	if err := reattach(context.Background(), a, io.Discard, Container, fs); err != nil {
		t.Fatal(err)
	}
	for _, call := range a.calls {
		for _, arg := range call[4:] {
			if strings.ContainsAny(arg, "\x00\n") {
				t.Errorf("want no control characters in %q", arg)
			}
		}
	}
}

// A read that came back without a line for every container fails the boot rather than leaving the
// proxy off a network it was never told of.
func TestReattachRefusesAShortRead(t *testing.T) {
	f := &fake{state: running, out: map[string]string{}}
	short := &shortRead{f}
	if err := reattach(context.Background(), short, io.Discard, Container, manyRoutes(3)); err == nil || !strings.Contains(err.Error(), "2 of 3 came back") {
		t.Errorf("want the short read refused, got %v", err)
	}
}

type shortRead struct{ *fake }

func (s *shortRead) Run(ctx context.Context, args ...string) (string, error) {
	// A line of a container it was not asked of counts for nothing.
	return "proxy\tboks\non\tapp0-v1-1\tapp0|boks-app0\ngone\tapp1-v1-1\non\tstranger-v1-1\t|boks\n", nil
}

// Two containers on one network the proxy is not on make one join of it.
func TestReattachJoinsASharedNetworkOnce(t *testing.T) {
	f := &fake{state: running, out: map[string]string{networksOf: "boks", inspectOf + "'b-v1-1'": "|boks-test", inspectOf + "'c-v1-1'": "|boks-test"}}
	fs := []Fragment{{App: "b", Routes: []Route{{Host: "b.example.com", Dial: "b-v1-1:80"}}}, {App: "c", Routes: []Route{{Host: "c.example.com", Dial: "c-v1-1:80"}}}}
	if err := reattach(context.Background(), f, io.Discard, Container, fs); err != nil || !slices.Equal(joins(f.calls), []string{"docker network connect boks-test boks-proxy"}) {
		t.Errorf("want boks-test joined once: %v %v", err, f.calls)
	}
}

// What the scripts say they did, the boot says: a line per network joined, a warning per route to a
// container that is gone.
func TestReattachSaysWhatTheScriptsDid(t *testing.T) {
	g := &fake{state: running, out: routes()}
	g.out[inspectOf+"'a-v1-1'"] = "<gone>"
	g.out[networksOf] = "boks"
	fs := []Fragment{{App: "a", Routes: []Route{{Host: "a.example.com", Dial: "a-v1-1:3000"}}}, {App: "b", Routes: []Route{{Host: "b.example.com", Dial: "b-v1-1:80"}}}}
	var log strings.Builder
	if err := reattach(context.Background(), g, &log, Container, fs); err != nil {
		t.Fatal(err)
	}
	if want := "warning: the route of a.example.com dials a-v1-1, which is gone; deploying a again repairs it\n" +
		"proxy: joined network boks-test\n"; log.String() != want {
		t.Errorf("want %q, got %q", want, log.String())
	}
}

// fakeDocker is a docker for the scripts: the proxy's networks in proxy.nets, a container's app and
// networks in c-NAME as docker inspect prints them, a join appended to joined. fail-inspect-NAME makes
// the inspect of NAME fail, fail-net-NET the join of NET, fail-ls the listing of the proxy.
const fakeDocker = `#!/bin/sh
d=$FAKE_DOCKER
case "$1 $2" in
"container ls")
	if [ -f "$d/fail-ls" ]; then echo "Cannot connect to the Docker daemon" >&2; exit 1; fi
	cat "$d/proxy.nets" ;;
"container inspect")
	c=$5
	if [ -f "$d/fail-inspect-$c" ]; then printf 'Error response from daemon:\nbusy\n' >&2; exit 1; fi
	if [ ! -f "$d/c-$c" ]; then echo "Error: No such container: $c" >&2; exit 1; fi
	cat "$d/c-$c" ;;
"network connect")
	if [ -f "$d/fail-net-$3" ]; then printf 'Error response from daemon:\nnetwork %s not found\n' "$3" >&2; exit 1; fi
	echo "$3 $4" >> "$d/joined" ;;
*) echo "unexpected docker $*" >&2; exit 2 ;;
esac
`

// runScript runs script as $0 name with sh, as the server's shell would, on a docker made of files in dir.
func runScript(t *testing.T, dir, script, name string, args ...string) (string, string, error) {
	t.Helper()
	cmd := exec.Command("sh", append([]string{"-c", script, name}, args...)...)
	cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "FAKE_DOCKER="+dir)
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	return out.String(), errb.String(), err
}

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func exitCode(err error) int {
	if e, ok := err.(*exec.ExitError); ok {
		return e.ExitCode()
	}
	if err != nil {
		return -1
	}
	return 0
}

// The read prints the proxy's networks and a line per container in their order — what docker inspect says
// of it, or that it is gone; it joins nothing. Any other failure stops it with exit 1 and one line naming
// the route.
func TestTheReadScript(t *testing.T) {
	files := map[string]string{
		"docker": fakeDocker, "proxy.nets": "boks,boks-old\n",
		"c-a-v1-1": "a|boks-a boks-cache \n", "c-b-v1-1": "|boks-test boks \n",
	}
	dir := t.TempDir()
	writeFiles(t, dir, files)
	out, stderr, err := runScript(t, dir, readScript, readName, Container, "a-v1-1", "a.example.com", "gone-v1-1", "g.example.com", "b-v1-1", "b.example.com")
	if err != nil {
		t.Fatalf("%v: %s", err, stderr)
	}
	if want := "proxy\tboks,boks-old\non\ta-v1-1\ta|boks-a boks-cache \ngone\tgone-v1-1\non\tb-v1-1\t|boks-test boks \n"; out != want {
		t.Errorf("want %q, got %q", want, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "joined")); err == nil {
		t.Error("the read joined a network")
	}
	for _, c := range []struct{ fail, want string }{
		{"fail-inspect-b-v1-1", "the route of b.example.com dials b-v1-1, whose networks could not be read: Error response from daemon: busy"},
		{"fail-ls", "checking the proxy networks: Cannot connect to the Docker daemon"},
	} {
		dir := t.TempDir()
		writeFiles(t, dir, files)
		writeFiles(t, dir, map[string]string{c.fail: ""})
		_, stderr, err := runScript(t, dir, readScript, readName, Container, "a-v1-1", "a.example.com", "b-v1-1", "b.example.com")
		if code := exitCode(err); code != 1 || !strings.Contains(stderr, c.want) || strings.Contains(stderr, "\n") {
			t.Errorf("%s: want exit 1 and one line %q, got %d %q", c.fail, c.want, code, stderr)
		}
	}
}

// The join joins the networks in their order and says each; the first that fails stops it with exit 1,
// the networks joined by then on stderr — they stay, and the runner keeps no stdout of a failed call — and
// last one line naming the route, the container and the network; nothing after is tried.
func TestTheJoinScript(t *testing.T) {
	list := []string{Container, "boks-a", "a.example.com", "a-v1-1", "boks-b", "b.example.com", "b-v1-1", "boks-c", "c.example.com", "c-v1-1"}
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"docker": fakeDocker})
	out, stderr, err := runScript(t, dir, joinScript, joinName, list...)
	joined, _ := os.ReadFile(filepath.Join(dir, "joined"))
	if err != nil || out != "joined\tboks-a\njoined\tboks-b\njoined\tboks-c\n" || string(joined) != "boks-a boks-proxy\nboks-b boks-proxy\nboks-c boks-proxy\n" {
		t.Errorf("want three joined and said: %v %q %q %q", err, out, joined, stderr)
	}
	dir = t.TempDir()
	writeFiles(t, dir, map[string]string{"docker": fakeDocker, "fail-net-boks-b": ""})
	_, stderr, err = runScript(t, dir, joinScript, joinName, list...)
	joined, _ = os.ReadFile(filepath.Join(dir, "joined"))
	want := "joined\tboks-a\nthe route of b.example.com cannot reach b-v1-1: joining network boks-b: Error response from daemon: network boks-b not found"
	if code := exitCode(err); code != 1 || strings.TrimSpace(stderr) != want || string(joined) != "boks-a boks-proxy\n" {
		t.Errorf("want exit 1, the joined boks-a then one line %q, boks-a alone joined: %d %q %q", want, code, stderr, joined)
	}
}

// onHost runs the calls of reattach on this machine, as the server's shell would run them, and counts them.
type onHost struct {
	calls int
	// afterRead runs once the first call is done: what changes on the server between the read and the join.
	afterRead func()
	// said is what each call printed, or its failure.
	said []string
}

func (h *onHost) Run(ctx context.Context, args ...string) (string, error) {
	h.calls++
	if h.calls == 2 && h.afterRead != nil {
		h.afterRead()
	}
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		err = fmt.Errorf("%s: %w: %s", args[0], err, strings.TrimSpace(errb.String()))
		h.said = append(h.said, err.Error())
		return "", err
	}
	h.said = append(h.said, out.String())
	return strings.TrimSpace(out.String()), nil
}

func (h *onHost) Pipe(ctx context.Context, _ []byte, args ...string) (string, error) {
	return h.Run(ctx, args...)
}

// On a real docker (BOKS_DOCKER=1, the CI job proxy attach). A proxy created and not started, as an
// upgrade makes it, joins twenty apps' own networks in two calls, and not the network the apps share; a
// route to a container that is gone is a warning. Then a deploy retires the tenth app between the read and
// the join. A created proxy is joined to its gone network all the same — docker checks a network of a
// container only when it starts — and the start is what fails, which puts the old proxy back in an
// upgrade. A running proxy, as a boot finds one, is refused at that network: the route, the container and
// the network named, the nine before it joined, none after.
func TestReattachOnDocker(t *testing.T) {
	// It creates and removes boks-proxy: only on a runner of CI, never with a docker that may be a server's.
	if os.Getenv("BOKS_DOCKER") != "1" || os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("needs docker on a CI runner: BOKS_DOCKER=1 under GitHub Actions")
	}
	if out, err := exec.Command("docker", "container", "inspect", Container).CombinedOutput(); err == nil || !strings.Contains(string(out), "No such") {
		t.Fatalf("a %s is there already, or docker is not answering: %v %s", Container, err, out)
	}
	const image = "busybox:1.37.0"
	docker := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("docker", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("docker %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	quiet := func(args ...string) { exec.Command("docker", args...).Run() }
	docker("pull", "-q", image)
	teardown := func() {
		quiet("rm", "-f", Container)
		for i := range 20 {
			quiet("rm", "-f", fmt.Sprintf("it%d-v1-1", i))
			quiet("network", "rm", fmt.Sprintf("boks-it%d", i))
		}
		quiet("network", "rm", "it-home")
		quiet("network", "rm", "boks-itshared")
	}
	t.Cleanup(teardown)
	// A server of twenty apps, each on its own network and on one they all use, and its proxy, created or
	// running: subnets of its own, as docker's default pools run out on a runner well before forty networks.
	server := func(set int, running bool) []Fragment {
		teardown()
		docker("network", "create", "--subnet", fmt.Sprintf("10.%d.250.0/24", 200+set), "it-home")
		docker("network", "create", "--subnet", fmt.Sprintf("10.%d.251.0/24", 200+set), "boks-itshared")
		proxy := []string{"create"}
		if running {
			proxy = []string{"run", "-d"}
		}
		docker(append(proxy, "--name", Container, "--network", "it-home", image, "sleep", "600")...)
		var fs []Fragment
		for i := range 20 {
			app := fmt.Sprintf("it%d", i)
			net, c := "boks-"+app, app+"-v1-1"
			docker("network", "create", "--subnet", fmt.Sprintf("10.%d.%d.0/24", 200+set, i), net)
			docker("run", "-d", "--name", c, "--label", "boks.app="+app, "--network", net, image, "sleep", "600")
			docker("network", "connect", "boks-itshared", c)
			fs = append(fs, Fragment{App: app, Routes: []Route{{Host: app + ".example.com", Dial: c + ":80"}}})
		}
		return append(fs, Fragment{App: "gone", Routes: []Route{{Host: "gone.example.com", Dial: "it-gone-v1-1:80"}}})
	}
	on := func() []string {
		return strings.Fields(docker("container", "inspect", "--format", "{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}", Container))
	}
	// A deploy retiring app it10 between the read and the join: its container, then its network, go.
	retire := func() {
		docker("rm", "-f", "it10-v1-1")
		docker("network", "rm", "boks-it10")
	}

	fs := server(1, false)
	h := &onHost{}
	var log strings.Builder
	start := time.Now()
	if err := reattach(context.Background(), h, &log, Container, fs); err != nil {
		t.Fatal(err)
	}
	took := time.Since(start)
	nets := on()
	for i := range 20 {
		if n := fmt.Sprintf("boks-it%d", i); !slices.Contains(nets, n) {
			t.Errorf("want %s joined: %v", n, nets)
		}
	}
	if h.calls != 2 || slices.Contains(nets, "boks-itshared") || !strings.Contains(log.String(), "it-gone-v1-1, which is gone") {
		t.Errorf("want two calls, the shared network not joined, the gone one warned: %d %v %q", h.calls, nets, log.String())
	}
	t.Logf("20 networks joined in %d calls: %v", h.calls, took)

	fs = server(2, false)
	h = &onHost{afterRead: retire}
	if err := reattach(context.Background(), h, io.Discard, Container, fs); err != nil {
		t.Fatalf("a created proxy: want its join through, got %v", err)
	}
	out, err := exec.Command("docker", "start", Container).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "boks-it10") {
		t.Fatalf("a created proxy joined to a gone network: want its start refused naming it, got %v %s", err, out)
	}
	t.Logf("a created proxy, the 10th network gone before the join: joined; the start refused: %s", strings.TrimSpace(string(out)))

	fs = server(3, true)
	h = &onHost{afterRead: retire}
	err = reattach(context.Background(), h, io.Discard, Container, fs)
	if err == nil || !strings.Contains(err.Error(), "joined\tboks-it9\nthe route of it10.example.com cannot reach it10-v1-1: joining network boks-it10:") {
		t.Fatalf("a running proxy: want the join refused naming boks-it10, got %v; the calls said:\n%s", err, strings.Join(h.said, "\n---\n"))
	}
	nets = on()
	for i := range 20 {
		if slices.Contains(nets, fmt.Sprintf("boks-it%d", i)) != (i < 10) {
			t.Errorf("want boks-it0..9 joined and none from boks-it10: %v", nets)
			break
		}
	}
	t.Logf("a running proxy, the 10th network gone before the join: %v", err)
}
