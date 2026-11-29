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

// counting answers every call with nothing and keeps them.
type counting struct{ calls [][]string }

func (c *counting) Run(_ context.Context, args ...string) (string, error) {
	c.calls = append(c.calls, args)
	return "", nil
}

func (c *counting) Pipe(ctx context.Context, _ []byte, args ...string) (string, error) {
	return c.Run(ctx, args...)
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

// The proxy joins its routes' networks in one call over SSH however many apps it routes to: in an upgrade
// the joins run while 80 and 443 are down, and a call each cost hb-sites about 40 s on 22.11. The call
// names each container once, with the host of its first route.
func TestReattachIsOneCall(t *testing.T) {
	for _, n := range []int{0, 1, 5, 20} {
		c := &counting{}
		if err := reattach(context.Background(), c, io.Discard, manyRoutes(n)); err != nil {
			t.Fatal(err)
		}
		if len(c.calls) != 1 {
			t.Fatalf("%d apps: want one call, got %d: %v", n, len(c.calls), c.calls)
		}
		args := c.calls[0]
		want := []string{"sh", "-c", attachScript, attachName, Container, "boks-"}
		for i := range n {
			want = append(want, fmt.Sprintf("app%d-v1-1", i), fmt.Sprintf("app%d.example.com", i))
		}
		if !slices.Equal(args, want) {
			t.Errorf("%d apps: want %q, got %q", n, want[3:], args[3:])
		}
	}
}

// What the script says it did, the boot says: a line per network joined, a warning per route to a
// container that is gone.
func TestReattachSaysWhatTheScriptDid(t *testing.T) {
	g := &fake{state: running, out: routes()}
	g.out[inspectOf+"'a-v1-1'"] = "<gone>"
	g.out[networksOf] = "boks"
	fs := []Fragment{{App: "a", Routes: []Route{{Host: "a.example.com", Dial: "a-v1-1:3000"}}}, {App: "b", Routes: []Route{{Host: "b.example.com", Dial: "b-v1-1:80"}}}}
	var log strings.Builder
	if err := reattach(context.Background(), g, &log, fs); err != nil {
		t.Fatal(err)
	}
	if want := "warning: the route of a.example.com dials a-v1-1, which is gone; deploying a again repairs it\n" +
		"proxy: joined network boks-test\n"; log.String() != want {
		t.Errorf("want %q, got %q", want, log.String())
	}
}

// fakeDocker is a docker for attachScript: the proxy's networks in proxy.nets, a container's app and
// networks in c-NAME as docker inspect prints them, a join appended to joined. fail-inspect-NAME makes
// the inspect of NAME fail, fail-net-NET the join of NET.
const fakeDocker = `#!/bin/sh
d=$FAKE_DOCKER
case "$1 $2" in
"container ls") cat "$d/proxy.nets" ;;
"container inspect")
	c=$5
	if [ -f "$d/fail-inspect-$c" ]; then echo "Error response from daemon: busy" >&2; exit 1; fi
	if [ ! -f "$d/c-$c" ]; then echo "Error: No such container: $c" >&2; exit 1; fi
	cat "$d/c-$c" ;;
"network connect")
	if [ -f "$d/fail-net-$3" ]; then printf 'Error response from daemon:\nnetwork %s not found\n' "$3" >&2; exit 1; fi
	echo "$3 $4" >> "$d/joined" ;;
*) echo "unexpected docker $*" >&2; exit 2 ;;
esac
`

// runScript runs attachScript with sh, as the server's shell would, on a docker made of files in dir.
func runScript(t *testing.T, dir string, args ...string) (string, string, error) {
	t.Helper()
	cmd := exec.Command("sh", append([]string{"-c", attachScript, attachName}, args...)...)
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

// The script decides what reattach did call by call: an app's own network for a labelled container, all
// of them for one an earlier boks started, none the proxy is on or has just joined, a warning line for a
// container that is gone.
func TestTheAttachScript(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"docker":     fakeDocker,
		"proxy.nets": "boks,boks-old\n",
		// a uses cache and convex: only its own network is the proxy's.
		"c-a-v1-1": "a|boks-a boks-cache boks-convex \n",
		// b was started on the shared network by an earlier boks: unlabelled, all of its networks.
		"c-b-v1-1": "|boks-test boks boks-old \n",
		// c's label names an app whose network it is not on: all of them too.
		"c-c-v1-1": "c|boks-test boks-x \n",
	})
	out, stderr, err := runScript(t, dir, Container, "boks-", "a-v1-1", "a.example.com", "gone-v1-1", "g.example.com",
		"b-v1-1", "b.example.com", "c-v1-1", "c.example.com")
	if err != nil {
		t.Fatalf("%v: %s", err, stderr)
	}
	if want := "joined\tboks-a\ngone\tgone-v1-1\njoined\tboks-test\njoined\tboks-x\n"; out != want {
		t.Errorf("want %q, got %q", want, out)
	}
	joined, _ := os.ReadFile(filepath.Join(dir, "joined"))
	if want := "boks-a boks-proxy\nboks-test boks-proxy\nboks-x boks-proxy\n"; string(joined) != want {
		t.Errorf("want joins %q, got %q", want, joined)
	}
}

// The first failure stops the script with exit 1 and a line naming the route, the container and the
// network; what it joined before stays, nothing after is tried.
func TestTheAttachScriptStopsAtTheFirstFailure(t *testing.T) {
	for _, c := range []struct {
		name, fail, want string
		joined           string
	}{
		{"a join", "fail-net-boks-b", "the route of b.example.com cannot reach b-v1-1: joining network boks-b: Error response from daemon: network boks-b not found", "boks-a boks-proxy\n"},
		{"an inspect", "fail-inspect-b-v1-1", "the route of b.example.com dials b-v1-1, whose networks could not be read: Error response from daemon: busy", "boks-a boks-proxy\n"},
		{"the proxy's networks", "proxy.nets", "checking the proxy networks: unexpected docker", ""},
	} {
		dir := t.TempDir()
		writeFiles(t, dir, map[string]string{
			"docker": fakeDocker, "proxy.nets": "boks\n",
			"c-a-v1-1": "a|boks-a \n", "c-b-v1-1": "b|boks-b \n", "c-c-v1-1": "c|boks-c \n",
		})
		if c.fail == "proxy.nets" {
			// docker answering the listing with an error: the fake has no such file to cat.
			writeFiles(t, dir, map[string]string{"docker": strings.Replace(fakeDocker, `cat "$d/proxy.nets"`, `echo "unexpected docker" >&2; exit 1`, 1)})
		} else {
			writeFiles(t, dir, map[string]string{c.fail: ""})
		}
		_, stderr, err := runScript(t, dir, Container, "boks-", "a-v1-1", "a.example.com", "b-v1-1", "b.example.com", "c-v1-1", "c.example.com")
		if code := exitCode(err); code != 1 || !strings.Contains(stderr, c.want) || strings.Contains(stderr, "\n") {
			t.Errorf("%s: want exit 1 and one line %q, got %d %q", c.name, c.want, code, stderr)
		}
		joined, _ := os.ReadFile(filepath.Join(dir, "joined"))
		if string(joined) != c.joined {
			t.Errorf("%s: want joins %q, got %q", c.name, c.joined, joined)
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

// On a real docker (BOKS_DOCKER=1, a CI job): a proxy created and not started, as an upgrade makes it,
// joins twenty apps' networks in one run of the script, a route to a container that is gone a warning line; a network gone in the middle of the list fails
// it with exit 1 and a line naming that network, the ones before it joined, none after.
func TestTheAttachScriptOnDocker(t *testing.T) {
	if os.Getenv("BOKS_DOCKER") != "1" {
		t.Skip("needs docker: BOKS_DOCKER=1")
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
	docker("pull", "-q", image)
	run := func(proxy string, n int, broken int) (time.Duration, string, string, error) {
		docker("network", "create", proxy+"-home")
		t.Cleanup(func() { exec.Command("docker", "rm", "-f", proxy).Run() })
		t.Cleanup(func() { exec.Command("docker", "network", "rm", proxy+"-home").Run() })
		docker("create", "--name", proxy, "--network", proxy+"-home", image, "sleep", "600")
		args := []string{proxy, proxy + "-net-"}
		for i := range n {
			app, net, c := fmt.Sprint(i), fmt.Sprintf("%s-net-%d", proxy, i), fmt.Sprintf("%s-app-%d", proxy, i)
			docker("network", "create", net)
			t.Cleanup(func() { exec.Command("docker", "network", "rm", net).Run() })
			t.Cleanup(func() { exec.Command("docker", "rm", "-f", c).Run() })
			if i == broken {
				// Created and never started, its network can be removed under it: inspect still names it.
				docker("create", "--name", c, "--label", "boks.app="+app, "--network", net, image, "sleep", "600")
				docker("network", "rm", net)
			} else {
				docker("run", "-d", "--name", c, "--label", "boks.app="+app, "--network", net, image, "sleep", "600")
			}
			args = append(args, c, app+".example.com")
		}
		// A route to a container that is gone: docker's own answer, a warning line, not a failure.
		args = append(args, proxy+"-gone", "gone.example.com")
		cmd := exec.Command("sh", append([]string{"-c", attachScript, attachName}, args...)...)
		var out, errb strings.Builder
		cmd.Stdout, cmd.Stderr = &out, &errb
		start := time.Now()
		err := cmd.Run()
		return time.Since(start), out.String(), errb.String(), err
	}
	on := func(proxy string) []string {
		return strings.Fields(docker("container", "inspect", "--format", "{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}", proxy))
	}

	took, out, stderr, err := run("boks-it-ok", 20, -1)
	if err != nil {
		t.Fatalf("%v: %s", err, stderr)
	}
	if !strings.HasSuffix(out, "gone\tboks-it-ok-gone\n") {
		t.Errorf("want the gone container said last: %q", out)
	}
	t.Logf("20 networks joined in one run: %v", took)
	nets := on("boks-it-ok")
	for i := range 20 {
		if n := fmt.Sprintf("boks-it-ok-net-%d", i); !slices.Contains(nets, n) || !strings.Contains(out, "joined\t"+n+"\n") {
			t.Errorf("want %s joined and said: %v %q", n, nets, out)
		}
	}

	_, _, stderr, err = run("boks-it-cut", 20, 10)
	if code := exitCode(err); code != 1 || !strings.Contains(stderr, "the route of 10.example.com cannot reach boks-it-cut-app-10: joining network boks-it-cut-net-10:") {
		t.Fatalf("want exit 1 naming net 10, got %d %q", code, stderr)
	}
	nets = on("boks-it-cut")
	for i := range 20 {
		n := fmt.Sprintf("boks-it-cut-net-%d", i)
		if slices.Contains(nets, n) != (i < 10) {
			t.Errorf("want nets 0-9 joined and none from 10: %v", nets)
			break
		}
	}
	t.Logf("a network gone at 10 of 20: exit 1, %q", strings.TrimSpace(stderr))
}
