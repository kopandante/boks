package deploy

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kopandante/boks/internal/config"
)

// Nothing in a test holds an address it asked for before.
func init() { namePause = 0 }

// Whoever reaches the app by name never lands on a copy that is not healthy, nor on one shutting down:
// the name comes to the new copy after its health check and before the routes, and leaves the old one
// before its stop (boks#89).
func TestTheNameComesAfterHealthAndLeavesBeforeTheStop(t *testing.T) {
	f := routedFake(t)
	if err := Run(context.Background(), f, io.Discard, parse(t, onePort), "v2", quick()); err != nil {
		t.Fatal(err)
	}
	last := -1
	for _, step := range []string{"docker run -d --name " + newCopy, probe, rejoinCall(newCopy, "demo"), reloadVia, rejoinCall("demo-v1-1"), "docker stop demo-v1-1"} {
		at := f.callAt(step)
		if at <= last {
			t.Fatalf("%q is call %d, want it after %d:\n%s", step, at, last, strings.Join(f.calls, "\n"))
		}
		last = at
	}
	if run := f.calls[f.callAt("docker run -d ")]; strings.Contains(run, "alias") {
		t.Errorf("the copy starts under the app's name: %s", run)
	}
}

// Without routes the copy's own health check is what the name waits for.
func TestAWorkerTakesTheNameOnceHealthy(t *testing.T) {
	f := routelessFake("healthy")
	if err := Run(context.Background(), f, io.Discard, parse(t, noPorts), "v2", quick()); err != nil {
		t.Fatal(err)
	}
	healthy, named := f.lastAt("docker inspect --format "+healthFormat), f.callAt("rejoin bot-v2-1700000000 bot")
	if healthy < 0 || named < healthy {
		t.Errorf("want healthy < named: %d %d\n%v", healthy, named, f.calls)
	}
}

func TestACopyThatNeverPassesNeverHasTheName(t *testing.T) {
	for _, yaml := range []string{onePort, stopFirst} {
		f := routedFake(t)
		f.out[probe] = "\nboks-probe 502 0"
		if err := Run(context.Background(), f, io.Discard, parse(t, yaml+"deploy_timeout: 1ms\n"), "v2", quick()); err == nil {
			t.Fatal("want the failed health check")
		}
		if f.has("rejoin ") {
			t.Errorf("no copy's names change: %v", f.calls)
		}
	}
}

// A rollback hands the name over as a deploy does, whichever call a signal comes at.
func TestARollbackHandsTheNameOver(t *testing.T) {
	at := func(sec int64) Options {
		return Options{Now: func() time.Time { return time.Unix(sec, 0) }, Poll: time.Millisecond}
	}
	for step := 1; ; step++ {
		s := newSim(t, "demo", true)
		for i, tag := range []string{"v2", "v3"} {
			if err := Run(context.Background(), s, io.Discard, parse(t, onePort), tag, at(1700000000+int64(i))); err != nil {
				t.Fatal(err)
			}
		}
		snapshot := ".boks/demo/releases/" + newCopy + ".json"
		s.fake.out["cat "+snapshot] = s.files[snapshot]
		ctx, cancel := context.WithCancelCause(context.Background())
		s.signal, s.n, s.at, s.asked = cancel, 0, step, 0
		err := Rollback(ctx, s, io.Discard, parse(t, onePort), newCopy, at(1700000100))
		for _, bad := range s.check(true) {
			t.Errorf("signal at call %d (%.120s): %s", step, s.hit, bad)
		}
		if t.Failed() {
			return
		}
		if s.hit == "" {
			if err != nil || s.served() != "demo-v2-1700000100" {
				t.Errorf("err %v, serves %s", err, s.served())
			}
			return
		}
	}
}

// A new copy that could not take the name gets no routes and goes, and the old one keeps both.
func TestACopyThatCannotTakeTheNameIsRemoved(t *testing.T) {
	f := routedFake(t)
	f.fail[rejoinCall(newCopy, "demo")] = errors.New("connection reset")
	err := Run(context.Background(), f, io.Discard, parse(t, onePort), "v2", quick())
	if err == nil || !strings.Contains(err.Error(), "the name of the app") {
		t.Fatalf("err = %v", err)
	}
	if f.has(reloadVia) || !f.has("docker rm -f -v "+newCopy) || f.has(rejoinCall("demo-v1-1")) || f.has("docker stop demo-v1-1") {
		t.Errorf("want the new copy gone and the old one untouched: %v", f.calls)
	}
}

// rejoin's script against a docker that keeps one container's address in a file: it hands out next, or
// what it is asked for.
func TestRejoinKeepsTheAddress(t *testing.T) {
	const docker = `#!/bin/sh
echo "$*" >> calls
case "$1 $2" in
"inspect --format") cat ip ;;
"network disconnect") : > ip ;;
"network connect")
  case "$*" in
  *--ip*) [ -e noask ] && { echo "not supported" >&2; exit 1; }; echo 10.0.0.5 > ip ;;
  *) [ -e broken ] && { echo "no space" >&2; exit 1; }; cat next > ip ;;
  esac ;;
esac
`
	const off, plain, asked = "network disconnect boks-demo c", "network connect --alias demo boks-demo c", "network connect --alias demo --ip 10.0.0.5 boks-demo c"
	for _, c := range []struct {
		name, ip, next string
		flags          []string
		out            string
		fails          bool
		calls          []string
	}{
		{name: "the same address", ip: "10.0.0.5", next: "10.0.0.5", calls: []string{off, plain}},
		{name: "a lower one was freed", ip: "10.0.0.5", next: "10.0.0.3", calls: []string{off, plain, off, asked}},
		{name: "docker cannot be asked", ip: "10.0.0.5", next: "10.0.0.3", flags: []string{"noask"}, out: "moved", calls: []string{off, plain, off, asked, plain}},
		{name: "not running", out: "off"},
		{name: "docker refuses", ip: "10.0.0.5", flags: []string{"noask", "broken"}, fails: true, calls: []string{off, plain, off, asked, plain}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			for f, body := range map[string]string{"docker": docker, "ip": c.ip, "next": c.next, "calls": ""} {
				if err := os.WriteFile(filepath.Join(dir, f), []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			for _, f := range c.flags {
				if err := os.WriteFile(filepath.Join(dir, f), nil, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("sh", "-c", rejoinScript(config.Network{Name: "boks-demo", Aliases: []string{"demo"}}, "c"))
			cmd.Dir, cmd.Env = dir, append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
			out, err := cmd.Output()
			if strings.TrimSpace(string(out)) != c.out || (err != nil) != c.fails {
				t.Errorf("printed %q, err %v", out, err)
			}
			b, _ := os.ReadFile(filepath.Join(dir, "calls"))
			var calls []string
			for _, l := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(l, "network ") {
					calls = append(calls, l)
				}
			}
			if strings.Join(calls, "\n") != strings.Join(c.calls, "\n") {
				t.Errorf("calls:\n%s\nwant:\n%s", strings.Join(calls, "\n"), strings.Join(c.calls, "\n"))
			}
		})
	}
}
