package deploy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kopandante/boks/internal/config"
)

// Whoever reaches the app by name never lands on a copy that has not passed its health check: the name
// comes to the new copy after it and before the routes (boks#89). The old copy is not touched until its
// stop: taken off its network, it could lose its address, and the requests open to it (boks#237).
func TestTheNameComesAfterHealthAndTheOldCopyIsNotTouched(t *testing.T) {
	f := routedFake(t)
	if err := Run(context.Background(), f, io.Discard, parse(t, onePort), "v2", quick()); err != nil {
		t.Fatal(err)
	}
	last := -1
	for _, step := range []string{"docker run -d --name " + newCopy, probe, rejoinCall(newCopy, "demo"), reloadVia, "docker stop demo-v1-1"} {
		at := f.callAt(step)
		if at <= last {
			t.Fatalf("%q is call %d, want it after %d:\n%s", step, at, last, strings.Join(f.calls, "\n"))
		}
		last = at
	}
	if f.has(rejoinCall("demo-v1-1")) || f.has("docker network disconnect") {
		t.Errorf("the old copy leaves its network: %v", f.calls)
	}
	if run := f.calls[f.callAt("docker run -d ")]; strings.Contains(run, "alias") {
		t.Errorf("the copy starts under the app's name: %s", run)
	}
}

// Replaced stop-first, the new copy has the name from its start and never leaves its network: no other
// copy serves meanwhile, and the clients of its published ports would be cut off (boks#237).
func TestStopFirstNamesTheCopyAtItsStartAndKeepsItOnItsNetwork(t *testing.T) {
	voted := routedFake(t) // overlap in the config, stop-first by the label of the copy that runs
	voted.out["docker ps -a --filter label=boks.app=demo"] = "demo-v1-1\t" + ports(t, webPort) + "\tstop-first"
	voted.out["docker ps --filter label=boks.app=demo"] = "demo-v1-1"
	for _, c := range []struct {
		name, yaml, run string
		f               *fake
	}{
		{"with routes", stopFirst, "docker run -d --name " + newCopy + " --network boks-demo --network-alias demo ", stopFirstFake(t)},
		{"without routes", noPorts, "docker run -d --name bot-v2-1700000000 --network boks-bot --network-alias bot ", routelessFake("healthy")},
		{"by the old copy's label", onePort, "docker run -d --name " + newCopy + " --network boks-demo --network-alias demo ", voted},
	} {
		if err := Run(context.Background(), c.f, io.Discard, parse(t, c.yaml), "v2", quick()); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !c.f.has(c.run) || c.f.has("rejoin ") || c.f.has("docker network disconnect") {
			t.Errorf("%s: want the name at the start and no disconnect: %v", c.name, c.f.calls)
		}
	}
}

// The first copy of an app has the name from its start: its health check may ask it by that name.
func TestTheFirstCopyHasTheNameAtItsStart(t *testing.T) {
	f := routedFake(t)
	f.out["docker ps -a --filter label=boks.app=demo"] = ""
	if err := Run(context.Background(), f, io.Discard, parse(t, onePort), "v1", quick()); err != nil {
		t.Fatal(err)
	}
	if !f.has("docker run -d --name demo-v1-1700000000 --network boks-demo --network-alias demo ") || f.has("rejoin ") {
		t.Errorf("want the name at the start and no reconnect: %v", f.calls)
	}
}

// So does one deployed over copies that do not run, crashed or crashing.
func TestACopyOverCrashedOnesHasTheNameAtItsStart(t *testing.T) {
	for _, state := range []string{"exited", "restarting"} {
		f := routedFake(t)
		f.out["docker ps -a --filter label=boks.app=demo"] = "demo-v1-1\t" + ports(t, webPort) + "\toverlap\t" + state
		if err := Run(context.Background(), f, io.Discard, parse(t, onePort), "v2", quick()); err != nil {
			t.Fatal(err)
		}
		if !f.has("docker run -d --name "+newCopy+" --network boks-demo --network-alias demo ") || f.has("rejoin ") {
			t.Errorf("%s: want the name at the start and no reconnect: %v", state, f.calls)
		}
	}
}

// p, then q and r that use it at once, then p again: the neighbours leave two addresses free below the
// old copy of p. The new one takes the first, and the old one, with requests and keep-alive connections
// open to it, keeps its own until it stops (boks#237). The same when an address below the new copy is
// freed while it starts: it is started anew there. simServer.names watches every step.
func TestAddressesFreedByNeighboursCostNoOpenConnection(t *testing.T) {
	at := func(sec int64) Options {
		return Options{Now: func() time.Time { return time.Unix(sec, 0) }, Poll: time.Millisecond}
	}
	for name, during := range map[string]bool{"before the deploy": false, "while the new copy starts": true} {
		s := newSim(t, "demo", true)
		s.neighbours = []int{3, 4}
		if err := Run(context.Background(), s, io.Discard, parse(t, onePort), "v2", at(1700000000)); err != nil {
			t.Fatal(err)
		}
		if old := s.boxes[newCopy]; old.addr != 5 {
			t.Fatalf("the copy to be replaced is on %d", old.addr)
		}
		r := &freeing{simServer: s, old: newCopy}
		if during {
			s.neighbours, r.then = []int{2, 3, 4}, []int{2, 7}
		} else {
			s.neighbours = []int{2, 6}
		}
		if err := Run(context.Background(), r, io.Discard, parse(t, onePort), "v3", at(1700000100)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if bad := s.check(true); len(bad) > 0 || !r.stopped {
			t.Errorf("%s: %v, the old copy stopped %v", name, bad, r.stopped)
		}
		if b := s.boxes["demo-v3-1700000100"]; b == nil || b.addr != 3 {
			t.Errorf("%s: the new copy: %+v", name, b)
		}
	}
}

// freeing is the server whose neighbours change to then once the new copy is probed, and which says when
// the old copy's address changes before its stop.
type freeing struct {
	*simServer
	old     string
	then    []int
	stopped bool
}

func (f *freeing) Run(ctx context.Context, args ...string) (string, error) {
	cmd := strings.Join(args, " ")
	if strings.HasPrefix(cmd, probe) && f.then != nil {
		f.neighbours, f.then = f.then, nil
	}
	f.stopped = f.stopped || cmd == "docker stop "+f.old
	out, err := f.simServer.Run(ctx, args...)
	if b := f.boxes[f.old]; !f.stopped && b.addr != 5 {
		f.broken = append(f.broken, fmt.Sprintf("the old copy is on %d after %q", b.addr, cmd))
	}
	return out, err
}

// A copy that comes back to its network under another address, and was restarted there, passes its health
// check again before it gets the name and the routes.
func TestACopyWhoseAddressChangedIsCheckedAgain(t *testing.T) {
	f, take := routedFake(t), rejoinCall(newCopy, "demo")
	f.out[take] = "moved"
	f.onRun = func(cmd string) {
		if strings.HasPrefix(cmd, probe) && f.has(take) {
			delete(f.out, take)
		}
	}
	if err := Run(context.Background(), f, io.Discard, parse(t, onePort), "v2", quick()); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range f.calls {
		for _, step := range []string{probe, take, reloadVia} {
			if strings.HasPrefix(c, step) {
				got = append(got, step)
			}
		}
	}
	if want := []string{probe, take, probe, take, probe, reloadVia}; !slices.Equal(got, want) {
		t.Errorf("steps:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// An app that exits when it cannot reach its database does so while its copy is off the network, and comes
// back under the same address. The routes wait until it answers again, and never move when it does not.
func TestACopyThatDiedWhileItWasNamedGetsNoRoutes(t *testing.T) {
	for name, comesBack := range map[string]bool{"comes back": true, "stays down": false} {
		f, take := routedFake(t), rejoinCall(newCopy, "demo")
		asked := 0
		f.onRun = func(cmd string) {
			switch {
			case cmd == take:
				f.out[probe] = "\nboks-probe 502 0"
			case strings.HasPrefix(cmd, probe) && f.has(take):
				if asked++; comesBack && asked == 3 {
					f.out[probe] = "\nboks-probe 200 0"
				}
			}
		}
		err := Run(context.Background(), f, io.Discard, parse(t, onePort+"deploy_timeout: 100ms\n"), "v2", quick())
		if comesBack {
			if at := f.callAt(reloadVia); err != nil || asked != 3 || at < f.lastAt(probe) {
				t.Errorf("%s: want the routes after the probe that passed: err %v, asked %d, reload %d, probe %d", name, err, asked, at, f.lastAt(probe))
			}
			continue
		}
		if err == nil || f.has(reloadVia) || !f.has("docker rm -f -v "+newCopy) || f.has("docker stop demo-v1-1") {
			t.Errorf("%s: want no route moved, the new copy gone and the old one untouched: err %v, %v", name, err, f.calls)
		}
	}
}

// One that does not come up after the restart, and one whose address goes on changing: neither gets the
// routes, and the old copy stays.
func TestACopyLostWithItsAddressIsRemoved(t *testing.T) {
	for name, answers := range map[string]bool{"does not come up again": false, "goes on changing": true} {
		f, take := routedFake(t), rejoinCall(newCopy, "demo")
		f.out[take] = "moved"
		f.onRun = func(cmd string) {
			if cmd == take && !answers {
				f.out[probe] = "\nboks-probe 000 7"
			}
		}
		err := Run(context.Background(), f, io.Discard, parse(t, onePort+"deploy_timeout: 100ms\n"), "v2", quick())
		if err == nil || !strings.Contains(err.Error(), "its address on boks-demo changed") {
			t.Errorf("%s: err = %v", name, err)
		}
		if f.has(reloadVia) || !f.has("docker rm -f -v "+newCopy) || f.has("rejoin demo-v1-1") || f.has("docker stop demo-v1-1") {
			t.Errorf("%s: want no route moved, the new copy gone and the old one untouched: %v", name, f.calls)
		}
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
	if f.has(reloadVia) || !f.has("docker rm -f -v "+newCopy) || f.has("rejoin demo-v1-1") || f.has("docker stop demo-v1-1") {
		t.Errorf("want the new copy gone and the old one untouched: %v", f.calls)
	}
}

// nameScript against a docker that keeps one container's address in a file and gives it next.
func TestTheNameNeverStaysOnAnOldProcessAtANewAddress(t *testing.T) {
	const docker = `#!/bin/sh
echo "$*" >> calls
case "$1 $2" in
"inspect --format") cat ip ;;
"network disconnect") : > ip ;;
"start c") cp ip process ;;
"stop c") : > process ;;
"network connect") [ -s next ] || { echo "no space" >&2; exit 1; }; cat next > ip ;;
esac
`
	const off, named, bare = "network disconnect boks-demo c", "network connect --alias demo boks-demo c", "network connect boks-demo c"
	for _, c := range []struct {
		name, ip, next, out string
		fails               bool
		calls               []string
	}{
		{name: "the same address", ip: "10.0.0.5", next: "10.0.0.5", calls: []string{off, named}},
		// It has had the name: it finishes what came to it before it leaves the network again.
		{name: "a lower one was freed", ip: "10.0.0.5", next: "10.0.0.3", out: "moved", calls: []string{off, named, "stop c", off, bare, "start c"}},
		{name: "not running", out: "off"},
		{name: "docker refuses", ip: "10.0.0.5", fails: true, calls: []string{off, named}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			for f, body := range map[string]string{"docker": docker, "ip": c.ip, "process": c.ip, "next": c.next, "calls": ""} {
				if err := os.WriteFile(filepath.Join(dir, f), []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("sh", "-c", nameScript(config.Network{Name: "boks-demo", Aliases: []string{"demo"}}, "c"))
			cmd.Dir, cmd.Env = dir, append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
			out, err := cmd.Output()
			if strings.TrimSpace(string(out)) != c.out || (err != nil) != c.fails {
				t.Errorf("printed %q, err %v", out, err)
			}
			ip, _ := os.ReadFile(filepath.Join(dir, "ip"))
			process, _ := os.ReadFile(filepath.Join(dir, "process"))
			if !c.fails && string(ip) != string(process) {
				t.Errorf("the process started on %q and the container is on %q", process, ip)
			}
			b, _ := os.ReadFile(filepath.Join(dir, "calls"))
			var calls []string
			for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
				if !strings.HasPrefix(l, "inspect ") && l != "" {
					calls = append(calls, l)
				}
			}
			if !slices.Equal(calls, c.calls) {
				t.Errorf("calls:\n%s\nwant:\n%s", strings.Join(calls, "\n"), strings.Join(c.calls, "\n"))
			}
		})
	}
}
