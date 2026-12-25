package deploy

import (
	"context"
	"errors"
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
	if want := []string{probe, take, probe, take, reloadVia}; !slices.Equal(got, want) {
		t.Errorf("steps:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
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
		if f.has(reloadVia) || !f.has("docker rm -f -v "+newCopy) || f.has(rejoinCall("demo-v1-1")) || f.has("docker stop demo-v1-1") {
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
	if f.has(reloadVia) || !f.has("docker rm -f -v "+newCopy) || f.has(rejoinCall("demo-v1-1")) || f.has("docker stop demo-v1-1") {
		t.Errorf("want the new copy gone and the old one untouched: %v", f.calls)
	}
}

// rejoin's script against a docker that keeps one container's address in a file and gives it next.
func TestRejoinNeverLeavesAnOldProcessOnANewAddress(t *testing.T) {
	const docker = `#!/bin/sh
echo "$*" >> calls
case "$1 $2" in
"inspect --format") cat ip ;;
"network disconnect") : > ip ;;
"restart c") cp ip process ;;
"network connect") [ -s next ] || { echo "no space" >&2; exit 1; }; cat next > ip ;;
esac
`
	const off, named, bare, restart = "network disconnect boks-demo c", "network connect --alias demo boks-demo c", "network connect boks-demo c", "restart c"
	demo := []string{"demo"}
	for _, c := range []struct {
		name, ip, next string
		aliases        []string
		out            string
		fails          bool
		calls          []string
	}{
		{name: "the same address", ip: "10.0.0.5", next: "10.0.0.5", aliases: demo, calls: []string{off, named}},
		{name: "a lower one was freed", ip: "10.0.0.5", next: "10.0.0.3", aliases: demo, out: "moved", calls: []string{off, named, off, bare, "sleep 2", restart}},
		{name: "the name dropped", ip: "10.0.0.5", next: "10.0.0.5", calls: []string{off, bare}},
		{name: "the name dropped, a lower one was freed", ip: "10.0.0.5", next: "10.0.0.3", out: "moved", calls: []string{off, bare}},
		{name: "not running", aliases: demo, out: "off"},
		{name: "docker refuses", ip: "10.0.0.5", aliases: demo, fails: true, calls: []string{off, named}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			for f, body := range map[string]string{"docker": docker, "sleep": "#!/bin/sh\necho \"sleep $*\" >> calls\n", "ip": c.ip, "process": c.ip, "next": c.next, "calls": ""} {
				if err := os.WriteFile(filepath.Join(dir, f), []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("sh", "-c", rejoinScript(config.Network{Name: "boks-demo", Aliases: c.aliases}, "c"))
			cmd.Dir, cmd.Env = dir, append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
			out, err := cmd.Output()
			if strings.TrimSpace(string(out)) != c.out || (err != nil) != c.fails {
				t.Errorf("printed %q, err %v", out, err)
			}
			// With aliases to come, the process started on the address the container has now.
			ip, _ := os.ReadFile(filepath.Join(dir, "ip"))
			process, _ := os.ReadFile(filepath.Join(dir, "process"))
			if !c.fails && len(c.aliases) > 0 && string(ip) != string(process) {
				t.Errorf("the process started on %q and the container is on %q", process, ip)
			}
			b, _ := os.ReadFile(filepath.Join(dir, "calls"))
			var calls []string
			for _, l := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(l, "network ") || strings.HasPrefix(l, "restart ") || strings.HasPrefix(l, "sleep ") {
					calls = append(calls, l)
				}
			}
			if !slices.Equal(calls, c.calls) {
				t.Errorf("calls:\n%s\nwant:\n%s", strings.Join(calls, "\n"), strings.Join(c.calls, "\n"))
			}
		})
	}
}
