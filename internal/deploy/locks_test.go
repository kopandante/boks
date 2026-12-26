package deploy

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/kopandante/boks/internal/config"
)

// Two guards of one app, each of its own dead run and with a copy of its own to start: the first did not get the
// app's lock and goes for the admission lock, the second gets the app's lock, given back meanwhile. The scripts
// are real, and run at once. Each order of the two locks, and each guard held where it has looked at what runs
// until the other has the time to look too: one copy runs in the end, the one that served last (boks#255).
func TestTwoGuardsOfOneAppStartOneCopy(t *testing.T) {
	was := bringBackWaits
	bringBackWaits.app, bringBackWaits.server, bringBackWaits.holder = 3*time.Second, 60*time.Second, 200*time.Second
	t.Cleanup(func() { bringBackWaits = was })
	first := bringBackScript("demo", "", []string{"demo-old-1"}, []string{"demo-old-1"}, "demo.1")
	second := bringBackScript("demo", "", []string{"demo-v3-3"}, []string{"demo-v3-3"}, "demo.3")
	// pause is a guard that has looked, says so, and waits a second for the other to have looked.
	pause := func(script, me, other string) string {
		return strings.Replace(script, atStart, fmt.Sprintf("\n: > looked-%s; i=0; while [ ! -e looked-%s ] && [ $i -lt 20 ]; do command sleep 0.05; i=$((i+1)); done%s", me, other, atStart), 1)
	}
	for name, order := range map[string]string{
		"the admission lock is taken first": "until [ -e looked-1 ]; do command sleep 0.02; done; rmdir /tmp/boks-demo.lock\n",
		"the app's lock is taken first":     "rmdir /tmp/boks-demo.lock\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			for p, body := range map[string]string{"box/demo-old-1": "exited\n", "box/demo-v3-3": "exited\n", ".boks/demo/serving": "demo-v3-3 demo-v3-3\n"} {
				if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, p), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.MkdirAll(filepath.Join(dir, "tmp/boks-demo.lock"), 0o700); err != nil {
				t.Fatal(err)
			}
			start := func(before, script string) *exec.Cmd {
				cmd := exec.Command("sh", "-c", bringBackDocker+"sleep() { command sleep 0.02; }\n"+strings.ReplaceAll(before+script, "/tmp/boks", dir+"/tmp/boks"))
				cmd.Dir, cmd.Env = dir, []string{"PATH=/usr/bin:/bin"}
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				return cmd
			}
			wait := ""
			if strings.HasPrefix(order, "rmdir") {
				// The first has given up on the app's lock, and is about to take the other.
				wait = "until [ -e looked-2 ]; do command sleep 0.02; done; n=3\n"
			}
			one := pause(first, "1", "2")
			one = strings.Replace(one, "\nwhile :; do\n", "\n"+wait+"while :; do\n", 1)
			a, b := start("", one), start(order, pause(second, "2", "1"))
			_, _ = a.Wait(), b.Wait()
			var up []string
			for _, c := range []string{"demo-old-1", "demo-v3-3"} {
				if body, _ := os.ReadFile(filepath.Join(dir, "box", c)); strings.TrimSpace(string(body)) == "running" {
					up = append(up, c)
				}
			}
			if len(up) != 1 || up[0] != "demo-v3-3" {
				t.Errorf("running %v, want demo-v3-3 alone", up)
			}
			if left, _ := filepath.Glob(filepath.Join(dir, "tmp/*")); len(left) > 0 {
				t.Errorf("locks left: %v", left)
			}
			if logged, _ := os.ReadFile(filepath.Join(dir, "logged")); strings.Contains(string(logged), "under no lock") {
				t.Errorf("started without a lock: %s", logged)
			}
		})
	}
}

// A twin that died with its lock does not keep the app down.
func TestADeadTwinIsNotWaitedForForever(t *testing.T) {
	shortWaits(t)
	for name, left := range map[string]string{
		"the admission lock": "rmdir /tmp/boks-demo.lock; ln -s " + guardHolder + ".demo.9.4.77 /tmp/boks.admit.lock\n",
		"the app's lock":     "rmdir /tmp/boks-demo.lock; echo 'demo.9 77' > /tmp/boks-demo.lock\n",
	} {
		dir := t.TempDir()
		for _, d := range []string{"box", "tmp/boks-demo.lock", ".boks/demo"} {
			if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		for p, body := range map[string]string{"box/demo-old-1": "exited\n", ".boks/demo/serving": "x demo-old-1\n"} {
			if err := os.WriteFile(filepath.Join(dir, p), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		script := left + "sleep() { echo >> slept; }\n" + bringBackScript("demo", "", []string{"demo-old-1"}, []string{"demo-old-1"}, "demo.1")
		cmd := exec.Command("timeout", "20", "sh", "-c", bringBackDocker+strings.ReplaceAll(script, "/tmp/boks", dir+"/tmp/boks"))
		cmd.Dir, cmd.Env = dir, []string{"PATH=/usr/bin:/bin"}
		err := cmd.Run()
		body, _ := os.ReadFile(filepath.Join(dir, "box/demo-old-1"))
		slept, _ := os.ReadFile(filepath.Join(dir, "slept"))
		if err != nil || strings.TrimSpace(string(body)) != "running" || len(slept) > 9 {
			t.Errorf("%s: %v: the old copy is %s after %d s", name, err, strings.TrimSpace(string(body)), len(slept))
		}
	}
}

// Both locks abandoned, the admission lock by another app's run: the wait for the one counts to the other, and the
// app is down for one wait, not for two in turn (boks#255). A neighbour that came late, or whose term is not over, has its time.
func TestTwoAbandonedLocksAreWaitedForAtOnce(t *testing.T) {
	was := bringBackWaits
	bringBackWaits.app, bringBackWaits.server, bringBackWaits.holder = 30*time.Second, 15*time.Second, 5*time.Second
	t.Cleanup(func() { bringBackWaits = was })
	for _, c := range []struct {
		name, holder, later string // later takes the admission over at second 28
		after               int
	}{
		{"a dead neighbour", "convex.1.10", "", 30},
		{"one that says no term", "_proxy.1", "", 30},
		{"a dead guard of another app", guardHolder + ".shop.1.600.77", "", 30},
		{"a term longer than the wait", "convex.1.35", "", 40},
		{"a term longer than both", "convex.1.600", "", 45},
		{"one that came late", "convex.1.10", "shop.2.4", 37},
		{"a run of this app", "demo.9.4", "", 45},
	} {
		dir := t.TempDir()
		for _, d := range []string{"box", "tmp/boks-demo.lock", ".boks/demo"} {
			if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "box/demo-old-1"), []byte("exited\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(c.holder, filepath.Join(dir, "tmp/boks.admit.lock")); err != nil {
			t.Fatal(err)
		}
		holder, hook := c.holder, "t=0; sleep() { t=$((t+1)); echo $t > slept; }\n"
		if c.later != "" {
			holder = c.later
			hook = "t=0; sleep() { t=$((t+1)); echo $t > slept; [ $t != 28 ] || ln -sfn " + c.later + " tmp/boks.admit.lock; }\n"
		}
		cmd := exec.Command("sh", "-c", bringBackDocker+hook+strings.ReplaceAll(
			bringBackScript("demo", "", []string{"demo-old-1"}, []string{"demo-old-1"}, "demo.1"), "/tmp/boks", dir+"/tmp/boks"))
		cmd.Dir, cmd.Env = dir, []string{"PATH=/usr/bin:/bin"}
		_ = cmd.Run()
		body, _ := os.ReadFile(filepath.Join(dir, "box/demo-old-1"))
		slept, _ := os.ReadFile(filepath.Join(dir, "slept"))
		if got := strings.TrimSpace(string(slept)); strings.TrimSpace(string(body)) != "running" || got != fmt.Sprint(c.after) {
			t.Errorf("%s: the old copy is %s after %s s, want it started after %d", c.name, strings.TrimSpace(string(body)), got, c.after)
		}
		if left, _ := os.Readlink(filepath.Join(dir, "tmp/boks.admit.lock")); left != holder {
			t.Errorf("%s: its lock is now %q", c.name, left)
		}
	}
}

// A person cleared the lock of a stop-first run that is alive, before it stopped the old copy: the run refuses, and
// nothing of the app has changed; whoever has the lock by then keeps it (boks#255).
func TestAStopFirstRunWithoutItsLockStopsNothing(t *testing.T) {
	for _, now := range []string{"", "demo.1699999999000000000.60", "shop.1699999999000000000"} {
		for shape, yaml := range map[string]string{"with routes": onePort + "replace: stop-first\n", "worker": strings.ReplaceAll(noPorts, "bot", "demo")} {
			s := newSim(t, "demo", shape == "with routes")
			s.single, s.boxes[oldCopy].replace = true, "stop-first"
			_, s.signal = context.WithCancelCause(context.Background())
			cleared, stopped := false, false
			s.tick = func() {
				stopped = stopped || s.boxes[oldCopy] == nil || !s.boxes[oldCopy].running
				// Once the run has begun its entry in the journal, which is after all it reads.
				if !cleared && s.appends[".boks/demo/journal.jsonl"] != "" {
					cleared, s.admit = true, now
				}
			}
			err := Run(context.Background(), s, io.Discard, parse(t, yaml), "v2", quick())
			if !cleared || err == nil || !strings.Contains(err.Error(), "was cleared") || !strings.Contains(err.Error(), "nothing of the app was changed") {
				t.Errorf("%s, the lock now %q: %v", shape, now, err)
			}
			if up := s.runningCopies(); len(up) != 1 || up[0] != oldCopy || len(s.boxes) != 1 || stopped {
				t.Errorf("%s, the lock now %q: running %v of %d, stopped something %v", shape, now, up, len(s.boxes), stopped)
			}
			if s.admit != now {
				t.Errorf("%s: the lock of another run %q is now %q", shape, now, s.admit)
			}
		}
	}
}

// The locks of a live run were cleared by hand and taken by the next run of the same app. When the first one ends, or
// goes for the admission lock again, those are the locks of a live run, not its own nor its leftover (boks#255).
func TestARunDoesNotTakeTheLocksOfTheNextOne(t *testing.T) {
	ctx, s := context.Background(), tmpShell{dir: t.TempDir()}
	app, admission := filepath.Join(s.dir, "boks-demo.lock"), filepath.Join(s.dir, "boks.admit.lock")
	first, err := lock(ctx, s, io.Discard, "demo")
	if err != nil {
		t.Fatal(err)
	}
	if err := Unlock(ctx, s, "demo"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond) // a person, and the clock of the file system
	second, err := lock(ctx, s, io.Discard, "demo")
	if err != nil {
		t.Fatal(err)
	}
	const token = "demo.1700000000000000000.60"
	if err := os.Symlink(token, admission); err != nil {
		t.Fatal(err)
	}
	o := Options{Now: time.Now, Poll: time.Millisecond, AdmitWait: 10 * time.Millisecond, appLock: first}
	tctx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	if _, err := admit(tctx, s, io.Discard, "demo", o); err == nil {
		t.Error("the first run took the admission lock of the second")
	}
	if held, _ := os.Readlink(admission); held != token {
		t.Errorf("the admission lock of the second run is now %q", held)
	}
	var log strings.Builder
	unlock(ctx, s, &log, "demo", first)
	if _, err := os.Lstat(app); err != nil || !strings.Contains(log.String(), "was cleared while this run held it") {
		t.Errorf("the app's lock of the second run: %v, said %q", err, log.String())
	}
	// Its own leftover, and its own lock, go as ever.
	o.appLock = second
	if adm, err := admit(ctx, s, io.Discard, "demo", o); err != nil {
		t.Errorf("an own leftover is not taken back: %v", err)
	} else {
		adm.release(ctx)
	}
	unlock(ctx, s, &log, "demo", second)
	if left, _ := filepath.Glob(filepath.Join(s.dir, "*")); len(left) > 0 {
		t.Errorf("locks left: %v", left)
	}
}

// `boks rm` says its term in the admission lock: the drain, and a stop for each copy (boks#255).
func TestRemoveSaysItsTerm(t *testing.T) {
	s := newRmServer(t)
	said := ""
	s.cancel = func() {}
	r := &seesAdmission{rmServer: s, said: &said}
	cfg := parse(t, strings.Replace(rmYaml, "drain_timeout: 20ms", "drain_timeout: 100ms", 1))
	if err := Remove(context.Background(), r, io.Discard, cfg, rmOptions(1700000000)); err != nil {
		t.Fatal(err)
	}
	// Two copies, demo-v2-2 and demo-v1-1; a part of a second is a second.
	if want := 2*config.MaxStopTimeout + time.Second; heldFor(said) != want || ownerApp(said) != "demo" {
		t.Errorf("the lock said %q, %s; want %s", said, heldFor(said), want)
	}
}

type seesAdmission struct {
	*rmServer
	said *string
}

func (s *seesAdmission) Run(ctx context.Context, args ...string) (string, error) {
	if args[0] == "ln" {
		*s.said = args[2]
	}
	return s.rmServer.Run(ctx, args...)
}

// What a refusal behind a lock says of its term, and in which app `boks unlock` clears it (boks#255).
func TestARefusalSaysTheTermAndWhereToUnlock(t *testing.T) {
	for token, want := range map[string][]string{
		"shop.1699999999000000000":                     {"the deploy of shop", "does not say for how long", "`boks unlock` in the app shop"},
		"shop.1699999999000000000.60":                  {"the deploy of shop", "may need it for 1m0s", "`boks unlock` in the app shop"},
		guardHolder + ".shop.1699999999000000000.60.7": {"the return of an earlier copy of shop", "does not say for how long", "`boks unlock` in the app shop"},
		proxyHolder + ".1699999999000000000":           {"`boks proxy`", "does not say for how long", "`boks unlock` in any app of this server"},
	} {
		synctest.Test(t, func(t *testing.T) {
			s := newSim(t, "demo", true)
			s.at, s.admit = -1, token
			err := Run(context.Background(), s, io.Discard, parse(t, onePort), "v2", Options{Now: time.Now})
			for _, w := range want {
				if err == nil || !strings.Contains(err.Error(), w) || strings.Contains(err.Error(), "for 0s") {
					t.Errorf("%s: want %q in %v", token, w, err)
				}
			}
		})
	}
}

// A copy of another run that docker keeps restarting is neither this run's to stop nor in the term its lock says.
func TestACopyThatKeepsRestartingIsAnotherRuns(t *testing.T) {
	for _, state := range []string{"running", "restarting"} {
		f := routelessFake("healthy")
		const list = "docker ps -a --filter label=boks.app=bot"
		f.onRun = func(cmd string) {
			if strings.HasPrefix(cmd, "docker pull") {
				f.out[list] += "\nbot-v3-3\t[]\tstop-first\t" + state
			}
		}
		err := Run(context.Background(), f, io.Discard, parse(t, noPorts), "v2", quick())
		if err == nil || !strings.Contains(err.Error(), "bot-v3-3") || !strings.Contains(err.Error(), "nothing of the app was changed") || f.has("docker stop") {
			t.Errorf("%s: %v", state, err)
		}
	}
}
