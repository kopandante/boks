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

// guards are two guards of one app, each of its own dead run and with a copy of its own to start: the first has
// demo-old-1, the second demo-v3-3, which is recorded as serving unless serving says another. The scripts are real,
// and run at once. A script's setup comes before it, at is run where it has looked at what runs and is about to act.
type guards struct {
	serving        string
	admission      string // who has the admission lock when they begin
	setup1, setup2 string
	at1, at2       string
}

// looked is where the rule has looked, whether it holds a lock or goes without one.
const looked = "\n\t[ -z \"$bare\" ] || break\n"

// run says which copies run in the end; two of them at any moment are an error.
func (g guards) run(t *testing.T) (up []string, logged string) {
	t.Helper()
	dir := t.TempDir()
	if g.serving == "" {
		g.serving = "demo-v3-3"
	}
	for p, body := range map[string]string{"box/demo-old-1": "exited\n", "box/demo-v3-3": "exited\n", ".boks/demo/serving": "x " + g.serving + "\n"} {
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
	if g.admission != "" {
		if err := os.Symlink(g.admission, filepath.Join(dir, "tmp/boks.admit.lock")); err != nil {
			t.Fatal(err)
		}
	}
	start := func(setup, at, copy, token, done string) *exec.Cmd {
		script := strings.Replace(bringBackScript("demo", "", []string{copy}, []string{copy}, token), looked, "\n"+at+looked, 1)
		script = strings.Replace(script, "trap 'giveBack 2>/dev/null' EXIT", "trap 'giveBack 2>/dev/null; : > "+done+"' EXIT", 1)
		cmd := exec.Command("timeout", "60", "sh", "-c", bringBackDocker+"sleep() { command sleep 0.02; }\nuntil_() { until [ -e $1 ]; do command sleep 0.01; done; }\n"+
			strings.ReplaceAll(setup+"\n"+script, "/tmp/boks", dir+"/tmp/boks"))
		cmd.Dir, cmd.Env = dir, []string{"PATH=/usr/bin:/bin"}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		return cmd
	}
	a, b := start(g.setup1, g.at1, "demo-old-1", "demo.1", "done-1"), start(g.setup2, g.at2, "demo-v3-3", "demo.3", "done-2")
	_, _ = a.Wait(), b.Wait()
	for _, c := range []string{"demo-old-1", "demo-v3-3"} {
		if body, _ := os.ReadFile(filepath.Join(dir, "box", c)); strings.TrimSpace(string(body)) == "running" {
			up = append(up, c)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "two-copies")); err == nil {
		t.Error("two copies at once")
	}
	body, _ := os.ReadFile(filepath.Join(dir, "logged"))
	return up, string(body)
}

// However the two guards of one app come by their locks, or by none, and in whatever order they look: never two
// copies at once, and the one that served last runs in the end (boks#255). Where one could act on a look
// that is no longer true, it is held there for a second, for the other to look and start.
func TestTwoGuardsOfOneAppStartOneCopy(t *testing.T) {
	was := bringBackWaits
	bringBackWaits.app, bringBackWaits.server, bringBackWaits.holder = 3*time.Second, 6*time.Second, 2*time.Second
	t.Cleanup(func() { bringBackWaits = was })
	const free = "rmdir /tmp/boks-demo.lock 2>/dev/null\n"
	pause := func(me, other string) string {
		return ": > looked-" + me + "; i=0; while [ ! -e looked-" + other + " ] && [ $i -lt 100 ]; do command sleep 0.01; i=$((i+1)); done"
	}
	const dead = "convex.1.1" // past its term by the time the guards ask
	for name, c := range map[string]struct {
		guards
		want string
	}{
		"admission, then the app's lock": {guards{at1: pause("1", "2"), setup2: "until_ looked-1; " + free, at2: pause("2", "1")}, "demo-v3-3"},
		"the app's lock, then admission": {guards{setup1: "until_ looked-2; mkdir -p gone", setup2: free, at1: pause("1", "2"), at2: pause("2", "1")}, "demo-v3-3"},
		"none, then the app's lock":      {guards{admission: dead, at1: pause("1", "2"), setup2: "until_ looked-1; " + free, at2: pause("2", "1")}, "demo-v3-3"},
		"the app's lock, then none":      {guards{admission: dead, setup1: "until_ looked-2", setup2: free, at1: pause("1", "2"), at2: pause("2", "1")}, "demo-v3-3"},
		"none and none":                  {guards{admission: dead, at1: pause("1", "2"), at2: pause("2", "1")}, "demo-v3-3"},
		"the first is done by then":      {guards{setup1: free, setup2: "until_ done-1"}, "demo-v3-3"},
		"the second is done by then":     {guards{setup1: "until_ done-2", setup2: free}, "demo-v3-3"},
		"the first served":               {guards{serving: "demo-old-1", setup1: "until_ done-2", setup2: free}, "demo-old-1"},
		"none of them served, the first": {guards{serving: "demo-v9-9", setup1: free, setup2: "until_ done-1"}, "demo-old-1"},
		"none of them served, the other": {guards{serving: "demo-v9-9", setup1: "until_ done-2", setup2: free}, "demo-v3-3"},
		"the first is killed as it acts": {guards{setup1: free, at1: ": > looked-1; kill -9 $$", setup2: "until_ looked-1; rm -f /tmp/boks-demo.lock"}, "demo-v3-3"},
		"its copy does not start":        {guards{setup1: free, setup2: "until_ done-1; echo 5 > start-fails"}, "demo-old-1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if up, logged := c.run(t); len(up) != 1 || up[0] != c.want {
				t.Errorf("running %v, want %s alone; the log: %s", up, c.want, logged)
			}
		})
	}
}

// The admission lock of a dead neighbour is past its term, and the app's lock, given back at the last moment, is
// taken by a guard that is starting its copy: the other does not start one without a lock beside it (the review of
// boks#256).
func TestAGuardWithoutALockWaitsForTheStartUnderWay(t *testing.T) {
	was := bringBackWaits
	bringBackWaits.app, bringBackWaits.server, bringBackWaits.holder = 30*time.Second, 15*time.Second, 5*time.Second
	t.Cleanup(func() { bringBackWaits = was })
	up, logged := guards{
		admission: "convex.1.10",
		setup1:    "t=0; sleep() { t=$((t+1)); echo $t > slept; [ $t != 28 ] || { : > at28; until_ looked-2; }; command sleep 0.03; }",
		setup2:    "until_ at28; rmdir /tmp/boks-demo.lock",
		at2:       ": > looked-2; until [ -e done-1 ] || [ \"$(cat slept)\" -ge 34 ]; do command sleep 0.01; done",
	}.run(t)
	if len(up) != 1 || up[0] != "demo-v3-3" {
		t.Errorf("running %v; the log: %s", up, logged)
	}
}

// A guard that died with its lock does not keep the app down. (Green before boks#255 too.)
func TestADeadGuardIsNotWaitedForForever(t *testing.T) {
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

// The app's lock was cleared by hand while a run waited for the admission lock, which unlock leaves to the neighbour
// that has it. The run gets the admission, and is one without a lock of its app: a deploy or a removal refuses,
// and the next run of the app keeps its locks (the review of boks#256).
func TestARunWhoseAppLockWasClearedDuringTheWaitChangesNothing(t *testing.T) {
	s := newRmServer(t)
	s.admit = "shop.1.60"
	r := &clearedLock{rmServer: s}
	before := s.state()
	o := rmOptions(1700000000)
	o.AdmitWait = time.Second
	err := Remove(context.Background(), r, io.Discard, parse(t, rmYaml), o)
	if err == nil || !strings.Contains(err.Error(), "was cleared") || !strings.Contains(err.Error(), "nothing of demo was removed") {
		t.Errorf("rm: %v", err)
	}
	after := s.state()
	delete(before, "locks")
	delete(after, "locks")
	for k := range before {
		if before[k] != after[k] {
			t.Errorf("rm changed %s: %q, now %q", k, before[k], after[k])
		}
	}
	if len(before) != len(after) {
		t.Errorf("rm changed the server: %d things on it, now %d", len(before), len(after))
	}
	if !s.lock {
		t.Error("rm gave back the lock of the next run")
	}
}

// clearedLock is a server on which the app's lock is another one from the first wait for the admission lock on.
type clearedLock struct {
	*rmServer
	other bool
}

func (c *clearedLock) Run(ctx context.Context, args ...string) (string, error) {
	cmd := strings.Join(args, " ")
	switch {
	case args[0] == "stat":
		return "7 first", nil
	case strings.HasPrefix(cmd, "sh -c if [ \"$(stat -c"):
		if c.other == strings.Contains(cmd, "'7 first'") {
			return map[bool]string{true: "lost", false: ""}[strings.Contains(cmd, "rmdir")], nil
		}
		return "held", nil
	case strings.HasPrefix(cmd, "sh -c readlink "+admitLock) && !c.other:
		out, err := c.rmServer.Run(ctx, args...)
		c.other, c.admit = true, "" // cleared and taken, and the neighbour is done
		return out, err
	}
	return c.rmServer.Run(ctx, args...)
}

// startAwaited is the call of awaitStart.
func startAwaited(app string) string {
	p := startsPath(app)
	return "sh -c [ ! -e " + p + " ] || ! command -v flock >/dev/null || flock -w 60 " + p + " true"
}

// A deploy that gets the admission lock while a cleanup, without a lock, starts an earlier copy looks at what runs
// only after that start; and refuses if it does not end.
func TestADeployWaitsForTheStartOfAnEarlierCopy(t *testing.T) {
	s := tmpShell{dir: t.TempDir()}
	if err := awaitStart(context.Background(), s, "demo"); err != nil {
		t.Errorf("no start was ever made: %v", err)
	}
	file := filepath.Join(s.dir, "boks.starts.demo")
	hold := exec.Command("flock", file, "sh", "-c", ": > "+s.dir+"/held; sleep 1; : > "+s.dir+"/started")
	if err := hold.Start(); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if _, err := os.Stat(s.dir + "/held"); err == nil {
			break
		}
	}
	err := awaitStart(context.Background(), s, "demo")
	if _, started := os.Stat(s.dir + "/started"); err != nil || started != nil {
		t.Errorf("did not wait for the start: %v, %v", err, started)
	}
	_ = hold.Wait()
	f := routelessFake("healthy")
	f.fail[startAwaited("bot")] = fmt.Errorf("exit status 1")
	if err := Run(context.Background(), f, io.Discard, parse(t, noPorts), "v2", quick()); err == nil || !strings.Contains(err.Error(), "nothing of the app was changed") || f.has("docker stop") || f.has("docker run") {
		t.Errorf("%v: %v", err, f.calls)
	}
}

// The other half: a deploy got the admission lock after the guard had decided to go without one, and before the
// guard's look. The guard sees that the lock changed hands, and waits; the deploy serves by then.
func TestAGuardWithoutALockSeesADeployThatGotOne(t *testing.T) {
	was := bringBackWaits
	bringBackWaits.app, bringBackWaits.server, bringBackWaits.holder = 3*time.Second, 6*time.Second, 2*time.Second
	t.Cleanup(func() { bringBackWaits = was })
	b := brought{"none", "no", "no", "ok", "record", "a neighbour"}
	const decided = "|| { bare=1; break; }"
	script := bringBackScript("demo", "", []string{"demo-old-1"}, []string{"demo-old-1"}, "demo.1")
	if strings.Count(script, decided) != 1 {
		t.Fatal("the rule changed")
	}
	script = strings.Replace(script, decided, "|| { bare=1; [ -e in ] || { : > in; ln -sfn demo.9.4 /tmp/boks.admit.lock; }; break; }", 1)
	// The deploy looked before the guard started anything, and puts its copy up a little later.
	hook := "sleep() { [ ! -e in ] || { echo running > box/demo-v3-3; echo 'x demo-v3-3' > .boks/demo/serving; rm -f tmp/boks.admit.lock; }; }\n"
	if up, logged := b.run(t, hook+script); len(up) != 1 || up[0] != "demo-v3-3" || strings.Contains(logged, "under no lock") {
		t.Errorf("running %v, the log: %s", up, logged)
	}
}

// A guard comes to an app one copy of which runs, not one of its own. Every answer to who serves, for both shapes of
// app, with every way the hand-over can go wrong. Its own copy stays stopped by a known answer alone; not known
// starts it; and whatever fails, the app is not left without a copy, nor waited for with none (the second review of
// boks#256).
func TestNotKnownWhoServesNeverLeavesTheAppDown(t *testing.T) {
	type state struct {
		shape  string // routes, or record: an app without routes
		answer string // which copy serves: ours, theirs, neither, unknown
		theirs string // the running copy is another cleanup's, or another run's; or two of a cleanup
		stop   string // of it: ok, fails, or a person clears the locks meanwhile and a run takes the app's
		starts bool   // ours can be started
	}
	var states []state
	for _, shape := range []string{"routes", "record"} {
		for _, answer := range []string{"ours", "theirs", "neither", "unknown"} {
			for _, theirs := range []string{"cleanup", "two of a cleanup", "run"} {
				for _, stop := range []string{"ok", "fails", "unlocked"} {
					for _, starts := range []bool{true, false} {
						states = append(states, state{shape, answer, theirs, stop, starts})
					}
				}
			}
		}
	}
	for _, c := range states {
		t.Run(fmt.Sprintf("%+v", c), func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			put := func(p, body string) {
				if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, p), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			put("box/demo-v3-3", "exited\n")
			put("box/demo-old-1", "running\n")
			list := "demo-old-1\n"
			last := "demo-old-1"
			if c.theirs == "two of a cleanup" {
				put("box/demo-old-2", "running\n")
				last = "demo-old-2"
				list += last + "\n"
			}
			put("tmp/x", "")
			if c.theirs != "run" {
				put("tmp/boks.starts.demo", list)
			}
			serving := map[string]string{"ours": "demo-v3-3", "theirs": "demo-old-1", "neither": "demo-v9-9", "unknown": "demo-v3-3"}[c.answer]
			record := "x " + serving + "\n"
			if c.shape == "routes" {
				put(".boks/_proxy/routes/demo.json", "7\n{}\n")
				put("caddy", `{"dial":"`+serving+`:3000"}`+"\n")
				if c.answer == "unknown" {
					put("caddy-fails", "99\n")
				}
			} else if c.answer == "unknown" {
				record = ""
			}
			put(".boks/demo/serving", record)
			switch c.stop {
			case "fails":
				put("stop-"+last+"-fails", "99\n")
			case "unlocked":
				put("on-stop", "rm -rf tmp/boks-demo.lock tmp/boks.admit.lock; mkdir tmp/boks-demo.lock\n")
			}
			if !c.starts {
				put("start-fails", "5\n")
			}
			script := bringBackDocker + "sleep() { echo >> slept; }\n" + strings.ReplaceAll(
				bringBackScript("demo", "", []string{"demo-v3-3"}, []string{"demo-v3-3"}, "demo.3"), "/tmp/boks", dir+"/tmp/boks")
			cmd := exec.Command("timeout", "30", "sh", "-c", script)
			cmd.Dir, cmd.Env = dir, []string{"PATH=/usr/bin:/bin"}
			out, _ := cmd.CombinedOutput()
			up := map[string]bool{}
			for _, n := range []string{"demo-old-1", "demo-old-2", "demo-v3-3"} {
				body, _ := os.ReadFile(filepath.Join(dir, "box", n))
				if strings.TrimSpace(string(body)) == "running" {
					up[n] = true
				}
			}
			logged, _ := os.ReadFile(filepath.Join(dir, "logged"))
			if len(up) == 0 {
				t.Errorf("no copy runs: %s", out)
			}
			// Left stopped by a known answer alone.
			stays := c.answer == "theirs" || c.answer == "neither" && c.theirs != "run"
			if want := !stays && c.starts; up["demo-v3-3"] != want {
				t.Errorf("our copy runs %v, want %v: %s", up["demo-v3-3"], want, out)
			}
			// A second kind of copy beside ours is there only when it could not be known or helped, and is said.
			if handed := c.answer == "ours" && c.theirs != "run" && c.stop != "fails"; up["demo-v3-3"] && (up["demo-old-1"] || up["demo-old-2"]) {
				if handed || !strings.Contains(string(logged), "see that one copy runs") {
					t.Errorf("running %v, the log: %s", up, logged)
				}
			} else if handed && c.starts && len(up) != 1 {
				t.Errorf("running %v", up)
			}
			// Those stopped for ours come back when it does not start.
			if !c.starts && (!up["demo-old-1"] || c.theirs == "two of a cleanup" && !up["demo-old-2"]) {
				t.Errorf("not brought back: %v", up)
			}
			if c.answer == "unknown" && !strings.Contains(string(logged), "not say") {
				t.Errorf("the silence is not told: %s", logged)
			}
			if slept, _ := os.ReadFile(filepath.Join(dir, "slept")); len(slept) > 40 {
				t.Errorf("waited %d s with the app as it is", len(slept))
			}
		})
	}
}

// The first guard has started its copy and gone; the requests go to the copy of the second, and the proxy is silent
// as that one looks. The copy the requests go to is not left stopped (the test of the second review of boks#256).
func TestASilentProxyDoesNotLeaveTheRoutedCopyDown(t *testing.T) {
	dir := t.TempDir()
	for p, body := range map[string]string{
		"box/demo-old-1": "exited\n", "box/demo-v3-3": "exited\n", ".boks/_proxy/routes/demo.json": "x", "tmp/x": "",
		"caddy": `{"dial":"demo-v3-3:3000"}` + "\n", ".boks/demo/serving": "x demo-v3-3\n",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []string{"demo-old-1", "demo-v3-3"} {
		cmd := exec.Command("sh", "-c", bringBackDocker+strings.ReplaceAll(bringBackScript("demo", "", []string{c}, []string{c}, "demo.1"), "/tmp/boks", dir+"/tmp/boks"))
		cmd.Dir, cmd.Env = dir, []string{"PATH=/usr/bin:/bin"}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s: %v %s", c, err, out)
		}
		if err := os.WriteFile(filepath.Join(dir, "caddy-fails"), []byte("99\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if is, _ := os.ReadFile(filepath.Join(dir, "box/demo-v3-3")); strings.TrimSpace(string(is)) != "running" {
		t.Error("the requests go to demo-v3-3, and it is stopped")
	}
}
