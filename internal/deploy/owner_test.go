package deploy

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// A person cleared the locks of a live run, and the next run of the app took them. What the first one does as it ends,
// by whose the app's lock is then (boks#255). An answer the server does not give is no reason to leave a lock behind.
func TestARunGivesBackOnlyItsOwnAppLock(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		then  func(s tmpShell, p string) // to the lock, after the run took it
		mine  string                     // what the run knows of its lock, when not what the server says
		stays bool
	}{
		"its own": {},
		"the next run's": {then: func(s tmpShell, p string) {
			_ = Unlock(ctx, s, "demo")
			time.Sleep(20 * time.Millisecond) // a person, and the clock of the file system
			_ = lock(ctx, s, io.Discard, "demo")
		}, stays: true},
		"cleared":              {then: func(s tmpShell, p string) { _ = Unlock(ctx, s, "demo") }},
		"its own, not told so": {mine: "none"},
	} {
		s := tmpShell{dir: t.TempDir()}
		p := filepath.Join(s.dir, "boks-demo.lock")
		if err := lock(ctx, s, io.Discard, "demo"); err != nil {
			t.Fatal(err)
		}
		mine := lockIdentity(ctx, s, "demo")
		if mine == "" {
			t.Skip("this stat has no -c")
		}
		if c.mine == "none" {
			mine = ""
		}
		if c.then != nil {
			c.then(s, p)
		}
		unlockMine(ctx, s, io.Discard, "demo", mine)
		if _, err := os.Lstat(p); (err == nil) != c.stays {
			t.Errorf("%s: the lock is there %v, want %v", name, err == nil, c.stays)
		}
	}
}

// The admission lock under the app's own name: a leftover is taken back at once, as ever. The next run's is left to
// it for the term it says and AdmitWait more; and a dead one's is taken back after that, so that wherever a run got
// the lock before boks#255 it still does.
func TestTheAdmissionLockOfTheNextRunIsNotALeftover(t *testing.T) {
	const wait = 300 * time.Millisecond
	for name, c := range map[string]struct {
		next    bool          // the app's lock is the next run's
		token   string        // in the admission lock
		gives   time.Duration // the next run gives it back after this, 0 for never
		atLeast time.Duration
		atMost  time.Duration
	}{
		"a leftover":                    {token: "demo.1.600", atMost: time.Second},
		"the next run's, alive":         {next: true, token: "demo.1.600", gives: 900 * time.Millisecond, atLeast: 850 * time.Millisecond, atMost: 5 * time.Second},
		"the next run's, dead":          {next: true, token: "demo.1.1", atLeast: time.Second + wait, atMost: 5 * time.Second},
		"the next run's, dead, no term": {next: true, token: "demo.1", atLeast: wait, atMost: 5 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, s := context.Background(), tmpShell{dir: t.TempDir()}
			admission := filepath.Join(s.dir, "boks.admit.lock")
			if err := lock(ctx, s, io.Discard, "demo"); err != nil {
				t.Fatal(err)
			}
			mine := lockIdentity(ctx, s, "demo")
			if mine == "" {
				t.Skip("this stat has no -c")
			}
			if c.next {
				if err := Unlock(ctx, s, "demo"); err != nil {
					t.Fatal(err)
				}
				time.Sleep(20 * time.Millisecond)
				if err := lock(ctx, s, io.Discard, "demo"); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(c.token, admission); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			early := make(chan string, 1)
			if c.gives > 0 {
				time.AfterFunc(c.gives, func() {
					held, _ := os.Readlink(admission)
					early <- held
					_ = os.Remove(admission)
				})
			}
			adm, err := admit(ctx, s, io.Discard, "demo", Options{Now: time.Now, Poll: 10 * time.Millisecond, AdmitWait: wait, appLock: mine})
			took := time.Since(start)
			if err != nil || took < c.atLeast || took > c.atMost {
				t.Errorf("after %s: %v; want it in %s to %s", took, err, c.atLeast, c.atMost)
			}
			if c.gives > 0 {
				if held := <-early; held != c.token {
					t.Errorf("the lock of a live run is %q by the time it gives it back", held)
				}
			}
			adm.release(ctx)
		})
	}
}

// The term of a dead next run is longer than a run waits for the locks of others: it is still not a refusal.
func TestADeadNextRunOfALongTermDoesNotKeepTheAppDown(t *testing.T) {
	if o := (Options{appLock: ""}); o.lostAppLock(context.Background(), newFake(), "demo") {
		t.Error("a lock nothing is known of is not lost")
	}
	synctest.Test(t, func(t *testing.T) {
		f := newFake()
		f.fail["ln -sn"] = errors.New("File exists")
		f.out["sh -c readlink "+admitLock] = "demo.1.1200"
		f.out["sh -c if now="] = "lost"
		f.onRun = func(cmd string) {
			if strings.HasPrefix(cmd, "sh -c [ \"$(readlink "+admitLock) {
				delete(f.fail, "ln -sn")
			}
		}
		start := time.Now()
		_, err := admit(context.Background(), f, io.Discard, "demo", Options{Now: time.Now, appLock: "7 then"})
		if took := time.Since(start); err != nil || took < 25*time.Minute || took > 26*time.Minute {
			t.Errorf("after %s: %v", took, err)
		}
	})
}

// The first guard has the app's lock, and its docker start hangs. The copy of the second served, and is not down for
// good (the third review of boks#256).
func TestAHungStartOfOneGuardDoesNotKeepTheAppDown(t *testing.T) {
	was := bringBackWaits
	bringBackWaits.app, bringBackWaits.server, bringBackWaits.holder = 30*time.Second, 15*time.Second, 5*time.Second
	t.Cleanup(func() { bringBackWaits = was })
	dir := t.TempDir()
	for p, body := range map[string]string{"box/demo-old-1": "exited\n", "box/demo-v3-3": "exited\n", ".boks/demo/serving": "x demo-v3-3\n", "tmp/x": ""} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(p string) string {
		b, _ := os.ReadFile(filepath.Join(dir, p))
		return strings.TrimSpace(string(b))
	}
	run := func(docker, c, token string) {
		cmd := exec.Command("sh", "-c", docker+strings.ReplaceAll(bringBackScript("demo", "", []string{c}, []string{c}, token), "/tmp/boks", dir+"/tmp/boks"))
		cmd.Dir, cmd.Env = dir, []string{"PATH=/usr/bin:/bin"}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	}
	until := func(f func() bool) {
		for end := time.Now().Add(15 * time.Second); !f() && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		}
	}
	run(strings.Replace(bringBackDocker, `"start "*)`, `"start "*) : > hung; exec sleep 60;`, 1), "demo-old-1", "demo.1")
	until(func() bool { return exists(filepath.Join(dir, "hung")) })
	run(bringBackDocker+"t=0; sleep() { t=$((t+1)); echo $t > slept; command sleep 0.01; }\n", "demo-v3-3", "demo.3")
	until(func() bool {
		n, _ := strconv.Atoi(read("slept"))
		return read("box/demo-v3-3") == "running" || n >= 200
	})
	if is := read("box/demo-v3-3"); is != "running" {
		t.Errorf("demo-v3-3 is %s after %s s, the waits are 30 and 15; the log: %q", is, read("slept"), read("logged"))
	}
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}
