package deploy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/kopandante/boks/internal/remote"
)

// besideNeighbour is simServer with another app's deploy that takes the admission lock as soon as this run
// lets it go after taken, and holds it: token says who has it by now, "" for no one yet.
type besideNeighbour struct {
	*simServer
	// taken says, of a command that ran, whether the neighbour is waiting from then on.
	taken   func(cmd string) bool
	token   func() string
	lost    bool // nothing says what became of the switch's reload: its answer is lost, and the proxy's to what it runs
	waiting bool
}

func (s *besideNeighbour) Run(ctx context.Context, args ...string) (string, error) {
	cmd := strings.Join(args, " ")
	if s.waiting && strings.HasPrefix(cmd, "sh -c readlink "+admitLock) {
		s.admit = s.token()
	}
	out, err := s.simServer.Run(ctx, args...)
	if s.waiting && s.lost && strings.Contains(cmd, ":2019/config/") {
		err = errors.New("connection reset")
	}
	if !s.waiting && s.taken(cmd) {
		s.waiting = true
		if s.lost {
			err = errors.New("connection reset")
		}
	}
	if s.waiting && s.admit == "" {
		s.admit = s.token()
	}
	return out, err
}

// A cleanup that waits for the admission lock behind a neighbour ends within the time boks has for it
// (CleanupLimit after the signal, when the process is ended with its locks held), whatever the neighbour's
// lock says and whoever takes it next: the app's own lock is given back, so the next deploy needs no
// `boks unlock`. The neighbour's stays, as nothing says it is dead.
func TestAnInterruptedCleanupBehindANeighbourGivesTheAppsLockBack(t *testing.T) {
	const limit = 7 * time.Minute // what docs/architecture.md promises
	dead := func() string { return "convex.1699999999000000000.3600" }
	// For two hours: a wait with no bound over the holders ends too, and fails the test rather than hang it.
	everyMinute := func() string {
		n := min(time.Since(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC))/time.Minute, 120) // synctest's clock starts there
		return fmt.Sprintf("convex.%d.60", 1699999999000000000+int64(n))
	}
	for _, c := range []struct {
		name  string
		token func() string
		after time.Duration // the signal, after the neighbour took the lock
	}{
		{"a dead neighbour of an hour's term", dead, 0},
		{"the signal in the middle of the wait", dead, 10 * time.Minute},
		{"a neighbour that says nothing", func() string { return "convex.1699999999000000000" }, 4 * time.Minute},
		{"a new neighbour every minute", everyMinute, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sim := newSim(t, "demo", true)
				sim.at = -1
				ctx, cancel := context.WithCancelCause(context.Background())
				defer cancel(nil)
				var signalled time.Time
				s := &besideNeighbour{simServer: sim, token: c.token, lost: true}
				s.taken = func(cmd string) bool {
					// The switch's reload: an earlier one boots the proxy.
					if cmd != reloadVia || len(sim.boxes) < 2 {
						return false
					}
					time.AfterFunc(c.after, func() { signalled = time.Now(); cancel(remote.ErrInterrupted) })
					return true
				}
				err := Run(ctx, s, io.Discard, parse(t, onePort), "v2", Options{Now: time.Now})
				synctest.Wait()
				if err == nil || !s.waiting || signalled.IsZero() {
					t.Fatalf("err %v, neighbour waiting %v, signalled %v: the cleanup did not wait", err, s.waiting, signalled)
				}
				if took := time.Since(signalled); took >= limit {
					t.Errorf("the cleanup took %s after the signal; boks ends the process at %s, its locks held", took, limit)
				}
				if len(sim.locks) != 0 || !strings.HasPrefix(sim.admit, "convex.") {
					t.Errorf("locks left %v, admission %q; want the app's given back and the neighbour's alone", sim.locks, sim.admit)
				}
			})
		})
	}
}

// Not interrupted, a run waits its neighbour's whole term: the bound is the interrupt's.
func TestAWaitWithoutAnInterruptHasNoBoundOfTheCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSim(t, "demo", true)
		s.at, s.admit = -1, "convex.1699999999000000000.600"
		start := time.Now()
		time.AfterFunc(12*time.Minute, func() { s.admit = "" })
		if err := Run(context.Background(), s, io.Discard, parse(t, onePort), "v2", Options{Now: time.Now}); err != nil || time.Since(start) < 12*time.Minute {
			t.Errorf("after %s: %v", time.Since(start), err)
		}
	})
}

// A stop-first deploy was killed after it stopped the old copy, and its locks were cleared. The next deploy
// waits for the admission lock behind neighbours, and meanwhile the dead one's guard starts the old copy: when
// the app's lock is given back, or without it after 30 minutes, as guards of an earlier boks do. The deploy that
// gets the admission stops that copy before it starts its own; one that does not in 15 minutes gives up with
// nothing changed, well before the guard's time. In no case do two copies run at once (boks#53).
func TestACopyStartedDuringTheWaitForTheLockIsNotJoined(t *testing.T) {
	stopFirst := onePort + "replace: stop-first\n"
	worker := "\napp: demo\nimage: ghcr.io/x/y\nservers: [lab]\n"
	for _, c := range []struct {
		name        string
		busy, guard time.Duration // the neighbours' time, and the start of the old copy at the latest
		deployed    bool
	}{
		{"started in the middle of the wait", 10 * time.Minute, 5 * time.Minute, true},
		{"half an hour of a busy lock", 35 * time.Minute, 30 * time.Minute, false},
	} {
		for shape, yaml := range map[string]string{"with routes": stopFirst, "worker": worker} {
			t.Run(c.name+", "+shape, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					s := newSim(t, "demo", yaml == stopFirst)
					old := s.boxes[oldCopy]
					s.at, s.single, old.replace, old.running, old.addr = -1, true, "stop-first", false, 0
					start := time.Now()
					freed := make(chan struct{})
					go func() {
						defer close(freed)
						// Neighbours in turn, each within its own time.
						for n := 0; time.Since(start) < c.busy; n++ {
							s.admit = fmt.Sprintf("convex.%d.120", 1699999999000000000+n)
							time.Sleep(time.Minute)
						}
						s.admit = ""
					}()
					guarded := make(chan struct{})
					go func() {
						defer close(guarded)
						for time.Sleep(time.Minute); s.locks["/tmp/boks-demo.lock"] && time.Since(start) < c.guard; time.Sleep(time.Second) {
						}
						if len(s.runningCopies()) == 0 || !c.deployed {
							old.running, old.addr = true, old.born
						}
					}()
					err := Run(context.Background(), s, io.Discard, parse(t, yaml), "v2", Options{Now: time.Now})
					took := time.Since(start)
					<-guarded
					<-freed
					if c.deployed != (err == nil) || !c.deployed && !strings.Contains(err.Error(), "nothing of the app was changed") {
						t.Errorf("deployed %v wanted, got %v", c.deployed, err)
					}
					if !c.deployed && (took > 16*time.Minute || took < 15*time.Minute || len(s.boxes) != 1 || len(s.appends) != 1) {
						t.Errorf("gave up after %s, copies %v, written %v", took, s.boxes, s.appends)
					}
					if up := s.runningCopies(); len(up) != 1 || (up[0] == oldCopy) == c.deployed || len(s.broken) > 0 || len(s.locks) > 0 {
						t.Errorf("running %v, locks %v, wrong on the way: %q", up, s.locks, s.broken)
					}
				})
			})
		}
	}
}

// What a run decides by is read under the admission lock or not at all.
func TestTheServerIsNotReadWithoutTheLock(t *testing.T) {
	f := newFake()
	adm, err := admit(context.Background(), f, io.Discard, "demo", fixed)
	if err != nil {
		t.Fatal(err)
	}
	adm.release(context.Background())
	f.calls = nil
	if _, err := adm.look(context.Background(), parse(t, onePort), launch{}, newCopy); err == nil || len(f.calls) != 0 {
		t.Errorf("read after the lock was given back: %v %v", err, f.calls)
	}
}

// The lock was cleared by hand and may be another's: what was read under it is no ground to stop anything.
func TestARunThatLostTheLockStopsNothing(t *testing.T) {
	f := stopFirstFake(t)
	f.out["declare"] = "lost"
	err := Run(context.Background(), f, io.Discard, parse(t, onePort+"replace: stop-first\n"), "v2", fixed)
	if err == nil || !strings.Contains(err.Error(), "nothing of the app was changed") || f.has("docker stop") || f.has("docker run") || f.appended() {
		t.Errorf("%v: %v", err, f.calls)
	}
}

// The declaration in a real shell: it replaces this run's lock and no other, and leaves nothing beside it.
func TestTheTermIsWrittenIntoThisRunsLockAlone(t *testing.T) {
	for _, c := range []struct {
		holder, want string
		ok           bool
	}{
		{"demo.1", "demo.1.90", true},
		{"demo.1.90", "demo.1.90", true}, // done already, its answer lost
		{"demo.2", "demo.2", false},
		{"", "", false},
	} {
		dir := t.TempDir()
		link := filepath.Join(dir, "boks.admit.lock")
		if c.holder != "" {
			if err := os.Symlink(c.holder, link); err != nil {
				t.Fatal(err)
			}
		}
		a := &admission{r: shellIn(dir), log: io.Discard, token: "demo.1", held: true}
		err := a.declare(context.Background(), 90*time.Second)
		got, _ := os.Readlink(link)
		left, _ := os.ReadDir(dir)
		if (err == nil) != c.ok || got != c.want || len(left) > 1 || c.ok && a.token != c.want {
			t.Errorf("held by %q: %v, now %q, token %s, files %v", c.holder, err, got, a.token, left)
		}
	}
}

// shellIn runs what is asked of a server in a shell here, with /tmp/ in the directory it names.
type shellIn string

func (d shellIn) Run(_ context.Context, args ...string) (string, error) {
	out, err := exec.Command(args[0], args[1], strings.ReplaceAll(args[2], "/tmp/", string(d)+"/")).Output()
	return strings.TrimSpace(string(out)), err
}

func (d shellIn) Pipe(context.Context, []byte, ...string) (string, error) {
	return "", errors.New("not used")
}

// The same with a neighbour that gets the lock whenever this run first lets it go: a run with routes that booted
// the proxy under one admission and read what runs before the next would find the old copy started in between.
func TestARunDoesNotLetTheLockGoBetweenTheLookAndTheStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sim := newSim(t, "demo", true)
		old := sim.boxes[oldCopy]
		sim.at, sim.single, old.replace, old.running, old.addr = -1, true, "stop-first", false, 0
		s := &besideNeighbour{simServer: sim}
		s.token = func() string { return "convex.1699999999000000000.600" }
		s.taken = func(cmd string) bool {
			if !strings.HasPrefix(cmd, "sh -c [ \"$(readlink "+admitLock) {
				return false
			}
			time.AfterFunc(5*time.Minute, func() {
				if len(sim.runningCopies()) == 0 {
					old.running, old.addr = true, old.born
				}
			})
			time.AfterFunc(10*time.Minute, func() { s.waiting, sim.admit = false, ""; s.taken = func(string) bool { return false } })
			return true
		}
		err := Run(context.Background(), s, io.Discard, parse(t, onePort+"replace: stop-first\n"), "v2", Options{Now: time.Now})
		time.Sleep(11 * time.Minute)
		if up := sim.runningCopies(); err != nil || len(up) != 1 || up[0] == oldCopy || len(sim.broken) > 0 {
			t.Errorf("%v: running %v, wrong on the way: %q", err, up, sim.broken)
		}
	})
}
