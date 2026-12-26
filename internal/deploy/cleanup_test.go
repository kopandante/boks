package deploy

import (
	"context"
	"errors"
	"fmt"
	"io"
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
	overlap, worker := onePort, "\napp: demo\nimage: ghcr.io/x/y\nservers: [lab]\n"
	for _, c := range []struct {
		name, yaml string
		token      func() string
		after      time.Duration // the signal, after the neighbour took the lock
	}{
		{"a dead neighbour of an hour's term", overlap, dead, 0},
		{"the signal in the middle of the wait", overlap, dead, 20 * time.Minute},
		{"a neighbour that says nothing", overlap, func() string { return "convex.1699999999000000000" }, 4 * time.Minute},
		{"a new neighbour every minute", overlap, everyMinute, 0},
		{"an app that drops its routes", worker, dead, time.Minute},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sim := newSim(t, "demo", true)
				sim.at = -1
				ctx, cancel := context.WithCancelCause(context.Background())
				defer cancel(nil)
				var signalled time.Time
				s := &besideNeighbour{simServer: sim, token: c.token, lost: c.yaml == overlap}
				s.taken = func(cmd string) bool {
					// The switch's reload — an earlier one boots the proxy — or for the app without routes the new copy's health.
					if c.yaml == overlap && (cmd != reloadVia || len(sim.boxes) < 2) || c.yaml == worker && !strings.Contains(cmd, ".State.Health") {
						return false
					}
					time.AfterFunc(c.after, func() { signalled = time.Now(); cancel(remote.ErrInterrupted) })
					return true
				}
				err := Run(ctx, s, io.Discard, parse(t, c.yaml), "v2", Options{Now: time.Now})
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
		s.at, s.admit = -1, "convex.1699999999000000000.1200"
		start := time.Now()
		time.AfterFunc(20*time.Minute, func() { s.admit = "" })
		if err := Run(context.Background(), s, io.Discard, parse(t, onePort), "v2", Options{Now: time.Now}); err != nil || time.Since(start) < 20*time.Minute {
			t.Errorf("after %s: %v", time.Since(start), err)
		}
	})
}
