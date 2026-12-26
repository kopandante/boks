package deploy

import (
	"context"
	"sync"
	"time"

	"github.com/kopandante/boks/internal/config"
)

// The waits for a lock depend on each other, so they are all derived here (boks#53).

// bringBackAfter is how long the guard of a dead stop-first run leaves the app's lock to a run that holds it,
// with the app down, before it goes for the server's admission lock instead (bringBackRule): longer than a
// deploy holds it, whose copy may be waited for for minutes.
const bringBackAfter = 30 * time.Minute

// lockWait is the longest a run waits for the admission lock, over all its holders in turn. A run waits holding
// the app's lock, so it is well under bringBackAfter: the run gives up, nothing changed, and leaves the app to
// the guard.
const lockWait = bringBackAfter / 2

// bringBackWaits are the waits of bringBackRule: for the app's lock, for the admission lock after that, and for
// one holder of it beyond what its token says, or a twin. A variable for the tests, which wait less.
var bringBackWaits = struct{ app, server, holder time.Duration }{bringBackAfter, lockWait, defaultAdmitWait}

// CleanupLimit is how long an interrupted run may take to finish the command under way and clean up; then
// boks ends it, with whatever locks it holds left on the server (cmd/boks, interruptible).
const CleanupLimit = 7 * time.Minute

// cleanupRest is the part of CleanupLimit kept for what a cleanup does besides waiting for the admission
// lock: the stop of the failed copy, asked twice when its answer is lost (stopCopy), and the short commands
// around it — the reload, the removal, the locks given back.
const cleanupRest = 2*config.MaxStopTimeout + 30*time.Second

// interruption is when a run was interrupted, if it was. It is a value of the run's context, so a cleanup
// under context.WithoutCancel, which no interrupt cancels, still knows how long it has.
type interruption struct {
	mu sync.Mutex
	at time.Time
}

type interruptionKey struct{}

// noteInterrupt gives ctx an interruption that marks the moment ctx is cancelled. stop ends the watch.
func noteInterrupt(ctx context.Context) (_ context.Context, stop func() bool) {
	i := &interruption{}
	stop = context.AfterFunc(ctx, func() {
		i.mu.Lock()
		defer i.mu.Unlock()
		i.at = time.Now()
	})
	return context.WithValue(ctx, interruptionKey{}, i), stop
}

// cleanupWaits is until when a run under ctx may wait for another one's lock: with no bound but
// lockWait while it is not interrupted, and once it is, only as long as leaves cleanupRest of CleanupLimit. However long the
// holder may hold the lock and whoever takes it next, the run then gives up in time to give its own locks back.
func cleanupWaits(ctx context.Context) (until time.Time, bound bool) {
	i, ok := ctx.Value(interruptionKey{}).(*interruption)
	if !ok {
		return time.Time{}, false
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.at.Add(CleanupLimit - cleanupRest), !i.at.IsZero()
}
