package deploy

import (
	"context"
	"sync"
	"time"

	"github.com/kopandante/boks/internal/config"
)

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

// cleanupWaits is until when a run under ctx may wait for another one's lock: with no bound of its own while
// it is not interrupted, and once it is, only as long as leaves cleanupRest of CleanupLimit. However long the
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
