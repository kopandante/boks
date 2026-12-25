package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/kopandante/boks/internal/remote"
)

// cleanupLimit is how long an interrupted run may take to finish the command under way and clean up. The
// longest part is putting the routes back behind another deploy, which waits for the admission lock
// up to five minutes; the rest is stops of up to 30s each and starts.
const cleanupLimit = 7 * time.Minute

// repeatWindow is how soon after the first a signal of the same kind is that one again: GNU timeout,
// which CI runs boks under, signals the process and then its whole group.
const repeatWindow = time.Second

// interruptible is the context a command that reaches servers runs under. The first SIGINT, SIGTERM or
// SIGHUP cancels it with remote.ErrInterrupted: the command under way finishes, no other starts, and
// the run undoes or completes what it began and gives its locks back. The second, or cleanupLimit,
// ends the process at once, whatever is left on the server.
//
// A signal boks was started with ignored (nohup, a shell's background job) stays ignored.
func interruptible(errw io.Writer) (context.Context, func()) {
	// A reader gone from the other end — CI's client of deploy-hook, a `| tee` that the same Ctrl-C
	// ended — closes the pipe boks prints into. Go would end boks on its next line with SIGPIPE, the
	// cleanup cut short and the locks left: with SIGPIPE taken, only the line is lost.
	signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)
	sigs := make(chan os.Signal, 4)
	for _, s := range []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP} {
		if !signal.Ignored(s) {
			signal.Notify(sigs, s)
		}
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	done := make(chan struct{})
	// Held for good by abandon: the run it gave up on must not end the process first, as a plain failure.
	var ending sync.Mutex
	abandon := func(why string) {
		ending.Lock()
		remote.StopAll()
		said := say(errw, "%s: exiting before the cleanup ended. The app may be down and its locks held: look at `boks ps`, "+
			"then `boks unlock` and deploy again\n", why)
		select {
		case <-said:
		case <-time.After(time.Second):
		}
		os.Exit(130)
	}
	go func() {
		var limit <-chan time.Time
		var first os.Signal
		var at time.Time
		for {
			select {
			case <-done:
				return
			case s := <-sigs:
				if first == nil {
					first, at = s, time.Now()
					cancel(remote.ErrInterrupted)
					limit = time.After(cleanupLimit)
					say(errw, "%s: finishing the step under way and cleaning up, up to %s; a second signal exits at once\n", s, cleanupLimit)
					continue
				}
				// A closed terminal sends SIGHUP twice, from the kernel and from the shell: no one asked twice.
				if s == syscall.SIGHUP || s == first && time.Since(at) < repeatWindow {
					continue
				}
				abandon(s.String() + " after " + first.String())
			case <-limit:
				abandon("the cleanup did not end within " + cleanupLimit.String())
			}
		}
	}()
	return ctx, func() {
		ending.Lock()
		defer ending.Unlock()
		signal.Stop(sigs)
		close(done)
		cancel(nil)
	}
}

// say prints without waiting for the reader: one that hangs with its pipe full must not hold up the
// signals.
func say(w io.Writer, format string, a ...any) <-chan struct{} {
	said := make(chan struct{})
	go func() {
		defer close(said)
		fmt.Fprintf(w, format, a...)
	}()
	return said
}
