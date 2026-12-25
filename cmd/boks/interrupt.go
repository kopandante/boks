package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/kopandante/boks/internal/remote"
)

// cleanupLimit is how long an interrupted run may take to finish the command under way and clean up. The
// longest part is putting the routes back behind another deploy, which waits for the admission lock
// up to five minutes; the rest is stops of up to 30s each and starts.
const cleanupLimit = 7 * time.Minute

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
	go func() {
		var limit <-chan time.Time
		for {
			select {
			case <-done:
				return
			case s := <-sigs:
				if limit == nil {
					cancel(remote.ErrInterrupted)
					limit = time.After(cleanupLimit)
					fmt.Fprintf(errw, "%s: finishing the step under way and cleaning up, up to %s; a second signal exits at once\n", s, cleanupLimit)
					continue
				}
				// A closed terminal sends SIGHUP twice, from the kernel and from the shell: no one asked twice.
				if s != syscall.SIGHUP {
					abandon(errw, s.String()+" again")
				}
			case <-limit:
				abandon(errw, "the cleanup did not end within "+cleanupLimit.String())
			}
		}
	}()
	return ctx, func() {
		signal.Stop(sigs)
		close(done)
		cancel(nil)
	}
}

// abandon exits without the cleanup.
func abandon(errw io.Writer, why string) {
	remote.KillAll()
	fmt.Fprintf(errw, "%s: exiting before the cleanup ended. The app may be down and its locks held: look at `boks ps`, "+
		"then `boks unlock` and deploy again\n", why)
	os.Exit(130)
}
