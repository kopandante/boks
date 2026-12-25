package remote

import (
	"context"
	"errors"
	"os/exec"
	"sync"
	"syscall"
)

// ErrInterrupted is the cause a run's context is cancelled with when the run is told to stop: the
// command under way is let finish, and no further one starts. Killing the local ssh would not stop the
// command, only lose its outcome: a `docker run` going on unseen could start its copy after the
// cleanup had looked for it and started the old one again — two copies on one volume (boks#54). Any
// other cancellation, a deadline above all, cuts the command at once.
var ErrInterrupted = errors.New("interrupted")

type cuttable struct{}

// Cuttable marks ctx for commands an interrupt cuts at once, like any cancellation: those that change
// nothing a cleanup has to know the outcome of — a pull, a health probe.
func Cuttable(ctx context.Context) context.Context { return context.WithValue(ctx, cuttable{}, true) }

// outlast is the context a command started under ctx runs with: ctx, except that ErrInterrupted does
// not end it. ctx's own deadline still does.
func outlast(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx.Value(cuttable{}) != nil {
		return context.WithCancel(ctx)
	}
	call, cancel := context.WithCancel(context.WithoutCancel(ctx))
	release := cancel
	if d, ok := ctx.Deadline(); ok {
		var timer context.CancelFunc
		call, timer = context.WithDeadline(call, d)
		release = func() { timer(); cancel() }
	}
	stop := context.AfterFunc(ctx, func() {
		if !errors.Is(context.Cause(ctx), ErrInterrupted) {
			cancel()
		}
	})
	return call, func() { stop(); release() }
}

// running are the sessions of the commands under way, by the pid that leads each.
var running = struct {
	sync.Mutex
	pids map[int]bool
	over bool
}{pids: map[int]bool{}}

// run runs cmd in a session of its own: Ctrl-C in a terminal signals the whole foreground group, and
// an ssh in it would die under the very command an interrupt lets finish. A session rather than a
// group: a background group that reads the terminal is stopped, and the run would hang on it.
func run(cmd *exec.Cmd) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	running.Lock()
	if running.over {
		running.Unlock()
		return ErrInterrupted
	}
	err := cmd.Start()
	if err == nil {
		running.pids[cmd.Process.Pid] = true
	}
	running.Unlock()
	if err != nil {
		return err
	}
	defer func() {
		running.Lock()
		delete(running.pids, cmd.Process.Pid)
		running.Unlock()
	}()
	return cmd.Wait()
}

// KillAll ends every command under way and lets no other start, for a run about to exit without its
// cleanup: in sessions of their own, they would outlive it.
func KillAll() {
	running.Lock()
	defer running.Unlock()
	running.over = true
	for pid := range running.pids {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}
}
