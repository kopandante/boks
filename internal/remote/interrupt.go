package remote

import (
	"context"
	"errors"
	"fmt"
	"os"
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

// running are the commands under way.
var running = struct {
	sync.Mutex
	cmds map[*exec.Cmd]bool
	over bool
}{cmds: map[*exec.Cmd]bool{}}

// Exec runs a command of this machine under ctx as Runner says: none starts once ctx is cancelled, and
// an interrupt lets the one under way finish. set completes the command before it starts; its Cancel
// is how the command is told to stop, by ctx and by StopAll alike — SIGTERM unless set changes it, so a
// command that has something to undo can.
//
// It runs in a session of its own: Ctrl-C in a terminal signals the whole foreground group, and the
// command would die under an interrupt that lets it finish. A session rather than a group: a
// background group that reads the terminal is stopped, and the run would hang on it.
//
// Until it has that session it is in boks's group, with the signals boks takes back at their default action,
// and one sent to the group again ends it before it is the command at all. Nothing was done then, so it is
// started anew (boks#243). Neither how it ended nor its group tells that apart from a command that acted: a
// signal that finds it inside setsid ends it as the leader of its own. So a shell in the new session says
// that it is there, then becomes the command.
func Exec(ctx context.Context, set func(*exec.Cmd), name string, args ...string) error {
	for {
		if ctx.Err() != nil {
			return fmt.Errorf("not started: %w", context.Cause(ctx))
		}
		if stillborn, err := execOnce(ctx, set, name, args...); !stillborn {
			return err
		}
	}
}

// execOnce is one start of Exec's command; stillborn says it was ended before its exec.
func execOnce(ctx context.Context, set func(*exec.Cmd), name string, args ...string) (stillborn bool, err error) {
	call, done := outlast(ctx)
	defer done()
	path := exec.Command(name)
	if path.Err != nil {
		return false, path.Err
	}
	there, says, err := os.Pipe()
	if err != nil {
		return false, err
	}
	defer there.Close()
	defer says.Close()
	cmd := exec.CommandContext(call, "sh", append([]string{"-c", `echo >&3; exec "$0" "$@" 3>&-`, path.Path}, args...)...)
	cmd.ExtraFiles = []*os.File{says}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	set(cmd)
	// Told once, whether by ctx, by StopAll or by both: a second SIGTERM would end a script in the middle
	// of undoing what it did on the first, a pull before its logout.
	stop := cmd.Cancel
	var once sync.Once
	cmd.Cancel = func() (err error) {
		once.Do(func() { err = stop() })
		return err
	}
	running.Lock()
	if running.over {
		running.Unlock()
		return false, ErrInterrupted
	}
	err = cmd.Start()
	if err == nil {
		running.cmds[cmd] = true
	}
	running.Unlock()
	if err != nil {
		return false, err
	}
	defer func() {
		running.Lock()
		delete(running.cmds, cmd)
		running.Unlock()
	}()
	err = cmd.Wait()
	if call.Err() != nil || !signalledWithBoks(err) {
		return false, err
	}
	says.Close()
	n, _ := there.Read(make([]byte, 1))
	return n == 0, err
}

// signalledWithBoks says whether err is a command ended by one of the signals boks takes (interruptible).
func signalledWithBoks(err error) bool {
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return false
	}
	st, ok := exit.Sys().(syscall.WaitStatus)
	return ok && st.Signaled() && (st.Signal() == syscall.SIGHUP || st.Signal() == syscall.SIGINT || st.Signal() == syscall.SIGTERM)
}

// StopAll tells every command under way to stop and lets no other start, for a run about to exit
// without its cleanup: in sessions of their own, they would outlive it.
func StopAll() {
	running.Lock()
	defer running.Unlock()
	running.over = true
	for cmd := range running.cmds {
		_ = cmd.Cancel()
	}
}

// Unstoppable begins a script that, once started on a server, runs to its end whatever becomes of the
// boks that started it: neither a lost connection nor StopAll ends it. Its steps must not print to the
// connection past the last thing boks reads.
const Unstoppable = "trap '' HUP INT PIPE TERM\n"
