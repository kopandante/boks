package remote

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// An interrupt lets the command under way act and answer, and starts no other; a cuttable one, a
// deadline and any other cancellation still cut it.
func TestAnInterruptLetsTheCommandUnderWayFinish(t *testing.T) {
	for _, c := range []struct {
		name  string
		mark  func(context.Context) context.Context
		cause error
		acts  bool
	}{
		{"interrupted", func(c context.Context) context.Context { return c }, ErrInterrupted, true},
		{"interrupted, cuttable", Cuttable, ErrInterrupted, false},
		{"cancelled otherwise", func(c context.Context) context.Context { return c }, errors.New("other"), false},
		{"interrupted before its deadline", func(c context.Context) context.Context {
			d, cancel := context.WithTimeout(c, 300*time.Millisecond)
			t.Cleanup(cancel)
			return d
		}, ErrInterrupted, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			parent, cancel := context.WithCancelCause(context.Background())
			defer cancel(nil)
			ctx := c.mark(parent)
			go func() {
				for {
					if _, err := os.Stat(filepath.Join(dir, "began")); err == nil {
						cancel(c.cause)
						return
					}
					time.Sleep(5 * time.Millisecond)
				}
			}()
			out, err := Local{Dir: dir}.Run(ctx, "sh", "-c", "touch began; sleep 1 & wait $!; echo done")
			if c.acts != (err == nil && out == "done") {
				t.Errorf("acts %v: %q, %v", c.acts, out, err)
			}
			if _, err := (Local{Dir: dir}).Run(ctx, "touch", "next"); !errors.Is(err, c.cause) && !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("the next command: %v", err)
			}
			if _, err := os.Stat(filepath.Join(dir, "next")); err == nil {
				t.Error("a command started after the cancellation")
			}
		})
	}
}

// A closed terminal goes on sending SIGHUP to the whole group of boks, which passes it over (interruptible).
// A command being started then is a moment in that group too, with SIGHUP's default action: it must act all
// the same, and once (boks#243).
func TestARepeatedSignalToTheGroupLosesNoCommand(t *testing.T) {
	if dir := os.Getenv("BOKS_TEST_STORM"); dir != "" {
		signal.Notify(make(chan os.Signal, 1), syscall.SIGHUP)
		if err := os.WriteFile(filepath.Join(dir, "ready"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		for range 300 {
			if _, err := (Local{Dir: dir}).Run(context.Background(), "sh", "-c", "echo acted >> acts"); err != nil {
				t.Error(err)
			}
		}
		return
	}
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	cmd.Env = append(os.Environ(), "BOKS_TEST_STORM="+dir)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	for ready := false; ; time.Sleep(200 * time.Microsecond) {
		if !ready {
			_, err := os.Stat(filepath.Join(dir, "ready"))
			ready = err == nil
		} else {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGHUP)
		}
		select {
		case err := <-done:
			acts, _ := os.ReadFile(filepath.Join(dir, "acts"))
			if n := bytes.Count(acts, []byte("\n")); err != nil || n != 300 {
				t.Fatalf("%v: %d commands of 300 acted\n%s", err, n, out.String())
			}
			return
		default:
		}
	}
}
