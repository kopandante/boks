package remote

import (
	"context"
	"errors"
	"os"
	"path/filepath"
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
