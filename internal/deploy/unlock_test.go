package deploy

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kopandante/boks/internal/remote"
)

// tmpShell runs commands for real, with the locks in dir instead of /tmp.
type tmpShell struct {
	remote.Runner
	dir string
}

func (s tmpShell) Run(ctx context.Context, args ...string) (string, error) {
	moved := make([]string, len(args))
	for i, a := range args {
		moved[i] = strings.ReplaceAll(a, "/tmp/boks", s.dir+"/boks")
	}
	out, err := exec.CommandContext(ctx, moved[0], moved[1:]...).Output()
	return string(out), err
}

// What each unlock removes, by who holds the admission lock: --own leaves the work a person runs on the
// server alone (boks#90), and neither touches another app's, one whose name starts with this one's included.
func TestWhoseAdmissionLockAnUnlockRemoves(t *testing.T) {
	type unlocker = func(context.Context, remote.Runner, string) error
	for _, c := range []struct {
		name   string
		unlock unlocker
		holder string
		freed  bool
	}{
		{"unlock", Unlock, "demo", true},
		{"unlock", Unlock, proxyHolder, true},
		{"unlock", Unlock, "other", false},
		{"unlock --own", UnlockOwn, "demo", true},
		{"unlock --own", UnlockOwn, proxyHolder, false},
		{"unlock --own", UnlockOwn, "other", false},
		{"unlock --own", UnlockOwn, "demo-api", false},
	} {
		for _, appLock := range []bool{true, false} {
			dir := t.TempDir()
			admission, deploy := filepath.Join(dir, "boks.admit.lock"), filepath.Join(dir, "boks-demo.lock")
			if err := os.Symlink(c.holder+".1700000000000000000", admission); err != nil {
				t.Fatal(err)
			}
			if appLock {
				if err := os.Mkdir(deploy, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			err := c.unlock(context.Background(), tmpShell{dir: dir}, "demo")
			// With no lock of either kind to clear, there was nothing to unlock, and that is said.
			if wantErr := !appLock && !c.freed; (err != nil) != wantErr {
				t.Errorf("%s, admission of %s, app lock %v: err %v", c.name, c.holder, appLock, err)
			}
			if _, err := os.Lstat(admission); os.IsNotExist(err) != c.freed {
				t.Errorf("%s: admission of %s removed: %v, want %v", c.name, c.holder, !c.freed, c.freed)
			}
			if _, err := os.Lstat(deploy); !os.IsNotExist(err) {
				t.Errorf("%s, admission of %s: the app's own lock is still there", c.name, c.holder)
			}
		}
	}
}

// The cleanup of a cut run holds the app's lock as a file: a deploy waits for it to end, and an unlock
// clears it (boks#243).
func TestACleanupsLockIsWaitedForAndCleared(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "boks-demo.lock")
	hold := func() {
		if err := os.WriteFile(path, []byte("demo.1 7\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	hold()
	if err := UnlockOwn(context.Background(), tmpShell{dir: dir}, "demo"); err != nil {
		t.Errorf("unlock: %v", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("the lock is still there: %v", err)
	}
	hold()
	time.AfterFunc(500*time.Millisecond, func() { _ = os.Remove(path) })
	var log strings.Builder
	if _, err := lock(context.Background(), tmpShell{dir: dir}, &log, "demo"); err != nil || !strings.Contains(log.String(), "waiting for the cleanup") {
		t.Errorf("want the cleanup waited for: %v %q", err, log.String())
	}
	if st, err := os.Lstat(path); err != nil || !st.IsDir() {
		t.Errorf("want the lock taken: %v", err)
	}
	if _, err := lock(context.Background(), tmpShell{dir: dir}, &log, "demo"); err == nil {
		t.Error("a deploy's lock is not waited for")
	}
}
