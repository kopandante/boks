package release

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

type shell struct{}

func (shell) Run(ctx context.Context, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, args[0], args[1:]...).Output()
	return string(out), err
}

func (s shell) Pipe(ctx context.Context, _ []byte, args ...string) (string, error) {
	return s.Run(ctx, args...)
}

// A live run renews its claim, an interrupted one too while it cleans up; and it does not make anew a claim that
// was given back.
func TestALiveRunRenewsItsClaim(t *testing.T) {
	defer func(d time.Duration) { claimBeat = d }(claimBeat)
	claimBeat = 100 * time.Millisecond
	t.Chdir(t.TempDir())
	ctx, interrupt := context.WithCancel(context.Background())
	done, err := ClaimImage(ctx, shell{}, "ghcr.io/x/y", "demo-v2-1")
	if err != nil {
		t.Fatal(err)
	}
	interrupt()
	claims, _ := filepath.Glob(claimsDir + "/*")
	if len(claims) != 1 {
		t.Fatalf("claims %q", claims)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(claims[0], old, old); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if st, err := os.Stat(claims[0]); err != nil {
			t.Fatal(err)
		} else if time.Since(st.ModTime()) < time.Minute {
			break
		} else if time.Now().After(end) {
			t.Fatal("the claim was not renewed")
		}
	}
	if err := done(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * claimBeat)
	if _, err := os.Stat(claims[0]); !os.IsNotExist(err) {
		t.Errorf("the claim is there after it was given back: %v", err)
	}
}
