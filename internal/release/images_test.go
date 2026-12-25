package release

import (
	"context"
	"os"
	"os/exec"
	"reflect"
	"syscall"
	"testing"
	"time"

	"github.com/kopandante/boks/internal/remote"
)

// A run refused the app's lock writes down the image it pulled while the holder prunes: the line is on the
// list after the holder rewrites it, also when it is the line the holder drops (boks#243).
func TestALineAddedDuringAPruneStays(t *testing.T) {
	t.Chdir(t.TempDir())
	ctx, r := context.Background(), remote.Local{}
	v1, v2 := Image{Image: "r/p", Tag: "v1", Digest: "sha256:one"}, Image{Image: "r/p", Tag: "v2"}
	for _, c := range []struct{ left, added, want []Image }{
		{[]Image{v1}, []Image{v2}, []Image{v1, v2}},
		{nil, []Image{v2}, []Image{v2}},
		{nil, []Image{v1}, []Image{v1}},
		{nil, nil, nil},
		{[]Image{v1}, nil, []Image{v1}},
	} {
		if err := os.RemoveAll(Dir("demo")); err != nil {
			t.Fatal(err)
		}
		if err := AddImage(ctx, r, "demo", v1); err != nil {
			t.Fatal(err)
		}
		_, read, err := Images(ctx, r, "demo")
		if err != nil {
			t.Fatal(err)
		}
		for _, img := range c.added {
			if err := AddImage(ctx, r, "demo", img); err != nil {
				t.Fatal(err)
			}
		}
		if err := SetImages(ctx, r, "demo", c.left, read); err != nil {
			t.Fatal(err)
		}
		if got, _, err := Images(ctx, r, "demo"); err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("left %v, added %v: want %v, got %v (%v)", c.left, c.added, c.want, got, err)
		}
	}
}

// While one run writes the list, another waits with its own write.
func TestTheListOfImagesHasOneWriter(t *testing.T) {
	if _, err := exec.LookPath("flock"); err != nil {
		t.Skip("no flock here")
	}
	t.Chdir(t.TempDir())
	ctx, r := context.Background(), remote.Local{}
	img := Image{Image: "r/p", Tag: "v1"}
	for name, write := range map[string]func() error{
		"add": func() error { return AddImage(ctx, r, "demo", img) },
		"set": func() error { return SetImages(ctx, r, "demo", []Image{img}, 0) },
	} {
		if err := AddImage(ctx, r, "demo", img); err != nil {
			t.Fatal(err)
		}
		dir, err := os.Open(Dir("demo"))
		if err != nil {
			t.Fatal(err)
		}
		if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- write() }()
		select {
		case err := <-done:
			t.Errorf("%s did not wait: %v", name, err)
			dir.Close()
			continue
		case <-time.After(300 * time.Millisecond):
		}
		dir.Close()
		if err := <-done; err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
