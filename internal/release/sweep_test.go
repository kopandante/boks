package release

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kopandante/boks/internal/remote"
)

// onDisk runs the shell of a sweep for real, in a home of its own, and answers docker itself.
type onDisk struct {
	remote.Local
	ps    string
	psErr error
}

func (d onDisk) Run(ctx context.Context, args ...string) (string, error) {
	if args[0] == "docker" {
		return d.ps, d.psErr
	}
	return d.Local.Run(ctx, args...)
}

// container is not named after the release: it serves since a rollback.
const (
	serving   = "demo-v5-1700000500"
	container = "demo-v5-1700000800"
)

// leftovers is a home where demo-v5 serves, v4 is kept for a rollback, and v1 to v3 left files with
// no snapshot. Beside them are files that are not a release's.
func leftovers(t *testing.T) onDisk {
	t.Helper()
	home := t.TempDir()
	for p, body := range map[string]string{
		"releases/demo-v5-1700000500.json":     `{"id":"demo-v5-1700000500","previous":"demo-v4-1700000400"}`,
		"releases/demo-v4-1700000400.json":     `{"id":"demo-v4-1700000400"}`,
		"demo-v5-1700000500.env":               "S=5",
		"demo-v4-1700000400.env":               "S=4",
		"files/demo-v4-1700000400/a.conf":      "4",
		"demo-v1-1700000100.env":               "S=1",
		"files/demo-v1-1700000100/a.conf":      "1",
		"demo-v2-1700000200.env":               "S=2",
		"files/demo-v3-1700000300/a.conf":      "3",
		"demo-v9-1700000900.env":               "S=9", // newer than what serves: maybe a run under way
		"prod.env":                             "mine",
		"demo-prod-1.env":                      "mine",
		"other-v1-1700000100.env":              "mine",
		"files/notes/a":                        "mine",
		"demo-v1-1700000100.env.bak":           "mine",
		"current":                              serving,
		"../other/other-v1-1700000100.env":     "S",
		"../demo-b/demo-b-v1-1700000100.env":   "S",
		"../demo-b/files/demo-b-v1-17000001/a": "S",
	} {
		full := filepath.Join(home, ".boks", "demo", p)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return onDisk{Local: remote.Local{Dir: home}, ps: container + "\tdemo.data"}
}

func tree(t *testing.T, d onDisk) []string {
	t.Helper()
	var all []string
	if err := filepath.WalkDir(d.Dir, func(p string, e os.DirEntry, err error) error {
		if err == nil && !e.IsDir() {
			rel, _ := filepath.Rel(filepath.Join(d.Dir, ".boks"), p)
			all = append(all, rel)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return all
}

// What a failed deploy left goes; everything a snapshot names, and everything boks did not write as
// a release's, stays (boks#45).
func TestSweepRemovesWhatNoReleaseOwns(t *testing.T) {
	d := leftovers(t)
	before := tree(t, d)
	gone, err := Sweep(context.Background(), d, "demo", serving, container)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"demo-v1-1700000100", "demo-v2-1700000200", "demo-v3-1700000300"}; !slices.Equal(gone, want) {
		t.Errorf("swept %v, want %v", gone, want)
	}
	after := tree(t, d)
	var removed []string
	for _, p := range before {
		if !slices.Contains(after, p) {
			removed = append(removed, p)
		}
	}
	want := []string{"demo/demo-v1-1700000100.env", "demo/demo-v2-1700000200.env",
		"demo/files/demo-v1-1700000100/a.conf", "demo/files/demo-v3-1700000300/a.conf"}
	if !slices.Equal(removed, want) {
		t.Errorf("removed %v, want %v", removed, want)
	}
}

// A container keeps the files of the release it is named after, and those it mounts, whatever its name.
func TestSweepKeepsWhatAContainerUses(t *testing.T) {
	d := leftovers(t)
	d.ps += "\ndemo-v1-1700000100\t\nsomething\tvol,/home/u/.boks/demo/files/demo-v3-1700000300/a.conf"
	gone, err := Sweep(context.Background(), d, "demo", serving, container)
	if err != nil || !slices.Equal(gone, []string{"demo-v2-1700000200"}) {
		t.Errorf("want v2 alone swept, got %v (%v)", gone, err)
	}
}

// The serving container is found when it is the last one listed and mounts nothing: the tab after its
// name is trimmed off the end of the output.
func TestSweepFindsAServingContainerWithoutMounts(t *testing.T) {
	d := leftovers(t)
	d.ps = "other-v1-1700000100\tother.data\n" + container
	if gone, err := Sweep(context.Background(), d, "demo", serving, container); err != nil || len(gone) != 3 {
		t.Errorf("want all three swept, got %v (%v)", gone, err)
	}
}

// Whatever cannot be read says nothing about whose the files are: nothing goes.
func TestSweepRemovesNothingInDoubt(t *testing.T) {
	releases := func(d onDisk) string { return filepath.Join(d.Dir, ".boks/demo/releases") }
	for name, spoil := range map[string]func(t *testing.T, d *onDisk){
		"docker lists no container":           func(_ *testing.T, d *onDisk) { d.ps = "" },
		"the serving container is not listed": func(_ *testing.T, d *onDisk) { d.ps = "other-v1-1700000100\t" },
		"docker does not answer":              func(_ *testing.T, d *onDisk) { d.psErr = errors.New("connection reset") },
		"the serving release is not recorded": func(t *testing.T, d *onDisk) {
			if err := os.Remove(filepath.Join(releases(*d), serving+".json")); err != nil {
				t.Fatal(err)
			}
		},
		"a snapshot cannot be read": func(t *testing.T, d *onDisk) {
			p := filepath.Join(releases(*d), "demo-v4-1700000400.json")
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(p, 0o700); err != nil { // cat of a directory fails, as root too
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := leftovers(t)
			spoil(t, &d)
			before := tree(t, d)
			gone, err := Sweep(context.Background(), d, "demo", serving, container)
			if err == nil || len(gone) != 0 {
				t.Errorf("want an error and nothing swept, got %v (%v)", gone, err)
			}
			if after := tree(t, d); !slices.Equal(before, after) {
				t.Errorf("files changed:\n%s\nwas:\n%s", strings.Join(after, "\n"), strings.Join(before, "\n"))
			}
		})
	}
}
