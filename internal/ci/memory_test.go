package ci

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

func TestNextJobKeepsTheReserve(t *testing.T) {
	file := filepath.Join(t.TempDir(), "meminfo")
	free := func(gib int) {
		t.Helper()
		if err := os.WriteFile(file, fmt.Appendf(nil, "MemTotal: 99 kB\nMemAvailable: %d kB\n", gib<<20), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	synctest.Test(t, func(t *testing.T) {
		m := &Memory{Reserve: 3, meminfo: file}
		g := &gate{room: func(weight, fresh int) bool {
			ok, err := m.room(weight, fresh)
			if err != nil {
				t.Error(err)
			}
			return ok
		}}
		free(12)
		a, b := g.enter(5, false, time.Now()), g.enter(5, false, time.Now())
		if !a.granted || b.granted {
			t.Fatalf("a %v b %v: a is about to take 5, 12 is not room for 5 more and the reserve", a.granted, b.granted)
		}
		free(11) // a turned out light
		time.Sleep(settles)
		if g.look(); !b.granted {
			t.Error("a settled at 1 GiB and still keeps b waiting for 5")
		}
		time.Sleep(settles)
		free(7) // the neighbours took the rest
		c := g.enter(5, true, time.Now())
		if c.granted {
			t.Error("let in at the expense of the reserve")
		}
		free(8)
		if g.look(); !c.granted {
			t.Error("did not notice the memory others gave back")
		}
		d := g.enter(5, false, time.Now())
		if g.leave(c); !d.granted {
			t.Error("one that left still counts as fresh")
		}
	})
}

func TestJobCountsFromItsStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &gate{room: func(_, fresh int) bool { return fresh < 5 }}
		runner := g.enter(5, false, time.Now())
		time.Sleep(settles)
		if n := g.unsettled(); n != 0 {
			t.Fatalf("%d after it settled", n)
		}
		g.weigh(runner, 5)
		if next := g.enter(1, false, time.Now()); next.granted {
			t.Error("the job of a runner that waited long has taken nothing yet, and does not count")
		}
	})
}

func TestMemoryRefusesARoleThatNeverFits(t *testing.T) {
	file := filepath.Join(t.TempDir(), "meminfo")
	if err := os.WriteFile(file, fmt.Appendf(nil, "MemTotal: %d kB\n", 24<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &Memory{Reserve: 3, meminfo: file}
	if err := m.fits(map[string]Role{"r": {Weight: 21}}); err != nil {
		t.Error(err)
	}
	if m.fits(map[string]Role{"r": {Weight: 22}}) == nil {
		t.Error("22 and the reserve of 3 pass on 24 GiB")
	}
}

func TestMemoryFailsLoudly(t *testing.T) {
	if _, err := (&Memory{meminfo: "/nonexistent"}).room(1, 0); err == nil {
		t.Error("no error without meminfo")
	}
}
