package ci

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestGateWaitsForMemory(t *testing.T) {
	dir := t.TempDir()
	m := &Memory{Cgroup: dir, Reserve: 3, meminfo: filepath.Join(dir, "meminfo")}
	set := func(available, anon, shmem int) {
		t.Helper()
		for name, s := range map[string]string{
			"meminfo":     fmt.Sprintf("MemTotal: 99 kB\nMemAvailable: %d kB\n", available<<20),
			"memory.stat": fmt.Sprintf("anon %d\nfile 7\nshmem %d\n", anon<<30, shmem<<30),
		} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	g := &gate{slots: 20, room: func(weight, used int) bool {
		ok, err := m.room(weight, used)
		if err != nil {
			t.Error(err)
		}
		return ok
	}}
	set(10, 0, 0)
	a, b := g.enter(4, false), g.enter(4, false)
	if !a.granted || b.granted {
		t.Fatalf("a %v b %v: a has not taken its 4 GiB yet, 10 - 4 is not room for 4 and the reserve", a.granted, b.granted)
	}
	set(8, 2, 2) // a took its own, nothing else changed
	if g.look(); !b.granted {
		t.Error("8 GiB available is room for 4 and the reserve")
	}
	set(3, 6, 5) // the jobs hold more than they promised: that owes nobody anything
	c := g.enter(1, true)
	if c.granted {
		t.Error("let in with only the reserve left")
	}
	set(4, 6, 5)
	if g.look(); !c.granted {
		t.Error("did not notice the memory others gave back")
	}
}

func TestMemoryFailsLoudly(t *testing.T) {
	if _, err := (&Memory{Cgroup: t.TempDir(), meminfo: "/nonexistent"}).room(1, 0); err == nil {
		t.Error("no error without meminfo")
	}
}
