package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// locks are the app's lock and who has the admission lock, as they are on the server.
func (s *signalled) locks() string {
	app := "free"
	if st, err := os.Lstat(filepath.Join(s.dir, "tmp/boks-demo.lock")); err == nil {
		app = "held since " + st.ModTime().String()
	}
	admission, _ := os.Readlink(filepath.Join(s.dir, "tmp/boks.admit.lock"))
	return app + ", " + admission
}

// other runs another boks against the same server, and the caller waits for it; s stays the first.
func (s *signalled) other(c setting) *signalled {
	o := &signalled{t: s.t, dir: s.dir}
	o.start(c)
	return o
}

// A stop-first deploy that is alive keeps both its locks for as long as it lasts: while a step of it takes long, and
// while its process stands still for longer than its guard waits, with the guard acting. Another deploy of the app is
// refused, and takes nothing away (boks#255).
func TestALiveDeployKeepsItsLocks(t *testing.T) {
	for _, paused := range []bool{false, true} {
		name := "a long step"
		if paused {
			name = "a paused process"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := deployUntil(t, "", setting{})
			s.hold("health")
			s.until("waiting for the new copy", func() bool { return s.has("held-health") })
			held := s.locks()
			if strings.Contains(held, "free") || !strings.Contains(held, ", demo.") {
				t.Fatalf("locks: %s", held)
			}
			if paused {
				s.signal(syscall.SIGSTOP)
				s.until("back", func() bool { return s.boxes() == "demo-old-1 running" && !s.guarded() })
			} else {
				time.Sleep(8 * time.Second) // GuardGone is 6
			}
			o := s.other(setting{args: []string{"deploy", "v3"}})
			if o.cmd.Wait() == nil || !strings.Contains(o.out.String(), "seems to be in progress") {
				t.Errorf("another deploy was let in:\n%s", o.out.String())
			}
			if now := s.locks(); now != held {
				t.Errorf("the locks were %q, now %q", held, now)
			}
			s.let("health")
			if paused {
				s.signal(syscall.SIGCONT)
			}
			err := s.cmd.Wait()
			if paused {
				s.cleanedUp()
			} else if err != nil || !strings.HasPrefix(s.boxes(), "demo-v2-") || s.has("tmp/boks-demo.lock") || s.has("tmp/boks.admit.lock") {
				t.Errorf("%v: %s, locks %s\n%s", err, s.boxes(), s.locks(), s.out.String())
			}
			if s.has("two-copies") {
				t.Error("two copies at once")
			}
		})
	}
}

// A deploy whose image takes long has no lock yet (boks#243), and the one that got in meanwhile has both. The late one
// is refused, and its end leaves the locks of the other alone.
func TestALongPullTakesNoLockFromALiveDeploy(t *testing.T) {
	t.Parallel()
	s := deployUntil(t, "", setting{})
	s.hold("pull")
	s.until("pulling", func() bool { return s.has("held-pull") })
	s.hold("health")
	o := s.other(setting{args: []string{"deploy", "v3"}})
	s.until("the other waiting for its copy", func() bool { return s.has("held-health") })
	held := s.locks()
	s.let("pull")
	if s.cmd.Wait() == nil || !strings.Contains(s.out.String(), "seems to be in progress") {
		t.Errorf("the late deploy was let in:\n%s", s.out.String())
	}
	if now := s.locks(); now != held || !strings.Contains(held, ", demo.") {
		t.Errorf("the locks were %q, now %q", held, now)
	}
	s.let("health")
	if err := o.cmd.Wait(); err != nil || !strings.HasPrefix(s.boxes(), "demo-v3-") || strings.Contains(s.boxes(), ",") || s.has("two-copies") {
		t.Errorf("%v: %s\n%s", err, s.boxes(), o.out.String())
	}
}

// A person cleared the locks of a live deploy, and the next one took them and is at work. The first one, going on,
// changes nothing of the app and leaves the locks to the one that has them now (boks#255).
func TestADeployWhoseLocksWereClearedLeavesTheNextOneAlone(t *testing.T) {
	t.Parallel()
	s := deployUntil(t, "", setting{})
	s.hold("pull")
	s.until("pulling", func() bool { return s.has("held-pull") })
	s.hold("ps") // the next one is the look at what runs, under both locks
	s.let("pull")
	s.until("looking at what runs", func() bool { return s.has("held-ps") })
	if locks := s.locks(); strings.Contains(locks, "free") || !strings.Contains(locks, ", demo.") {
		t.Fatalf("locks: %s", locks)
	}
	if u := s.other(setting{args: []string{"unlock"}}); u.cmd.Wait() != nil {
		t.Fatal(u.out.String())
	}
	s.hold("health")
	o := s.other(setting{args: []string{"deploy", "v3"}})
	s.until("the next one waiting for its copy", func() bool { return s.has("held-health") })
	held := s.locks()
	s.let("ps")
	if s.cmd.Wait() == nil || !strings.Contains(s.out.String(), "nothing of the app was changed") {
		t.Errorf("the first deploy went on:\n%s", s.out.String())
	}
	if now := s.locks(); now != held || !strings.Contains(held, ", demo.") {
		t.Errorf("the locks were %q, now %q", held, now)
	}
	s.let("health")
	if err := o.cmd.Wait(); err != nil || !strings.HasPrefix(s.boxes(), "demo-v3-") || strings.Contains(s.boxes(), ",") || s.has("two-copies") {
		t.Errorf("%v: %s\n%s", err, s.boxes(), o.out.String())
	}
}

// The same, cleared while the first deploy waited for the admission lock of a neighbour, which the unlock leaves in
// place: that deploy gets the admission and has no lock of its app (the review of boks#256).
func TestADeployUnlockedWhileItWaitsLeavesTheNextOneAlone(t *testing.T) {
	for _, next := range []bool{false, true} {
		t.Run(map[bool]string{false: "no next one", true: "the next one waits too"}[next], func(t *testing.T) {
			t.Parallel()
			s := deployUntil(t, "", setting{})
			s.hold("pull")
			s.until("pulling", func() bool { return s.has("held-pull") })
			neighbour := filepath.Join(s.dir, "tmp/boks.admit.lock")
			if err := os.Symlink("shop.1.600", neighbour); err != nil {
				t.Fatal(err)
			}
			s.let("pull")
			s.until("waiting for the neighbour", func() bool { return s.has("tmp/boks-demo.lock") })
			time.Sleep(time.Second)
			if u := s.other(setting{args: []string{"unlock"}}); u.cmd.Wait() != nil {
				t.Fatal(u.out.String())
			}
			var o *signalled
			if next {
				o = s.other(setting{args: []string{"deploy", "v3"}})
				s.until("the next one waiting", func() bool { return s.has("tmp/boks-demo.lock") })
			}
			if err := os.Remove(neighbour); err != nil {
				t.Fatal(err)
			}
			if s.cmd.Wait() == nil || !strings.Contains(s.out.String(), "nothing of the app was changed") {
				t.Errorf("the first deploy went on:\n%s", s.out.String())
			}
			want := "demo-old-1"
			if next {
				want = "demo-v3-"
				if err := o.cmd.Wait(); err != nil {
					t.Errorf("the next one: %v\n%s", err, o.out.String())
				}
			}
			if !strings.HasPrefix(s.boxes(), want) || strings.Contains(s.boxes(), ",") || s.has("two-copies") || s.has("tmp/boks-demo.lock") || s.has("tmp/boks.admit.lock") {
				t.Errorf("%s, locks %s", s.boxes(), s.locks())
			}
		})
	}
}
