package main

import (
	"fmt"
	"strings"
	"syscall"
	"testing"
	"time"
)

// boks killed outright anywhere between the stop of the old copy and the new one ready: the old copy comes back
// without anyone, never beside the new one, and after an unlock the next deploy goes as any (boks#248).
func TestAKilledBoksLeavesTheOldCopyRunning(t *testing.T) {
	for _, local := range []bool{false, true} {
		for _, step := range []string{"stop", "run", "health"} {
			t.Run(fmt.Sprintf("%s, on the server %v", step, local), func(t *testing.T) {
				t.Parallel()
				s := deployUntil(t, step, setting{health: "starting", local: local})
				s.signal(syscall.SIGKILL)
				_ = s.cmd.Wait()
				s.await("acted")
				s.until("back", func() bool { return s.has("logged") && s.boxes() == "demo-old-1 running" })
				s.until("the guard gone", func() bool { return !s.guarded() })
				if s.has("two-copies") {
					t.Error("two copies at once")
				}
				s.start(setting{args: []string{"unlock"}, local: local})
				if err := s.cmd.Wait(); err != nil {
					t.Fatalf("%v\n%s", err, s.out.String())
				}
				s.write("health", "healthy\n")
				s.start(setting{args: []string{"deploy", "v3"}, local: local})
				if err := s.cmd.Wait(); err != nil || !strings.HasPrefix(s.boxes(), "demo-v3-") || strings.Contains(s.boxes(), ",") || s.has("two-copies") {
					t.Errorf("%v: %s\n%s", err, s.boxes(), s.out.String())
				}
				s.until("the guard gone", func() bool { return !s.guarded() })
			})
		}
	}
}

// A boks that only stood still goes on when its guard has acted, right where it would start the new copy: it
// starts none.
func TestABoksThatComesBackStartsNoSecondCopy(t *testing.T) {
	s := deployUntil(t, "", setting{})
	s.hold("stop")
	s.until("stopping", func() bool { return s.has("held-stop") })
	s.hold("container")
	s.let("stop")
	s.until("asked whether it stopped", func() bool { return s.has("held-container") })
	s.signal(syscall.SIGSTOP)
	s.let("container")
	s.until("back", func() bool { return s.boxes() == "demo-old-1 running" })
	s.signal(syscall.SIGCONT)
	_ = s.cmd.Wait()
	if s.cmd.ProcessState.ExitCode() != 1 || !strings.Contains(s.out.String(), "out of touch with the server") {
		t.Errorf("exit %d\n%s", s.cmd.ProcessState.ExitCode(), s.out.String())
	}
	if s.has("two-copies") {
		t.Error("two copies at once")
	}
	s.cleanedUp()
}

// A new copy waited for longer than a guard waits for its boks: the live boks keeps it off.
func TestALiveBoksIsNotTakenForDead(t *testing.T) {
	s := deployUntil(t, "health", setting{takes: 9})
	if err := s.cmd.Wait(); err != nil || !strings.HasPrefix(s.boxes(), "demo-v2-") || s.has("logged") {
		t.Errorf("%v: %s\n%s", err, s.boxes(), s.out.String())
	}
	s.until("the guard gone", func() bool { return !s.guarded() })
	time.Sleep(time.Second)
	if !strings.HasPrefix(s.boxes(), "demo-v2-") {
		t.Error(s.boxes())
	}
}

// A start of the new copy that outlasts a killed boks by more than its guard waits: the guard lets it end, and
// only then removes that copy and starts the old one.
func TestAGuardWaitsForTheStartUnderWay(t *testing.T) {
	t.Parallel()
	s := deployUntil(t, "", setting{})
	s.hold("run")
	s.until("starting the new copy", func() bool { return s.has("held-run") })
	s.signal(syscall.SIGKILL)
	_ = s.cmd.Wait()
	time.Sleep(10 * time.Second) // GuardGone is 6
	if s.boxes() != "demo-old-1 exited" {
		t.Errorf("started beside a start under way: %s", s.boxes())
	}
	s.let("run")
	s.until("back", func() bool { return !s.guarded() && s.boxes() == "demo-old-1 running" })
	if s.has("two-copies") {
		t.Error("two copies at once")
	}
}

// A boks that stood still while its new copy became ready finds that copy gone: it does not report a deploy.
func TestABoksThatComesBackDoesNotReportARemovedCopy(t *testing.T) {
	t.Parallel()
	s := deployUntil(t, "", setting{})
	s.hold("health")
	s.until("waiting for the new copy", func() bool { return s.has("held-health") })
	s.signal(syscall.SIGSTOP)
	s.let("health")
	s.until("back", func() bool { return s.boxes() == "demo-old-1 running" })
	s.signal(syscall.SIGCONT)
	_ = s.cmd.Wait()
	if s.cmd.ProcessState.ExitCode() != 1 || !strings.Contains(s.out.String(), "out of touch with the server") {
		t.Errorf("exit %d\n%s", s.cmd.ProcessState.ExitCode(), s.out.String())
	}
	s.cleanedUp()
}

// A deploy that failed takes its guard with it, as an interrupted one does (TestASignalMidDeployCleansUp).
func TestAFailedDeployLeavesNoGuard(t *testing.T) {
	t.Parallel()
	s := deployUntil(t, "", setting{health: "unhealthy"})
	_ = s.cmd.Wait()
	if s.cmd.ProcessState.ExitCode() != 1 || !strings.Contains(s.boxes(), "demo-old-1") {
		t.Errorf("exit %d\n%s", s.cmd.ProcessState.ExitCode(), s.out.String())
	}
	s.cleanedUp()
}

// The guard of a killed run finds the app deployed since: it starts nothing, and the server's log does not say
// that it did.
func TestAGuardThatStartsNothingSaysNothing(t *testing.T) {
	t.Parallel()
	s := deployUntil(t, "health", setting{health: "starting"})
	s.signal(syscall.SIGKILL)
	_ = s.cmd.Wait()
	s.await("acted")
	s.start(setting{args: []string{"unlock"}})
	if err := s.cmd.Wait(); err != nil {
		t.Fatalf("%v\n%s", err, s.out.String())
	}
	s.write("health", "healthy\n")
	s.start(setting{args: []string{"deploy", "v3"}})
	if err := s.cmd.Wait(); err != nil {
		t.Fatalf("%v\n%s", err, s.out.String())
	}
	s.until("the guard gone", func() bool { return !s.guarded() })
	time.Sleep(time.Second)
	if !strings.HasPrefix(s.boxes(), "demo-v3-") || strings.Contains(s.boxes(), ",") || s.has("logged") {
		t.Errorf("logged %v: %s\n%s", s.has("logged"), s.boxes(), s.out.String())
	}
}
