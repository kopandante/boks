package deploy

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

// Another run puts its copy up while this one pulls, and cannot record it: the record of what serves is as it
// was, and the copy is not this run's to replace (boks#243).
func TestACopyAnotherRunCouldNotRecordIsNotReplaced(t *testing.T) {
	for _, yaml := range []string{onePort, strings.ReplaceAll(noPorts, "bot", "demo")} {
		routed := yaml == onePort
		s := newSim(t, "demo", routed)
		s.single = !routed
		_, s.signal = context.WithCancelCause(context.Background())
		cfg := parse(t, yaml)
		var other error
		s.onRun = func(cmd string) {
			if !strings.HasPrefix(cmd, "docker pull") {
				return
			}
			s.onRun = nil
			s.pipeFail = func(path, _ string) error {
				if strings.HasSuffix(path, "/current") {
					return errors.New("no space left on device")
				}
				return nil
			}
			other = Run(context.Background(), s, io.Discard, cfg, "v2", quick())
			s.pipeFail = nil
		}
		err := Run(context.Background(), s, io.Discard, cfg, "v3", quick())
		if other == nil || !strings.Contains(other.Error(), "could not record it") {
			t.Fatalf("routed %v: the other run: %v", routed, other)
		}
		theirs := ContainerName("demo", "v2", quick().Now())
		if err == nil || !strings.Contains(err.Error(), theirs) || !strings.Contains(err.Error(), "nothing of the app was changed") {
			t.Errorf("routed %v: want a refusal that names %s, got %v", routed, theirs, err)
		}
		if up := s.runningCopies(); !slices.Contains(up, theirs) || s.boxes[ContainerName("demo", "v3", quick().Now())] != nil {
			t.Errorf("routed %v: running %v", routed, up)
		}
		if len(s.locks) > 0 {
			t.Errorf("locks left: %v", s.locks)
		}
		// Run again, it starts over that copy, and replaces it.
		if err := Run(context.Background(), s, io.Discard, cfg, "v3", quick()); err != nil {
			t.Errorf("routed %v: the run made again: %v", routed, err)
		}
	}
}

// The cleanup of a cut run, which goes on during the pull, removes that run's copy and starts the old one
// again: neither is another deploy. Nor is a copy that does not run, left by a run that failed.
func TestACleanupDuringThePullIsNotAnotherDeploy(t *testing.T) {
	s := newSim(t, "demo", false)
	s.single = true
	_, s.signal = context.WithCancelCause(context.Background())
	const cut = "demo-v2-1600000000"
	left := *s.boxes[oldCopy]
	s.boxes[cut], s.boxes[oldCopy].running, s.boxes[oldCopy].addr = &left, false, 0
	s.onRun = func(cmd string) {
		if strings.HasPrefix(cmd, "docker pull") {
			delete(s.boxes, cut)
			s.boxes["demo-v2-1650000000"] = &simBox{app: "demo", ports: "[]", replace: "stop-first"}
			old := s.boxes[oldCopy]
			old.running, old.addr = true, old.born
		}
	}
	if err := Run(context.Background(), s, io.Discard, parse(t, strings.ReplaceAll(noPorts, "bot", "demo")), "v3", quick()); err != nil {
		t.Error(err)
	}
}
