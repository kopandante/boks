package deploy

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"
)

const restarts = "docker container inspect --format {{.RestartCount}} "

// A copy that keeps crashing is given up on at once, not at the end of deploy_timeout, and the old
// copy of a stop-first app comes back (boks#40).
func TestACrashLoopEndsTheWaitWithoutRoutes(t *testing.T) {
	f := botReleases("starting")
	f.out[restarts] = "5"
	began := time.Now()
	err := Run(context.Background(), f, io.Discard, parse(t, strings.Replace(noPorts, "2s", "10s", 1)), "v3", quick())
	if err == nil || !strings.Contains(err.Error(), "bot-v3-1700000000 keeps crashing: docker has restarted it 5 times") {
		t.Fatalf("want the crash loop named, got %v", err)
	}
	if took := time.Since(began); took > 5*time.Second {
		t.Errorf("waited %s for a copy that was crashing all along", took)
	}
	if rm, back := f.callAt("docker rm -f -v bot-v3-1700000000"), f.callAt("docker start bot-v2-2"); rm < 0 || back < rm {
		t.Errorf("want the new copy removed, then the old one started: %v", f.calls)
	}
}

func TestACrashLoopEndsTheWaitForAPort(t *testing.T) {
	f := newFake()
	f.out["docker ps -a --filter name=^boks-proxy$"] = caddyUp
	f.out[probe] = "curl: (6) Could not resolve host\nboks-probe 000 6"
	f.out[restarts] = "7"
	began := time.Now()
	err := Run(context.Background(), f, io.Discard, parse(t, onePort+"deploy_timeout: 10s\n"), "v2", quick())
	if err == nil || !strings.Contains(err.Error(), "keeps crashing: docker has restarted it 7 times") {
		t.Fatalf("want the crash loop named, got %v", err)
	}
	if took := time.Since(began); took > 5*time.Second {
		t.Errorf("waited %s for a copy that was crashing all along", took)
	}
	if f.has(reloadVia) {
		t.Error("no route may move to a crashing copy")
	}
}

// A few restarts are an app that waits for something by exiting, and an answer that is no number says
// nothing: both are waited for as before, to the end of deploy_timeout.
func TestAFewRestartsAreWaitedOut(t *testing.T) {
	for _, count := range []string{"0", "4", "", "junk"} {
		f := botReleases("starting")
		f.out[restarts] = count
		err := Run(context.Background(), f, io.Discard, parse(t, strings.Replace(noPorts, "2s", "20ms", 1)), "v3", quick())
		if err == nil || !strings.Contains(err.Error(), "did not become healthy within 20ms") {
			t.Errorf("%q restarts: want the whole wait, got %v", count, err)
		}
	}
}
