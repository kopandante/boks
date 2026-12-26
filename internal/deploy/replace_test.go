package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kopandante/boks/internal/config"
	"github.com/kopandante/boks/internal/release"
)

var (
	webPort     = config.Port{Name: "web", Port: 3000, Host: "demo.example.com", HealthPath: "/up"}
	actionsPort = config.Port{Name: "actions", Port: 3001, Host: "actions.example.com", HealthPort: 3000}
)

const (
	memInfo = "cat /proc/meminfo"
	psIDs   = "docker ps -q --no-trunc"
	// limits is the whole format the check asks for: a fake answering four columns to a format that
	// asks for three would hide a reservation the real docker never printed.
	limits   = "docker container inspect --format {{.Id}}\t{{.Name}}\t{{.HostConfig.Memory}}\t{{.HostConfig.MemoryReservation}}"
	memStats = "docker stats --no-stream"
	newCopy  = "demo-v2-1700000000"
)

// meminfo is /proc/meminfo with MemAvailable at mib.
func meminfo(mib int) string {
	return "MemTotal:        2000000 kB\nMemFree:          100000 kB\nMemAvailable:   " + itoa(mib*1024) + " kB\n"
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

// server sets the containers running on it: name → limit and use, in MiB (limit 0 for none).
func (f *fake) server(availMiB int, running map[string][2]int) {
	reserved := map[string][3]int{}
	for name, m := range running {
		reserved[name] = [3]int{m[0], m[1], 0}
	}
	f.reserved(availMiB, reserved)
}

// reserved sets the containers running on it: name → limit, use and reservation, in MiB (0 for none).
func (f *fake) reserved(availMiB int, running map[string][3]int) {
	f.out[memInfo] = meminfo(availMiB)
	var ids, lims, stats []string
	for name, m := range running {
		id := "id-" + name
		ids = append(ids, id)
		lims = append(lims, id+"\t/"+name+"\t"+itoa(m[0]<<20)+"\t"+itoa(m[2]<<20))
		stats = append(stats, id+"\t"+itoa(m[1])+"MiB / "+itoa(max(m[0], 2000))+"MiB")
	}
	f.out[psIDs] = strings.Join(ids, "\n")
	f.out[limits] = strings.Join(lims, "\n")
	f.out[memStats] = strings.Join(stats, "\n")
}

// stopFirstFake is a routed app on stop-first whose one copy, demo-v1-1, is running.
func stopFirstFake(t *testing.T) *fake {
	f := routedFake(t)
	f.out["docker ps -a --filter label=boks.app=demo"] = "demo-v1-1\t" + ports(t, webPort) + "\n"
	f.out["docker ps --filter label=boks.app=demo"] = "demo-v1-1\n"
	return f
}

const stopFirst = onePort + "replace: stop-first\n"

// The limit reaches `docker run`, and the snapshot records it with the replace mode, so a rollback
// can put the release back as it ran.
func TestDeployRunsAndRecordsTheLimit(t *testing.T) {
	f := routedFake(t)
	f.server(1500, nil)
	if err := Run(context.Background(), f, io.Discard, parse(t, onePort+"memory: 512m\n"), "v2", fixed); err != nil {
		t.Fatal(err)
	}
	run := f.calls[f.callAt("docker run")]
	if !strings.Contains(run, " --memory 512m ") {
		t.Errorf("the limit must reach docker run: %s", run)
	}
	var snap release.Snapshot
	if err := json.Unmarshal([]byte(f.uploads[".boks/demo/releases/"+newCopy+".json"]), &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Memory != "512m" || snap.Replace != "overlap" {
		t.Errorf("snapshot must keep the limit and the mode: %+v", snap)
	}

	bot := routelessFake("healthy")
	if err := Run(context.Background(), bot, io.Discard, parse(t, noPorts), "v2", quick()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(bot.calls[bot.callAt("docker run")], "--memory") || bot.has(memInfo) {
		t.Errorf("no limit, no flag and no check: %v", bot.calls)
	}
	if !strings.Contains(bot.uploads[".boks/bot/releases/bot-v2-1700000000.json"], `"replace": "stop-first"`) {
		t.Errorf("an app without routes records the mode it was replaced with: %s", bot.uploads[".boks/bot/releases/bot-v2-1700000000.json"])
	}
}

// In overlap the old copy keeps running beside the new one, and what it may still grow into up to
// its limit is not free: 700 available − (512−300) it may grow − 256 reserve leaves 232 for 512.
// The refusal comes before anything changes, the journal included, and gives the lock back.
func TestOverlapMustFitBesideTheOldCopy(t *testing.T) {
	f := routedFake(t)
	f.server(700, map[string][2]int{"demo-v1-1": {512, 300}})
	err := Run(context.Background(), f, io.Discard, parse(t, onePort+"memory: 512m\n"), "v2", fixed)
	if err == nil || !strings.Contains(err.Error(), "preliminary memory check") || !strings.Contains(err.Error(), "not a guarantee against OOM") {
		t.Fatalf("want a preliminary-check refusal, got %v", err)
	}
	if !strings.Contains(err.Error(), "232MiB is free") {
		t.Errorf("the refusal must give the arithmetic: %v", err)
	}
	if f.has("docker run") || f.has("docker stop") || f.has(reloadVia) || f.appended() {
		t.Errorf("nothing may change before the check: %v / %v", f.calls, f.appends)
	}
	if !f.has(admitGive("demo")) {
		t.Errorf("a refused deploy gives the admission back: %v", f.calls)
	}
}

// Stop-first counts the stop of the old copy: what it uses comes back, and its growth no longer
// matters — the same server that refuses the overlap admits it (700 + 300 − 256 = 744). Once the old
// copy is down the server is measured again, and that second answer is the one that lets it start.
func TestStopFirstCountsTheStopOfTheOldCopy(t *testing.T) {
	f := stopFirstFake(t)
	f.server(700, map[string][2]int{"demo-v1-1": {512, 300}})
	f.onRun = func(cmd string) {
		if cmd == "docker stop demo-v1-1" {
			f.server(1000, nil)
		}
	}
	if err := Run(context.Background(), f, io.Discard, parse(t, stopFirst+"memory: 512m\n"), "v2", fixed); err != nil {
		t.Fatal(err)
	}
	checks := 0
	for _, c := range f.calls {
		if c == memInfo {
			checks++
		}
	}
	if checks != 2 || f.callAt(memInfo) > f.callAt("docker stop demo-v1-1") || f.at("docker run") < f.callAt("docker stop demo-v1-1") {
		t.Errorf("want a check before the stop and one after it, both before the start: %v", f.calls)
	}
}

// The second measurement is a fact the estimate was not: if the stopped copy gave back less than it
// seemed to use, the new copy does not start and the old one comes back.
func TestStopFirstRefusesWhenTheStopFreedTooLittle(t *testing.T) {
	f := stopFirstFake(t)
	f.server(700, map[string][2]int{"demo-v1-1": {512, 300}})
	f.onRun = func(cmd string) {
		if cmd == "docker stop demo-v1-1" {
			f.server(710, nil)
		}
	}
	err := Run(context.Background(), f, io.Discard, parse(t, stopFirst+"memory: 512m\n"), "v2", fixed)
	if err == nil || !strings.Contains(err.Error(), "preliminary memory check") || !strings.Contains(err.Error(), "measured after the old copies stopped") {
		t.Fatalf("want a refusal after the stop that says so, got %v", err)
	}
	if f.has("docker run") {
		t.Errorf("the new copy must not start: %v", f.calls)
	}
	if !f.has("docker start demo-v1-1") || !strings.Contains(f.appends[journal], `"result":"failed"`) {
		t.Errorf("the old copy comes back and the operation is closed as failed: %v / %q", f.calls, f.appends[journal])
	}
}

// A container admitted a moment ago has not taken its memory yet; MemAvailable alone would hand that
// memory to the next deploy. Its whole limit is counted until it uses it.
func TestTheCheckCountsWhatAdmittedContainersMayStillTake(t *testing.T) {
	f := routedFake(t)
	f.server(1100, map[string][2]int{"other-v1-1": {512, 0}, "unlimited-v1-1": {0, 100}})
	err := Run(context.Background(), f, io.Discard, parse(t, onePort+"memory: 512m\n"), "v2", fixed)
	if err == nil || !strings.Contains(err.Error(), "332MiB is free") {
		t.Fatalf("1100 − 512 promised − 256 reserve leaves 332, got %v", err)
	}
	f = routedFake(t)
	f.server(1100, map[string][2]int{"other-v1-1": {512, 512}})
	if err := Run(context.Background(), f, io.Discard, parse(t, onePort+"memory: 512m\n"), "v2", fixed); err != nil {
		t.Errorf("a container at its limit promises nothing more: %v", err)
	}
}

// The reservation reaches `docker run` beside the limit, and the snapshot records both.
func TestDeployRunsAndRecordsTheReservation(t *testing.T) {
	f := routedFake(t)
	f.server(1500, nil)
	if err := Run(context.Background(), f, io.Discard, parse(t, onePort+"memory: 1g\nmemory_reservation: 128m\n"), "v2", fixed); err != nil {
		t.Fatal(err)
	}
	run := f.calls[f.callAt("docker run")]
	if !strings.Contains(run, " --memory 1g ") || !strings.Contains(run, " --memory-reservation 128m ") {
		t.Errorf("the limit and the reservation must reach docker run: %s", run)
	}
	var snap release.Snapshot
	if err := json.Unmarshal([]byte(f.uploads[".boks/demo/releases/"+newCopy+".json"]), &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Memory != "1g" || snap.MemoryReservation != "128m" {
		t.Errorf("snapshot must keep the limit and the reservation: %+v", snap)
	}
}

// The CPU cap and the pids limit reach `docker run`, and the snapshot records them as the config
// wrote them. Without either key the copy has no CPU cap and the default pids limit; -1 lifts it.
func TestDeployRunsAndRecordsTheLimits(t *testing.T) {
	f := routedFake(t)
	f.out[ncpu] = "2"
	if err := Run(context.Background(), f, io.Discard, parse(t, onePort+"cpus: 1.5\npids_limit: 2048\n"), "v2", fixed); err != nil {
		t.Fatal(err)
	}
	run := f.calls[f.callAt("docker run")]
	if !strings.Contains(run, " --cpus 1.5 ") || !strings.Contains(run, " --pids-limit 2048 ") {
		t.Errorf("the limits must reach docker run: %s", run)
	}
	var snap release.Snapshot
	if err := json.Unmarshal([]byte(f.uploads[".boks/demo/releases/"+newCopy+".json"]), &snap); err != nil {
		t.Fatal(err)
	}
	if snap.CPUs != "1.5" || snap.PidsLimit == nil || *snap.PidsLimit != 2048 {
		t.Errorf("snapshot must keep the limits: %+v", snap)
	}

	for in, want := range map[string]string{"": " --pids-limit 512 ", "pids_limit: -1\n": " --pids-limit -1 "} {
		g := routedFake(t)
		if err := Run(context.Background(), g, io.Discard, parse(t, onePort+in), "v2", fixed); err != nil {
			t.Fatal(err)
		}
		if run := g.calls[g.callAt("docker run")]; !strings.Contains(run, want) || strings.Contains(run, "--cpus") {
			t.Errorf("%q: want%sand no CPU cap: %s", in, want, run)
		}
	}
}

const ncpu = "docker info --format {{.NCPU}}"

// A CPU cap above the server's CPUs is refused before anything changes: docker would refuse it only
// at `docker run`, after a stop-first deploy stopped the running copy.
func TestDeployRefusesMoreCPUsThanTheServerHas(t *testing.T) {
	f := stopFirstFake(t)
	f.out[ncpu] = "2"
	err := Run(context.Background(), f, io.Discard, parse(t, stopFirst+"cpus: 2.5\n"), "v2", fixed)
	if err == nil || !strings.Contains(err.Error(), "cpus: 2.5 is more than the 2 CPUs of this server") {
		t.Fatalf("want the refusal, got %v", err)
	}
	if f.callAt("docker stop") >= 0 || f.callAt("docker run") >= 0 || f.callAt("docker pull") >= 0 || f.callAt("ln -sn") >= 0 {
		t.Errorf("nothing may change, the pull and the admission included: %v", f.calls)
	}
	g := stopFirstFake(t)
	g.out[ncpu] = "2"
	if err := Run(context.Background(), g, io.Discard, parse(t, stopFirst+"cpus: 2\n"), "v2", fixed); err != nil {
		t.Errorf("every CPU of the server is a valid cap: %v", err)
	}
}

// Limits set at each app's spike add up to the whole server long before it is full. With
// reservations the same server admits the deploy: 1500 − (256−200) − (256−100) − 256 reserve leaves
// 1032 for a copy that reserves 512 under a 2g limit. Counted by their limits, the same containers
// leave nothing: (1024−200) + (1024−100) is already more than MemAvailable.
func TestReservationsAdmitWhereLimitsWouldNot(t *testing.T) {
	const reserving = onePort + "memory: 2g\nmemory_reservation: 512m\n"
	f := routedFake(t)
	f.reserved(1500, map[string][3]int{"a-v1-1": {1024, 200, 256}, "b-v1-1": {1024, 100, 256}})
	var log strings.Builder
	if err := Run(context.Background(), f, &log, parse(t, reserving), "v2", fixed); err != nil {
		t.Fatalf("reservations leave room: %v", err)
	}
	if !strings.Contains(log.String(), "512m (its memory_reservation) of 1032MiB free") ||
		!strings.Contains(log.String(), "212MiB up to their reservations") {
		t.Errorf("the check must say it counted reservations: %q", log.String())
	}

	// The same containers without reservations: their limits leave nothing, reservation or not.
	g := routedFake(t)
	g.server(1500, map[string][2]int{"a-v1-1": {1024, 200}, "b-v1-1": {1024, 100}})
	err := Run(context.Background(), g, io.Discard, parse(t, reserving), "v2", fixed)
	if err == nil || !strings.Contains(err.Error(), "needs 512m (its memory_reservation) but 0MiB is free") ||
		!strings.Contains(err.Error(), "lower `memory_reservation` only if the app really uses less") {
		t.Fatalf("limits without reservations still count whole: %v", err)
	}
	if g.has("docker run") {
		t.Errorf("nothing may start: %v", g.calls)
	}

	// Without a reservation of its own, the new copy needs its whole limit: 2048 > 1032.
	h := routedFake(t)
	h.reserved(1500, map[string][3]int{"a-v1-1": {1024, 200, 256}, "b-v1-1": {1024, 100, 256}})
	err = Run(context.Background(), h, io.Discard, parse(t, onePort+"memory: 2g\n"), "v2", fixed)
	if err == nil || !strings.Contains(err.Error(), "needs 2g but 1032MiB is free") || !strings.Contains(err.Error(), "lower `memory`,") {
		t.Fatalf("the new copy without a reservation needs its limit: %v", err)
	}
}

// A container with a reservation grows into it, one without into its limit, and one past its
// reservation promises nothing more: 1500 − (256−200) − (1024−100) − 0 − 256 leaves 264.
func TestReservedAndUnreservedContainersMix(t *testing.T) {
	running := map[string][3]int{"a-v1-1": {1024, 200, 256}, "b-v1-1": {1024, 100, 0}, "c-v1-1": {1024, 400, 256}}
	f := routedFake(t)
	f.reserved(1500, running)
	err := Run(context.Background(), f, io.Discard, parse(t, onePort+"memory: 1g\nmemory_reservation: 300m\n"), "v2", fixed)
	if err == nil || !strings.Contains(err.Error(), "264MiB is free") ||
		!strings.Contains(err.Error(), "924MiB other containers may still grow into up to their limits − 56MiB up to their reservations") {
		t.Fatalf("want 264 free with both terms named, got %v", err)
	}
	g := routedFake(t)
	g.reserved(1500, running)
	if err := Run(context.Background(), g, io.Discard, parse(t, onePort+"memory: 1g\nmemory_reservation: 264m\n"), "v2", fixed); err != nil {
		t.Errorf("264m fits in 264MiB: %v", err)
	}
}

// Stop-first gives back what the stopped copy uses whatever it reserved, and its reservation no
// longer counts: 700 + 300 − 256 = 744 for a copy reserving 600 under 1g.
func TestStopFirstIgnoresTheReservationOfTheStoppedCopy(t *testing.T) {
	f := stopFirstFake(t)
	f.reserved(700, map[string][3]int{"demo-v1-1": {1024, 300, 900}})
	f.onRun = func(cmd string) {
		if cmd == "docker stop demo-v1-1" {
			f.server(1000, nil)
		}
	}
	if err := Run(context.Background(), f, io.Discard, parse(t, stopFirst+"memory: 1g\nmemory_reservation: 600m\n"), "v2", fixed); err != nil {
		t.Fatal(err)
	}
}

// An inspect answer whose reservation is not a number is unreadable, not a container that reserves nothing.
func TestTheCheckRefusesAnUnreadableReservation(t *testing.T) {
	f := routedFake(t)
	f.reserved(4000, map[string][3]int{"other-v1-1": {512, 10, 128}})
	f.out[limits] = "id-other-v1-1\t/other-v1-1\t536870912\tlots"
	err := Run(context.Background(), f, io.Discard, parse(t, onePort+"memory: 512m\n"), "v2", fixed)
	if err == nil || !strings.Contains(err.Error(), "unreadable container reservation") {
		t.Fatalf("want a refusal, got %v", err)
	}
}

// A check that cannot read the server cannot tell, and refuses rather than start on a guess.
func TestTheCheckRefusesWhatItCannotRead(t *testing.T) {
	for name, broke := range map[string]func(*fake){
		"meminfo":   func(f *fake) { f.fail[memInfo] = errors.New("boom") },
		"no line":   func(f *fake) { f.out[memInfo] = "MemTotal: 1 kB\n" },
		"limits":    func(f *fake) { f.fail[limits] = errors.New("boom") },
		"stats":     func(f *fake) { f.fail[memStats] = errors.New("boom") },
		"bad stats": func(f *fake) { f.out[memStats] = "id-other-v1-1\tlots / --" },
	} {
		f := routedFake(t)
		f.server(4000, map[string][2]int{"other-v1-1": {512, 10}})
		broke(f)
		err := Run(context.Background(), f, io.Discard, parse(t, onePort+"memory: 512m\n"), "v2", fixed)
		if err == nil || !strings.Contains(err.Error(), "preliminary memory check") {
			t.Errorf("%s: want a refusal, got %v", name, err)
		}
		if f.has("docker run") {
			t.Errorf("%s: nothing may start: %v", name, f.calls)
		}
	}
}

// Admission is serialized server-wide: a deploy of another app holding the lock is waited for, and
// one that never lets go is named, not overruled.
func TestAdmissionWaitsForAnotherApp(t *testing.T) {
	f := routedFake(t)
	f.fail["ln -sn"] = errors.New("File exists")
	f.out["sh -c readlink /tmp/boks.admit.lock"] = "convex.1699999999000000000"
	o := fixed
	o.Poll, o.AdmitWait = time.Millisecond, 5*time.Millisecond
	var log strings.Builder
	err := Run(context.Background(), f, &log, parse(t, onePort), "v2", o)
	if err == nil || !strings.Contains(err.Error(), "deploy of convex has held the admission lock") {
		t.Fatalf("want a refusal naming the owner, got %v", err)
	}
	if !strings.Contains(log.String(), "waiting for the deploy of convex") {
		t.Errorf("the wait must be visible: %q", log.String())
	}
	if f.has("docker run") || f.appended() || f.has("sh -c [ \"$(readlink") {
		t.Errorf("nothing changes, and a lock that is not ours is not removed: %v", f.calls)
	}

	tries := 0
	g := routedFake(t)
	g.out["sh -c readlink /tmp/boks.admit.lock"] = "convex.1699999999000000000"
	g.onRun = func(cmd string) {
		if strings.HasPrefix(cmd, "ln -sn") {
			if tries++; tries < 3 {
				g.fail["ln -sn"] = errors.New("File exists")
			} else {
				delete(g.fail, "ln -sn")
			}
		}
	}
	// A wait long enough not to run out on a loaded machine: the lock is let go of on the third try.
	o.AdmitWait = time.Minute
	if err := Run(context.Background(), g, io.Discard, parse(t, onePort), "v2", o); err != nil {
		t.Fatalf("a lock let go of is taken: %v", err)
	}
	// The container's admission waits out the three tries; the switch's is then taken at once.
	if tries != 4 || g.at("ln -sn") > g.at("docker run") {
		t.Errorf("want the run to start after the third try: %d %v", tries, g.calls)
	}
}

// `boks unlock` clears a stale admission lock this app left, or a proxy boot outside any deploy did
// (`boks proxy boot`, `boks cert`), and no other.
func TestUnlockClearsTheAdmissionLockOfThisApp(t *testing.T) {
	f := newFake()
	f.fail["rmdir"] = errors.New("No such file or directory")
	f.out["sh -c case"] = "freed"
	f.out["sh -c if [ -f /tmp/boks-demo.lock ]"] = "absent"
	if err := Unlock(context.Background(), f, "demo"); err != nil {
		t.Errorf("a freed admission lock is an unlock: %v", err)
	}
	if !strings.Contains(f.calls[0], " demo.*|_guard.demo.*|_proxy.*) rm -f /tmp/boks.admit.lock") {
		t.Errorf("only this app's admission lock is removed: %v", f.calls)
	}
	g := newFake()
	g.fail["rmdir"] = errors.New("No such file or directory")
	if err := Unlock(context.Background(), g, "demo"); err == nil {
		t.Error("nothing to unlock is still an error")
	}
}

// Stop-first asks the proxy whether it would take the new routes before it stops anything: a
// certificate file another run left broken makes every reload fail, and after the stop the app would
// be left with no copy running.
func TestStopFirstAsksTheProxyBeforeTheStop(t *testing.T) {
	f := stopFirstFake(t)
	if err := Run(context.Background(), f, io.Discard, parse(t, stopFirst), "v2", fixed); err != nil {
		t.Fatal(err)
	}
	if asked, stop := f.callAt("docker exec boks-proxy caddy validate"), f.callAt("docker stop demo-v1-1"); asked < 0 || stop < asked {
		t.Errorf("want the proxy asked before the stop: %v", f.calls)
	}
	g := stopFirstFake(t)
	g.fail["docker exec boks-proxy caddy validate"] = errors.New("loading config: tls: private key does not match public key")
	err := Run(context.Background(), g, io.Discard, parse(t, stopFirst), "v2", fixed)
	if err == nil || !strings.Contains(err.Error(), "would refuse") || g.has("docker stop") || g.has("docker run") || journalOpen(g, journal) {
		t.Errorf("want a refusal with nothing stopped or started: %v %v", err, g.calls)
	}
}

// Stop-first with routes: the old copy is stopped and confirmed down before the new one starts, the
// journal is open before the stop, and the routes move only once the proxy's health check of the new
// copy passed. Admission lasts until the routes have moved.
func TestStopFirstStopsTheOldCopyBeforeTheNewOneStarts(t *testing.T) {
	f := stopFirstFake(t)
	if err := Run(context.Background(), f, io.Discard, parse(t, stopFirst), "v2", fixed); err != nil {
		t.Fatal(err)
	}
	opened := f.writeAt(journal, `"action":"deploy"`)
	stop, confirmed := f.callAt("docker stop demo-v1-1"), f.callAt(isRunningQuery+"demo-v1-1")
	run, probed := f.callAt("docker run"), f.callAt(probe+"http://"+newCopy+":3000/up")
	route, given := f.callAt(reloadVia), f.lastAt(admitGive("demo", "150"))
	if opened < 0 || opened > stop || stop > confirmed || confirmed > run || run > probed || probed > route || route > given {
		t.Errorf("want journal < stop < confirmed < run < probe < route < admission given back: %d %d %d %d %d %d %d\n%v",
			opened, stop, confirmed, run, probed, route, given, f.calls)
	}
	if f.has(upstreams) {
		t.Errorf("the old copy is down already: nothing to drain: %v", f.calls)
	}
	if !f.has("docker rm -v demo-v1-1") || f.uploads[".boks/demo/current"] != newCopy+"\n" {
		t.Errorf("a successful stop-first deploy records and retires as usual: %v", f.calls)
	}
}

// The guard would remove the copy the routes lead to, so it goes once that copy is ready and before they move;
// one that cannot be told to go may have acted, and then they do not move.
func TestStopFirstDisarmsTheGuardBeforeTheRoutesMove(t *testing.T) {
	f := stopFirstFake(t)
	if err := Run(context.Background(), f, io.Discard, parse(t, stopFirst), "v2", fixed); err != nil {
		t.Fatal(err)
	}
	probed, off, route := f.callAt(probe+"http://"+newCopy+":3000/up"), f.callAt("unguard "+newCopy), f.callAt(reloadVia)
	if probed < 0 || off < probed || route < off {
		t.Errorf("want probe < guard off < route: %d %d %d\n%v", probed, off, route, f.calls)
	}

	f = stopFirstFake(t)
	f.fail["unguard "+newCopy] = errors.New(guardLost)
	err := Run(context.Background(), f, io.Discard, parse(t, stopFirst), "v2", fixed)
	if err == nil || !strings.Contains(err.Error(), guardLost) {
		t.Errorf("want the guard's refusal, got %v", err)
	}
	if f.has(reloadVia) || !f.has("docker start demo-v1-1") || f.uploads[".boks/demo/current"] != "" {
		t.Errorf("no route moves, the old copy runs, nothing is recorded: %v", f.calls)
	}
}

// The stop is the guarantee, so a stop that failed — or one docker does not confirm — keeps the new
// copy from starting; the old copy is brought back and the operation closed as failed.
func TestStopFirstDoesNotStartWithoutAConfirmedStop(t *testing.T) {
	for name, broke := range map[string]func(*fake){
		"failed":      func(f *fake) { f.fail["docker stop demo-v1-1"] = errors.New("connection reset") },
		"unconfirmed": func(f *fake) { f.out[isRunningQuery+"demo-v1-1"] = "true" },
		"unknown":     func(f *fake) { f.fail[isRunningQuery+"demo-v1-1"] = errors.New("connection reset") },
	} {
		f := stopFirstFake(t)
		broke(f)
		err := Run(context.Background(), f, io.Discard, parse(t, stopFirst), "v2", fixed)
		if err == nil || !strings.Contains(err.Error(), "the new version was not started") {
			t.Errorf("%s: want a refusal to start, got %v", name, err)
		}
		if f.has("docker run") || f.has(reloadVia) {
			t.Errorf("%s: nothing may start or move: %v", name, f.calls)
		}
		if !f.has("docker start demo-v1-1") || !strings.Contains(f.appends[journal], `"result":"failed"`) {
			t.Errorf("%s: the old copy comes back and the operation is closed: %v / %q", name, f.calls, f.appends[journal])
		}
	}
}

// unhealthy is a server on which the new copy never passes its health check, and a config that gives
// up on it at once.
func unhealthy(t *testing.T, f *fake, cfg string) (*config.Config, Options) {
	f.out[probe] = "\nboks-probe 503 0"
	return parse(t, cfg+"deploy_timeout: 1ms\n"), quick()
}

// A new copy that fails the proxy's health check got no route: it is removed, the old copy brought
// back — the routes still dial it — and the outcome is known.
func TestStopFirstBringsTheOldCopyBack(t *testing.T) {
	f := stopFirstFake(t)
	cfg, o := unhealthy(t, f, stopFirst)
	err := Run(context.Background(), f, io.Discard, cfg, "v2", o)
	if err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("want the health failure, got %v", err)
	}
	removed, restarted := f.callAt("docker rm -f -v "+newCopy), f.callAt("docker start demo-v1-1")
	if removed < 0 || restarted < 0 || removed > restarted || f.has(reloadVia) {
		t.Errorf("want removed < restarted, and no reload: %d %d\n%v", removed, restarted, f.calls)
	}
	if journalOpen(f, journal) || f.has("docker rm -v demo-v1-1") || f.uploads[".boks/demo/current"] != "" {
		t.Errorf("a failed deploy closes the entry, neither retires nor records: %v %q", f.calls, f.appends[journal])
	}
}

// A switch that failed may have gone through: the routes are put back on the stopped copy before the
// new one is removed and the old one started, so the two never serve at once.
func TestStopFirstPutsTheRoutesBackBeforeTheOldCopyStarts(t *testing.T) {
	f := stopFirstFake(t)
	reloads := 0
	f.onRun = func(cmd string) {
		if strings.HasPrefix(cmd, reloadVia) {
			if reloads++; reloads == 1 {
				f.fail[reloadVia] = errors.New("connection reset")
			} else {
				delete(f.fail, reloadVia)
			}
		}
	}
	if err := Run(context.Background(), f, io.Discard, parse(t, stopFirst), "v2", fixed); err == nil {
		t.Fatal("want an error")
	}
	restored, removed, restarted := f.callAt(reloadVia+" --force"), f.callAt("docker rm -f -v "+newCopy), f.callAt("docker start demo-v1-1")
	if restored < 0 || removed < restored || restarted < removed {
		t.Errorf("want restored < removed < restarted: %d %d %d\n%v", restored, removed, restarted, f.calls)
	}
	if journalOpen(f, journal) {
		t.Errorf("the routes are back, so the outcome is known: %q", f.appends[journal])
	}
}

// A new copy that does not start touched no route: the old copy comes back and the operation is
// closed as failed.
func TestStopFirstFailedStartClosesTheJournal(t *testing.T) {
	f := stopFirstFake(t)
	f.fail["docker run"] = errors.New("no such image")
	if err := Run(context.Background(), f, io.Discard, parse(t, stopFirst), "v2", fixed); err == nil {
		t.Fatal("want an error")
	}
	if !f.has("docker start demo-v1-1") || f.has(reloadVia) {
		t.Errorf("the old copy comes back and no route is touched: %v", f.calls)
	}
	closed, cleaned := f.writeAt(journal, `"result":"failed"`), f.callAt("docker start demo-v1-1")
	if closed < 0 || closed <= cleaned {
		t.Errorf("the entry closes after the cleanup: %d %d", closed, cleaned)
	}
}

// If the new copy cannot be confirmed gone, the old one is not brought back beside it.
func TestStopFirstKeepsTheOldCopyStoppedWhenTheNewOneWillNotGo(t *testing.T) {
	f := stopFirstFake(t)
	cfg, o := unhealthy(t, f, stopFirst)
	f.out["docker ps -a --filter name=^"+newCopy+"$"] = newCopy + "\tdemo\n"
	err := Run(context.Background(), f, io.Discard, cfg, "v2", o)
	if err == nil || !strings.Contains(err.Error(), "could not be confirmed removed") {
		t.Fatalf("want the leftover named, got %v", err)
	}
	if f.has("docker start demo-v1-1") {
		t.Errorf("the old copy must stay stopped: %v", f.calls)
	}
}

// A copy that does not come back after `docker start` is reported, not taken for revived.
func TestRevivalIsConfirmed(t *testing.T) {
	f := routelessFake("unhealthy")
	f.onRun = func(cmd string) {
		if cmd == "docker start bot-v1-1" {
			f.out[isRunningQuery+"bot-v1-1"] = "false"
		}
	}
	err := Run(context.Background(), f, io.Discard, parse(t, noPorts), "v2", quick())
	if err == nil || !strings.Contains(err.Error(), "[bot-v1-1] did not come back up") {
		t.Fatalf("want the copy that stayed down named, got %v", err)
	}
}

// demoReleases is a server where demo-v2-2 is current and running and demo-v1-1 is the release
// before it; the snapshot of demo-v1-1 is the one given.
func demoReleases(t *testing.T, v1 string) *fake {
	f := stopFirstFake(t)
	f.out["docker ps -a --filter label=boks.app=demo"] = "demo-v2-2\t" + ports(t, webPort) + "\n"
	f.out["docker ps --filter label=boks.app=demo"] = "demo-v2-2\n"
	f.out["sh -c ls -1"] = "demo-v1-1.json\ndemo-v2-2.json\n"
	f.out["sh -c cat '.boks/demo/current'"] = "demo-v2-2\n"
	f.out["cat .boks/demo/releases/demo-v2-2.json"] = `{"version":2,"id":"demo-v2-2","previous":"demo-v1-1","replace":"overlap",
		"ports":[{"name":"web","port":3000,"host":"demo.example.com","health_path":"/up","health_port":0}]}`
	f.out["cat .boks/demo/releases/demo-v1-1.json"] = v1
	return f
}

const v1Release = `"id":"demo-v1-1","app":"demo","image":"ghcr.io/x/y","tag":"v1",
	"ports":[{"name":"web","port":3000,"host":"demo.example.com","health_path":"/up","health_port":0}],"network":"boks"`

// The limit belongs to the release: a rollback runs it with the limit it ran with, and without one
// when it had none, whatever the config says today.
func TestRollbackRestoresTheLimitOfTheRelease(t *testing.T) {
	f := demoReleases(t, `{`+v1Release+`,"memory":"256m"}`)
	f.server(4000, nil)
	if err := Rollback(context.Background(), f, io.Discard, parse(t, onePort+"memory: 1g\n"), "", fixed); err != nil {
		t.Fatal(err)
	}
	if run := f.calls[f.callAt("docker run")]; !strings.Contains(run, " --memory 256m ") {
		t.Errorf("want the release's limit: %s", run)
	}
	g := demoReleases(t, `{`+v1Release+`}`)
	if err := Rollback(context.Background(), g, io.Discard, parse(t, onePort+"memory: 1g\n"), "", fixed); err != nil {
		t.Fatal(err)
	}
	if run := g.calls[g.callAt("docker run")]; strings.Contains(run, "--memory") || g.has(memInfo) {
		t.Errorf("a release without a limit runs without one: %s", run)
	}
}

// Either side asking for stop-first is enough for a rollback: the release being restored, or the
// config, which may say today what the release never recorded.
func TestRollbackStopsFirstWhenEitherSideAsks(t *testing.T) {
	cases := []struct {
		name, v1, cfg string
		stopFirst     bool
	}{
		{"release asks", `{` + v1Release + `,"replace":"stop-first"}`, onePort, true},
		{"config asks, version 1 snapshot", `{` + v1Release + `}`, stopFirst, true},
		{"neither", `{` + v1Release + `,"replace":"overlap"}`, onePort, false},
	}
	for _, c := range cases {
		f := demoReleases(t, c.v1)
		if err := Rollback(context.Background(), f, io.Discard, parse(t, c.cfg), "", fixed); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		stopped := f.callAt("docker stop demo-v2-2") >= 0 && f.callAt("docker stop demo-v2-2") < f.callAt("docker run")
		if stopped != c.stopFirst {
			t.Errorf("%s: want stop-first %v: %v", c.name, c.stopFirst, f.calls)
		}
	}
}

// Container use is read before MemAvailable: growth between the two readings is then counted
// twice rather than not at all.
func TestTheCheckReadsUseBeforeAvailable(t *testing.T) {
	f := routedFake(t)
	f.server(4000, map[string][2]int{"other-v1-1": {512, 10}})
	if err := Run(context.Background(), f, io.Discard, parse(t, onePort+"memory: 512m\n"), "v2", fixed); err != nil {
		t.Fatal(err)
	}
	if f.callAt(memStats) < 0 || f.callAt(memStats) > f.callAt(memInfo) {
		t.Errorf("want docker stats before /proc/meminfo: %v", f.calls)
	}
}

// An admission lock that could not even be checked is not reported as unlocked.
func TestUnlockReportsAnAdmissionLockItCouldNotCheck(t *testing.T) {
	f := newFake()
	f.fail["sh -c case"] = errors.New("connection reset")
	if err := Unlock(context.Background(), f, "demo"); err == nil || !strings.Contains(err.Error(), "admission lock") {
		t.Errorf("want the admission failure reported, got %v", err)
	}
}

// When the routes cannot be put back after a failed switch, they may dial the new copy: it stays, the
// old one stays stopped rather than serve beside it, and the operation stays open.
func TestStopFirstLeftoverAfterASwitchLeavesTheJournalOpen(t *testing.T) {
	f := stopFirstFake(t)
	f.fail[reloadVia] = errors.New("connection reset")
	err := Run(context.Background(), f, io.Discard, parse(t, stopFirst), "v2", fixed)
	if err == nil || !strings.Contains(err.Error(), "putting the routes back failed too") || !strings.Contains(err.Error(), newCopy+" is left running") {
		t.Fatalf("want the routes named, got %v", err)
	}
	if !journalOpen(f, journal) || f.has("docker rm -f -v "+newCopy) || f.has("docker start demo-v1-1") {
		t.Errorf("want the entry open, the new copy kept and the old one stopped: %v %q", f.calls, f.appends[journal])
	}
}

// With two copies of the app running (an overlap deploy that failed and left its copy), the routes
// go back to the copy the proxy dialled before this run — its fragment says which — not to a guess.
// In stop-first they are back before the stopped copies start.
func TestARouteGoesBackToTheCopyThatServedIt(t *testing.T) {
	two := "demo-v1-1\t" + ports(t, webPort, actionsPort) + "\ndemo-v1-2\t" + ports(t, webPort, actionsPort) + "\n"
	for _, mode := range []string{"overlap", "stop-first"} {
		f := routedFake(t)
		f.out[frags] = fragment(t, "demo", "demo-v1-1", webPort, actionsPort)
		f.out["docker ps -a --filter label=boks.app=demo"] = two
		f.out["docker ps --filter label=boks.app=demo"] = "demo-v1-1\ndemo-v1-2\n"
		reloads := 0
		f.onRun = func(cmd string) {
			if strings.HasPrefix(cmd, reloadVia) {
				if reloads++; reloads == 1 {
					f.fail[reloadVia] = errors.New("connection reset")
				} else {
					delete(f.fail, reloadVia)
				}
			}
		}
		if err := Run(context.Background(), f, io.Discard, parse(t, twoPorts+"replace: "+mode+"\n"), "v2", fixed); err == nil {
			t.Fatalf("%s: want an error", mode)
		}
		next := f.uploads[".boks/_proxy/caddy.next.json"]
		if !strings.Contains(next, `"dial": "demo-v1-1:3000"`) || !strings.Contains(next, `"dial": "demo-v1-1:3001"`) || strings.Contains(next, "demo-v1-2") {
			t.Errorf("%s: the routes must go back to demo-v1-1, which served them:\n%s", mode, next)
		}
		if mode == "stop-first" {
			if restored, revived := f.at(reloadVia+" --force"), f.at("docker start demo-v1-1"); restored < 0 || revived < restored {
				t.Errorf("the routes are back before the old copies start: %v", f.calls)
			}
		}
	}
}

// `ln` that succeeded but whose answer was lost leaves this run's own token in the link: the run
// owns the lock, rather than waiting for itself and leaving every app blocked.
func TestAdmissionRecognizesItsOwnLock(t *testing.T) {
	f := routedFake(t)
	f.fail["ln -sn"] = errors.New("connection reset")
	f.onRun = func(cmd string) {
		if token, ok := strings.CutPrefix(cmd, "ln -sn "); ok {
			f.out["sh -c readlink /tmp/boks.admit.lock"] = strings.TrimSuffix(token, " /tmp/boks.admit.lock")
		}
	}
	o := fixed
	o.Poll, o.AdmitWait = time.Millisecond, 5*time.Millisecond
	if err := Run(context.Background(), f, io.Discard, parse(t, onePort), "v2", o); err != nil {
		t.Fatal(err)
	}
	if !f.has(admitGive("demo")) {
		t.Errorf("the lock it owns is given back: %v", f.calls)
	}
}

// A container removed between listing and inspecting (another app retiring its old copy) is asked
// about again rather than failing the check; a failure that persists still refuses.
func TestTheCheckAsksAgainWhenAContainerGoesMeanwhile(t *testing.T) {
	f := routedFake(t)
	f.server(4000, map[string][2]int{"other-v1-1": {512, 10}})
	inspects := 0
	f.onRun = func(cmd string) {
		if strings.HasPrefix(cmd, limits) {
			if inspects++; inspects == 1 {
				f.fail[limits] = errors.New("No such container: id-gone")
			} else {
				delete(f.fail, limits)
			}
		}
	}
	if err := Run(context.Background(), f, io.Discard, parse(t, onePort+"memory: 512m\n"), "v2", fixed); err != nil {
		t.Fatalf("a container gone meanwhile is not a failure: %v", err)
	}
	if inspects != 2 {
		t.Errorf("want one more try, got %d inspects", inspects)
	}
}

// Freeing a stale admission lock excuses a missing app lock only when the server says it is
// missing; a failed rmdir with the lock still there is an error.
func TestUnlockReportsAnAppLockItCouldNotRemove(t *testing.T) {
	f := newFake()
	f.fail["rmdir"] = errors.New("connection reset")
	f.out["sh -c case"] = "freed"
	f.out["sh -c if [ -f /tmp/boks-demo.lock ]"] = "present"
	if err := Unlock(context.Background(), f, "demo"); err == nil {
		t.Error("an app lock still there is not unlocked")
	}
	f.out["sh -c if [ -f /tmp/boks-demo.lock ]"] = "absent"
	if err := Unlock(context.Background(), f, "demo"); err != nil {
		t.Errorf("an absent app lock with the admission lock freed is an unlock: %v", err)
	}
}

// docker has no stats for a container stuck restarting and prints `--`; that container's use is
// unknown, counted as nothing, rather than blocking every deploy on the server.
func TestAContainerWithoutStatsCountsItsWholeLimit(t *testing.T) {
	f := routedFake(t)
	f.server(1100, map[string][2]int{"looping-v1-1": {512, 0}})
	f.out[memStats] = "id-looping-v1-1\t-- / --"
	err := Run(context.Background(), f, io.Discard, parse(t, onePort+"memory: 512m\n"), "v2", fixed)
	if err == nil || !strings.Contains(err.Error(), "332MiB is free") {
		t.Fatalf("1100 − 512 still to come − 256 leaves 332, got %v", err)
	}
}

// A lock this app left under another token is a leftover: the caller holds the app's deploy lock,
// so no other run of the app can be holding it. It is taken back instead of waited for.
func TestAdmissionTakesBackALeftoverOfThisApp(t *testing.T) {
	f := routedFake(t)
	f.out["sh -c readlink /tmp/boks.admit.lock"] = "demo.1699999999000000000"
	f.onRun = func(cmd string) {
		switch {
		case strings.Contains(cmd, "'demo.1699999999000000000' ] && rm -f"):
			delete(f.out, "sh -c readlink /tmp/boks.admit.lock")
			delete(f.fail, "ln -sn")
		case strings.HasPrefix(cmd, "ln -sn") && f.out["sh -c readlink /tmp/boks.admit.lock"] != "":
			f.fail["ln -sn"] = errors.New("File exists")
		}
	}
	o := fixed
	o.Poll, o.AdmitWait = time.Millisecond, time.Second
	if err := Run(context.Background(), f, io.Discard, parse(t, onePort), "v2", o); err != nil {
		t.Fatal(err)
	}
	if !f.has("docker run") {
		t.Errorf("the deploy goes on once the leftover is gone: %v", f.calls)
	}
}

// `ln` that fails with no lock in the way is the server failing, said after a few tries rather
// than after the whole wait.
func TestAdmissionFailsFastWithoutALockInTheWay(t *testing.T) {
	f := routedFake(t)
	f.fail["ln -sn"] = errors.New("Read-only file system")
	o := fixed
	o.Poll, o.AdmitWait = time.Millisecond, 3*time.Second
	start := time.Now()
	err := Run(context.Background(), f, io.Discard, parse(t, onePort), "v2", o)
	if err == nil || !strings.Contains(err.Error(), "Read-only file system") {
		t.Fatalf("want the ln failure, got %v", err)
	}
	if time.Since(start) > time.Second {
		t.Errorf("must not wait the whole AdmitWait: %s", time.Since(start))
	}
}

// Container names are not unique across apps: a container under this run's name that another app
// labelled is that app's, and a failed start does not remove it.
func TestAFailedStartLeavesAnotherAppsContainerAlone(t *testing.T) {
	f := stopFirstFake(t)
	f.fail["docker run"] = errors.New("Conflict. The container name is already in use")
	f.out["docker ps -a --filter name=^"+newCopy+"$ --format {{.Names}}\t"] = newCopy + "\tdemo-v2\n"
	err := Run(context.Background(), f, io.Discard, parse(t, stopFirst), "v2", fixed)
	if err == nil || !strings.Contains(err.Error(), "already in use") {
		t.Fatalf("want the start error, got %v", err)
	}
	if f.has("docker stop "+newCopy) || f.has("docker rm -f -v "+newCopy) {
		t.Errorf("another app's container must be left alone: %v", f.calls)
	}
	if !f.has("docker start demo-v1-1") {
		t.Errorf("this app's old copy comes back: %v", f.calls)
	}
}

// A leftover of this app that cannot be removed is taken back once, then waited for like any lock.
func TestAnUnremovableLeftoverIsNotRetriedForever(t *testing.T) {
	f := routedFake(t)
	f.fail["ln -sn"] = errors.New("File exists")
	f.out["sh -c readlink /tmp/boks.admit.lock"] = "demo.1699999999000000000"
	o := fixed
	o.Poll, o.AdmitWait = time.Millisecond, 20*time.Millisecond
	err := Run(context.Background(), f, io.Discard, parse(t, onePort), "v2", o)
	if err == nil || !strings.Contains(err.Error(), "held the admission lock") {
		t.Fatalf("want the wait to end with the lock named, got %v", err)
	}
	tries := 0
	for _, c := range f.calls {
		if strings.Contains(c, "'demo.1699999999000000000' ] && rm -f") {
			tries++
		}
	}
	if tries != 1 {
		t.Errorf("want one take-back, got %d", tries)
	}
}

// The copies on the server say how they may be replaced, by the label they were started with — not
// the journal's idea of what serves: a stop-first copy that started and was never recorded still
// writes its volume. With every copy on overlap, overlap it is; the new copy records its own mode.
func TestTheRunningCopiesCanAskForStopFirst(t *testing.T) {
	f := stopFirstFake(t)
	f.out["docker ps -a --filter label=boks.app=demo"] = "demo-v1-1\t" + ports(t, webPort) + "\tstop-first\n"
	if err := Run(context.Background(), f, io.Discard, parse(t, onePort), "v2", fixed); err != nil {
		t.Fatal(err)
	}
	if f.callAt("docker stop demo-v1-1") < 0 || f.callAt("docker stop demo-v1-1") > f.callAt("docker run") {
		t.Errorf("want the old copy stopped before the new one starts: %v", f.calls)
	}
	if run := f.calls[f.callAt("docker run")]; !strings.Contains(run, "--label boks.replace=overlap") {
		t.Errorf("the new copy carries its own mode: %s", run)
	}

	g := stopFirstFake(t)
	g.out["docker ps -a --filter label=boks.app=demo"] = "demo-v1-1\t" + ports(t, webPort) + "\toverlap\n"
	if err := Run(context.Background(), g, io.Discard, parse(t, onePort), "v2", fixed); err != nil {
		t.Fatal(err)
	}
	if g.callAt("docker stop demo-v1-1") < g.callAt("docker run") {
		t.Errorf("with every side on overlap the old copy goes only after the switch: %v", g.calls)
	}
}

// A copy started before the label existed is judged by its shape: one started without routes was
// always replaced stop-first, so a worker that gains a port is not run beside its old copy.
func TestAnUnlabelledCopyIsJudgedByItsShape(t *testing.T) {
	f := stopFirstFake(t)
	f.out["docker ps -a --filter label=boks.app=demo"] = "demo-v1-1\t[]\n"
	if err := Run(context.Background(), f, io.Discard, parse(t, onePort), "v2", fixed); err != nil {
		t.Fatal(err)
	}
	if f.callAt("docker stop demo-v1-1") < 0 || f.callAt("docker stop demo-v1-1") > f.callAt("docker run") {
		t.Errorf("want the old worker stopped first: %v", f.calls)
	}
	g := stopFirstFake(t) // labelled with its ports, no replace label: a routed copy that overlapped
	if err := Run(context.Background(), g, io.Discard, parse(t, onePort), "v2", fixed); err != nil {
		t.Fatal(err)
	}
	if g.callAt("docker stop demo-v1-1") < g.callAt("docker run") {
		t.Errorf("an unlabelled routed copy overlaps, as it did: %v", g.calls)
	}
}

// Tags keep their dots, and the name filter is a regular expression: the dot is quoted, and only the
// line naming exactly this run's container counts — a lookalike of another app is neither this run's
// copy nor proof that it is still there.
func TestDiscardReadsExactlyItsOwnName(t *testing.T) {
	const query = `docker ps -a --filter name=^bot-v1\.0-1700000000$`
	f := routelessFake("unhealthy")
	f.out[query] = "bot-v1-0-1700000000\tbot-v1\nbot-v1.0-1700000000\tbot\n"
	f.onRun = func(cmd string) {
		if cmd == "docker rm -f -v bot-v1.0-1700000000" {
			f.out[query] = "bot-v1-0-1700000000\tbot-v1\n"
		}
	}
	if err := Run(context.Background(), f, io.Discard, parse(t, noPorts), "v1.0", quick()); err == nil {
		t.Fatal("want the health failure")
	}
	if !f.has("docker rm -f -v bot-v1.0-1700000000") {
		t.Errorf("this run's own copy is removed, whatever line it is on: %v", f.calls)
	}
	if !f.has(query) {
		t.Errorf("the dot of the tag must be quoted in the name filter: %v", f.calls)
	}
	if !f.has("docker start bot-v1-1") {
		t.Errorf("a lookalike of another app does not keep the old copy down: %v", f.calls)
	}

	g := routelessFake("unhealthy")
	g.out["docker ps -a --filter name=^bot-v2-1700000000$"] = "bot-v2-1700000000\t\n" // made by hand, no label
	if err := Run(context.Background(), g, io.Discard, parse(t, noPorts), "v2", quick()); err == nil {
		t.Fatal("want the health failure")
	}
	if g.has("docker rm -f -v bot-v2-1700000000") {
		t.Errorf("a container this app never labelled is not removed: %v", g.calls)
	}
}

// A rollback whose image was pruned fetches it before anything stops, not while the app is down.
func TestRollbackFetchesAMissingImageBeforeTheStop(t *testing.T) {
	f := demoReleases(t, `{`+v1Release+`,"digest":"sha256:old","replace":"stop-first"}`)
	f.out["sh -c out=$(docker image inspect"] = "absent"
	if err := Rollback(context.Background(), f, io.Discard, parse(t, onePort), "", fixed); err != nil {
		t.Fatal(err)
	}
	pulled, stopped := f.callAt("docker pull ghcr.io/x/y@sha256:old"), f.callAt("docker stop demo-v2-2")
	if pulled < 0 || stopped < 0 || pulled > stopped {
		t.Errorf("want the pull before the stop: %d %d %v", pulled, stopped, f.calls)
	}
	if locked := f.callAt("mkdir /tmp/boks-demo.lock"); locked < pulled {
		t.Errorf("want the pull before the app's lock, which a cleanup may be waiting for: %d %d", pulled, locked)
	}
	g := demoReleases(t, `{`+v1Release+`,"digest":"sha256:old"}`)
	if err := Rollback(context.Background(), g, io.Discard, parse(t, onePort), "", fixed); err != nil {
		t.Fatal(err)
	}
	if g.has("docker pull") {
		t.Errorf("an image still on the server is not pulled again: %v", g.calls)
	}
	// An inspect that failed for another reason says nothing about the image: no pull, which would
	// fail the rollback during a registry outage.
	h := demoReleases(t, `{`+v1Release+`,"digest":"sha256:old"}`)
	h.out["sh -c out=$(docker image inspect"] = "unknown"
	if err := Rollback(context.Background(), h, io.Discard, parse(t, onePort), "", fixed); err != nil {
		t.Fatal(err)
	}
	if h.has("docker pull") {
		t.Errorf("an unknown answer is not taken for a missing image: %v", h.calls)
	}
}

// Today's config asking for stop-first makes the rollback stop first, but the restored copy carries
// the mode its own release asked for: the config's vote is not baked into the label.
func TestRollbackLabelsTheReleasesOwnMode(t *testing.T) {
	f := demoReleases(t, `{`+v1Release+`,"replace":"overlap"}`)
	if err := Rollback(context.Background(), f, io.Discard, parse(t, stopFirst), "", fixed); err != nil {
		t.Fatal(err)
	}
	if f.callAt("docker stop demo-v2-2") < 0 || f.callAt("docker stop demo-v2-2") > f.callAt("docker run") {
		t.Errorf("want stop-first: %v", f.calls)
	}
	if run := f.calls[f.callAt("docker run")]; !strings.Contains(run, "--label boks.replace=overlap") {
		t.Errorf("want the release's own mode on the label: %s", run)
	}
}

// A stop whose answer was lost — the connection dropped after docker took it — is asked again, which
// waits for the shutdown to end; confirmed, it is a stop, and the deploy goes on rather than reviving
// a copy that is still on its way down.
func TestALostStopAnswerIsAskedAgain(t *testing.T) {
	f := stopFirstFake(t)
	stops := 0
	f.onRun = func(cmd string) {
		if cmd == "docker stop demo-v1-1" {
			if stops++; stops == 1 {
				f.fail["docker stop demo-v1-1"] = errors.New("connection reset")
			} else {
				delete(f.fail, "docker stop demo-v1-1")
			}
		}
	}
	if err := Run(context.Background(), f, io.Discard, parse(t, stopFirst), "v2", fixed); err != nil {
		t.Fatal(err)
	}
	if f.has("docker start demo-v1-1") || !f.has("docker run") {
		t.Errorf("a stop that completed on the second ask is a stop: %v", f.calls)
	}
}

// The check a fleet rollback asks every server before any of them changes includes the memory check
// of the release it would restore — refused on one server, none is rolled back — and it reads only.
func TestCheckRollbackAsksTheMemoryCheck(t *testing.T) {
	f := demoReleases(t, `{`+v1Release+`,"memory":"1g"}`)
	f.server(700, nil)
	if _, err := CheckRollback(context.Background(), f, parse(t, onePort), ""); err == nil || !strings.Contains(err.Error(), "preliminary memory check") {
		t.Fatalf("want the memory refusal, got %v", err)
	}
	if f.has("docker stop") || f.has("docker run") || f.has("ln -sn") || len(f.appends) != 0 || len(f.uploads) != 0 {
		t.Errorf("a check changes nothing: %v", f.calls)
	}
	g := demoReleases(t, `{`+v1Release+`,"memory":"256m"}`)
	g.server(4000, nil)
	if id, err := CheckRollback(context.Background(), g, parse(t, onePort), ""); err != nil || id != "demo-v1-1" {
		t.Errorf("a release that fits passes: %q %v", id, err)
	}
}

// The reservation belongs to the release like its limit: a rollback runs it with the one it ran
// with, the memory check counts it, and a release recorded without one runs without one.
func TestRollbackRestoresTheReservationOfTheRelease(t *testing.T) {
	f := demoReleases(t, `{`+v1Release+`,"memory":"1g","memory_reservation":"128m"}`)
	f.server(400, nil)
	var log strings.Builder
	if err := Rollback(context.Background(), f, &log, parse(t, onePort+"memory: 2g\nmemory_reservation: 512m\n"), "", fixed); err != nil {
		t.Fatalf("128m of 144MiB fits: %v", err)
	}
	if run := f.calls[f.callAt("docker run")]; !strings.Contains(run, " --memory 1g ") || !strings.Contains(run, " --memory-reservation 128m ") {
		t.Errorf("want the release's limit and reservation: %s", run)
	}
	if !strings.Contains(log.String(), "128m (its memory_reservation)") {
		t.Errorf("the check must count the release's reservation: %q", log.String())
	}

	g := demoReleases(t, `{`+v1Release+`,"memory":"256m"}`)
	g.server(4000, nil)
	log.Reset()
	if err := Rollback(context.Background(), g, &log, parse(t, onePort+"memory: 1g\nmemory_reservation: 128m\n"), "", fixed); err != nil {
		t.Fatal(err)
	}
	if run := g.calls[g.callAt("docker run")]; strings.Contains(run, "--memory-reservation") {
		t.Errorf("a release recorded without a reservation runs without one: %s", run)
	}
	if !strings.Contains(log.String(), "recorded without a memory_reservation, so it runs without that soft limit") {
		t.Errorf("want the dropped reservation named: %q", log.String())
	}
}

// A snapshot whose reservation is above its limit — damaged, or edited by hand — is refused before
// anything changes, not by docker after the running copy stopped.
func TestRollbackRefusesARecordedReservationAboveTheLimit(t *testing.T) {
	f := demoReleases(t, `{`+v1Release+`,"memory":"256m","memory_reservation":"512m"}`)
	f.server(4000, nil)
	err := Rollback(context.Background(), f, io.Discard, parse(t, onePort), "", fixed)
	if err == nil || !strings.Contains(err.Error(), "cannot be reproduced") || !strings.Contains(err.Error(), "above memory") {
		t.Fatalf("want a refusal, got %v", err)
	}
	if f.has("docker stop") || f.has("docker run") {
		t.Errorf("nothing may change: %v", f.calls)
	}
	if _, err := CheckRollback(context.Background(), f, parse(t, onePort), ""); err == nil || !strings.Contains(err.Error(), "above memory") {
		t.Errorf("the fleet check refuses it too: %v", err)
	}
}

// A rollback to a release recorded without a limit runs without one, as it did — and says so when
// today's config asks for one.
func TestRollbackSaysWhenItDropsTheLimit(t *testing.T) {
	f := demoReleases(t, `{`+v1Release+`}`)
	var log strings.Builder
	if err := Rollback(context.Background(), f, &log, parse(t, onePort+"memory: 512m\n"), "", fixed); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "recorded without a memory limit") {
		t.Errorf("want the dropped limit named: %q", log.String())
	}
}

// A copy that did not come back after a failed deploy is named: its routes dial it, and answer only
// once it runs.
func TestStopFirstNamesACopyThatStayedDown(t *testing.T) {
	f := stopFirstFake(t)
	cfg, o := unhealthy(t, f, stopFirst)
	f.onRun = func(cmd string) {
		if cmd == "docker start demo-v1-1" {
			f.out[isRunningQuery+"demo-v1-1"] = "false"
		}
	}
	err := Run(context.Background(), f, io.Discard, cfg, "v2", o)
	if err == nil || !strings.Contains(err.Error(), "did not come back up") {
		t.Fatalf("want the copy that stayed down named, got %v", err)
	}
}

// A rollback to a release recorded without a command or a stop signal runs the image's own, as it
// did — and says so when today's config sets them, without printing the command: it can carry a
// secret.
func TestRollbackSaysWhenItDropsTheCommand(t *testing.T) {
	f := demoReleases(t, `{`+v1Release+`}`)
	var log strings.Builder
	cfg := parse(t, onePort+"command: [sh, -c, 'exec redis-server --requirepass s3cret']\nstop_signal: SIGINT\n")
	if err := Rollback(context.Background(), f, &log, cfg, "", fixed); err != nil {
		t.Fatal(err)
	}
	out := log.String()
	if !strings.Contains(out, "recorded without a command, so it runs the image's own CMD") ||
		!strings.Contains(out, "recorded without a stop_signal, so it stops with the image's STOPSIGNAL, not SIGINT") {
		t.Errorf("want both warnings: %s", out)
	}
	if strings.Contains(out, "s3cret") {
		t.Errorf("the command was printed: %s", out)
	}
	run := f.calls[f.at("docker run")]
	if strings.Contains(run, "s3cret") || strings.Contains(run, "--stop-signal") {
		t.Errorf("want the release run as recorded, not with today's command: %s", run)
	}
	// Recorded with them: no warning.
	g := demoReleases(t, `{`+v1Release+`,"command":["redis-server"],"stop_signal":"SIGTERM"}`)
	var quiet strings.Builder
	if err := Rollback(context.Background(), g, &quiet, cfg, "", fixed); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(quiet.String(), "recorded without a") {
		t.Errorf("no warning for a release that has them: %s", quiet.String())
	}
	// Each field on its own: a warning only for the one today's config sets and the release lacks.
	const noCommand, noSignal = "recorded without a command", "recorded without a stop_signal"
	for _, c := range []struct{ config, recorded, want, not string }{
		{"command: [redis-server]\n", ``, noCommand, noSignal},
		{"stop_signal: SIGINT\n", ``, noSignal, noCommand},
		{"command: [redis-server]\nstop_signal: SIGINT\n", `,"command":["redis-server"]`, noSignal, noCommand},
		{"command: [redis-server]\nstop_signal: SIGINT\n", `,"stop_signal":"SIGTERM"`, noCommand, noSignal},
	} {
		h := demoReleases(t, `{`+v1Release+c.recorded+`}`)
		var out strings.Builder
		if err := Rollback(context.Background(), h, &out, parse(t, onePort+c.config), "", fixed); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), c.want) || strings.Contains(out.String(), c.not) {
			t.Errorf("config %q, recorded %q: want %q and not %q: %s", c.config, c.recorded, c.want, c.not, out.String())
		}
	}
}

// A deploy says in its lock how long its own settings let it wait under it, and a neighbour waits that long
// beside its own bound: a stop-first deploy of two ports and a deploy_timeout of 3m is alive after five
// minutes, and "clear its lock" would be the wrong advice (boks#53).
func TestTheAdmissionLockSaysHowLongItMayBeHeld(t *testing.T) {
	twoPorts := "ports:\n  - {name: web, port: 80, host: a.example.com}\n  - {name: api, port: 81, host: b.example.com}\n"
	base := "app: demo\nimage: ghcr.io/x/demo\nservers: [h]\ndeploy_timeout: 3m\n"
	for name, c := range map[string]struct {
		yaml string
		want []string
	}{
		// Nothing is said until what runs is read. Then the copy that stops and the new one that may have to, 45s
		// each, and 3m for each port.
		"stop-first": {base + "replace: stop-first\n" + twoPorts, []string{admitToken("demo", nil), admitToken("demo", []string{"450"})}},
		// The start of the copy waits for nothing; the switch asks its health once more.
		"overlap": {base + twoPorts, []string{admitToken("demo", nil), admitToken("demo", []string{"360"})}},
	} {
		f := routedFake(t)
		if name == "stop-first" {
			f = stopFirstFake(t)
		}
		if err := Run(context.Background(), f, io.Discard, parse(t, c.yaml), "v2", fixed); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var got []string
		for _, call := range f.calls {
			if token, ok := strings.CutPrefix(call, "ln -sn demo."); ok {
				got = append(got, "demo."+strings.TrimSuffix(token, " "+admitLock))
			} else if token, ok := strings.CutPrefix(call, "declare "); ok {
				got = append(got, token)
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: locks %v, want %v", name, got, c.want)
		}
	}
}

func TestANeighbourWaitsAsLongAsTheHolderSays(t *testing.T) {
	for _, c := range []struct {
		token string
		least time.Duration
	}{
		{"convex.1699999999000000000.1", time.Second},
		{"convex.1699999999000000000", 0},     // an earlier boks's
		{"convex.1699999999000000000.x", 0},   // no boks's
		{"convex.1699999999000000000.1.1", 0}, // nor this
	} {
		f := routedFake(t)
		f.fail["ln -sn"] = errors.New("File exists")
		f.out["sh -c readlink "+admitLock] = c.token
		o := fixed
		o.Poll, o.AdmitWait = time.Millisecond, 5*time.Millisecond
		start := time.Now()
		err := Run(context.Background(), f, io.Discard, parse(t, onePort), "v2", o)
		took := time.Since(start)
		if want := "for over " + (c.least + o.AdmitWait).String(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", c.token, err, want)
		}
		if took < c.least+o.AdmitWait {
			t.Errorf("%s: gave up after %s", c.token, took)
		}
	}
}

// The wait is for one holder: a queue of deploys, each within its time, is not one that hangs.
func TestTheAdmissionWaitStartsAnewWithEachHolder(t *testing.T) {
	f := routedFake(t)
	f.fail["ln -sn"] = errors.New("File exists")
	start := time.Now()
	f.onRun = func(cmd string) {
		switch n := time.Since(start) / (100 * time.Millisecond); {
		case n >= 4:
			delete(f.fail, "ln -sn")
		default:
			f.out["sh -c readlink "+admitLock] = fmt.Sprintf("convex.%d", 1699999999000000000+int64(n))
		}
	}
	o := fixed
	o.Poll, o.AdmitWait = time.Millisecond, 250*time.Millisecond
	if err := Run(context.Background(), f, io.Discard, parse(t, onePort), "v2", o); err != nil {
		t.Fatalf("four holders of 100ms each, none past the wait: %v", err)
	}
}

// A connection dropped while the failed copy stops leaves docker stopping it: it is asked again, and not
// removed by force in the middle of its last work (a mail worker's send, boks#225).
func TestACutStopOfTheFailedCopyIsAskedAgainBeforeItIsRemoved(t *testing.T) {
	f := newFake()
	f.out["docker ps -a --filter name=^"+newCopy+"$"] = newCopy + "\tdemo"
	stops, stoppedAt := 0, -1
	f.onRun = func(cmd string) {
		if cmd != "docker stop "+newCopy {
			return
		}
		if stops++; stops == 1 {
			f.fail["docker stop"] = errors.New("connection reset")
		} else {
			delete(f.fail, "docker stop")
			stoppedAt = len(f.calls)
		}
	}
	discard(context.Background(), f, io.Discard, "demo", newCopy)
	if removed := f.at("docker rm -f -v " + newCopy); stops != 2 || removed < stoppedAt {
		t.Errorf("want the stop asked twice, then the removal: %v", f.calls)
	}
}
