package ci

import (
	"context"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/actions/scaleset"
)

func TestGateOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &gate{slots: 3}
		a := g.enter(2, false, time.Now())
		heavy := g.enter(3, false, time.Now())
		light := g.enter(1, false, time.Now())
		free := g.enter(0, false, time.Now())
		if !a.granted || heavy.granted || !light.granted || !free.granted {
			t.Fatalf("a %v heavy %v light %v free %v: a light one takes the place the heavy one cannot use", a.granted, heavy.granted, light.granted, free.granted)
		}
		time.Sleep(patience)
		late := g.enter(1, false, time.Now())
		g.leave(light)
		if late.granted {
			t.Error("light ones pass the heavy one for ever")
		}
		first := g.enter(1, true, time.Now())
		if !first.granted {
			t.Error("one that is first waits behind one that is not")
		}
		g.leave(a)
		if heavy.granted || late.granted {
			t.Error("over the limit, or the place kept for the heavy one is taken")
		}
		g.leave(first)
		if !heavy.granted || late.granted {
			t.Errorf("heavy %v late %v", heavy.granted, late.granted)
		}
		g.leave(heavy)
		g.leave(heavy) // twice is once
		if !late.granted || g.used != 1 {
			t.Errorf("late %v used %d", late.granted, g.used)
		}
		huge := g.enter(9, false, time.Now())
		g.leave(late)
		if !huge.granted {
			t.Error("a job heavier than the machine waits for ever")
		}
	})
}

func TestNobodyPassesOneThatIsFirst(t *testing.T) {
	g := &gate{slots: 2}
	a, b := g.enter(1, false, time.Now()), g.enter(1, false, time.Now())
	deploy, light := g.enter(2, true, time.Now()), g.enter(1, false, time.Now())
	g.leave(a)
	if light.granted {
		t.Error("a light one took the place a deploy waits for")
	}
	g.leave(b)
	if !deploy.granted || light.granted {
		t.Errorf("deploy %v light %v", deploy.granted, light.granted)
	}
}

func TestGateGivesUpAndHoldsOver(t *testing.T) {
	g := &gate{slots: 1}
	up := g.hold(1)
	second := g.hold(1) // adopted: it runs, room or not
	quits, next := g.enter(1, false, time.Now()), g.enter(1, false, time.Now())
	if !g.quit(quits) {
		t.Error("a waiting one could not give up")
	}
	select {
	case <-quits.gone:
	default:
		t.Error("the one that gave up still waits")
	}
	g.leave(up)
	if next.granted {
		t.Error("over the limit")
	}
	g.leave(second)
	if g.quit(next) {
		t.Error("gave up a place it already had")
	}
	if !next.granted || g.used != 1 {
		t.Errorf("next %v used %d", next.granted, g.used)
	}
}

// given is the message that gives an express job to the set.
func given(asked int, job string) *scaleset.RunnerScaleSetMessage {
	m := stats(asked)
	m.JobAssignedMessages = []*scaleset.JobAssigned{{JobMessageBase: scaleset.JobMessageBase{JobID: job, EventName: "issue_comment"}}}
	return m
}

// takenBack is the message that takes a job back from the set: no runner had it for five minutes.
func takenBack(asked int, job string) *scaleset.RunnerScaleSetMessage {
	m := stats(asked)
	m.JobCompletedMessages = []*scaleset.JobCompleted{{Result: "canceled", JobMessageBase: scaleset.JobMessageBase{JobID: job, EventName: "issue_comment"}}}
	return m
}

// up is how many of the sets' job containers run.
func (h *host) up() (n int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for c, s := range h.state {
		if s == "running" && h.label[c][labelPart] == partJob {
			n++
		}
	}
	return n
}

func (h *host) endAll() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.state {
		h.state[c] = "exited"
	}
}

func TestSetsShareTheMachine(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, g := newHost(), &gate{slots: 2}
		var ws []*worker
		for _, repo := range []string{"a", "b", "c"} {
			w, _ := newWorker(h, Role{Image: "job", Weight: 1})
			w.gate, w.set.Repo = g, repo
			ws = append(ws, w)
			w.scale(t.Context(), nil, stats(1))
			synctest.Wait()
		}
		if h.up() != 2 {
			t.Fatalf("%d up, want 2", h.up())
		}
		time.Sleep(3 * time.Hour) // the wait has no limit of its own, and the third is not taken for a stuck one
		for _, w := range ws {
			w.mu.Lock()
			for _, r := range w.runners {
				r.busy = r.up
			}
			w.mu.Unlock()
			w.scale(t.Context(), nil, nil)
		}
		synctest.Wait()
		if len(ws[2].names()) != 1 || h.up() != 2 {
			t.Fatalf("waiting %v, up %d", ws[2].names(), h.up())
		}
		h.set(ws[0].names()[0], "exited")
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if !strings.Contains(strings.Join(h.log, "\n"), "start "+ws[2].names()[0]) {
			t.Error("the place was not passed on")
		}
		for _, w := range ws {
			w.note(stats(0))
		}
		h.endAll()
		for _, w := range ws {
			w.wg.Wait()
		}
		if g.used != 0 || len(g.queue) != 0 {
			t.Errorf("used %d, queue %d", g.used, len(g.queue))
		}
	})
}

func TestCancelledWhileWaitingStartsNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHost()
		w, _ := newWorker(h, Role{Image: "job", Weight: 1})
		w.gate = &gate{slots: 1}
		other := w.gate.hold(1)
		w.scale(t.Context(), nil, stats(1))
		synctest.Wait()
		w.scale(t.Context(), nil, stats(0))
		time.Sleep(keepFor)
		w.scale(t.Context(), nil, nil)
		w.wg.Wait()
		w.gate.leave(other)
		if len(h.log) != 0 || len(w.names()) != 0 || w.gate.used != 0 {
			t.Errorf("docker %v, runners %v, used %d", h.log, w.names(), w.gate.used)
		}
	})
}

func TestExpressDoesNotWaitAndHeavyDoes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHost()
		w, _ := newWorker(h, Role{Image: "job", Weight: 1, Max: 4})
		w.gate, w.express = &gate{slots: 1}, []string{"issue_comment"}
		other := w.gate.hold(1)
		w.scale(t.Context(), nil, stats(1)) // a pull request's job: waits
		synctest.Wait()
		if h.up() != 0 {
			t.Fatal("no room, but it runs")
		}
		w.scale(t.Context(), nil, given(2, "7"))
		synctest.Wait()
		if h.up() != 1 || len(w.names()) != 2 {
			t.Fatalf("up %d of %v", h.up(), w.names())
		}
		var first string
		for _, n := range w.names() {
			if h.state[n] == "running" {
				first = n
			}
		}
		start := func(event string) {
			m := stats(2)
			m.JobStartedMessages = []*scaleset.JobStarted{{RunnerName: first, JobMessageBase: scaleset.JobMessageBase{JobID: "3", EventName: event}}}
			w.scale(t.Context(), nil, m)
			synctest.Wait()
		}
		// GitHub gave the free runner the heavy job: it counts from now on, and the express one takes the next.
		start("pull_request")
		if w.gate.used != 2 || h.up() != 2 {
			t.Errorf("used %d up %d", w.gate.used, h.up())
		}
		if len(w.hurry) != 1 {
			t.Errorf("hurry %v", w.hurry)
		}
		w.note(stats(0))
		h.endAll()
		w.wg.Wait()
		w.gate.leave(other)
		if w.gate.used != 0 {
			t.Errorf("used %d", w.gate.used)
		}
	})
}

func TestExpressDoesNotWaitForAnAdoptedJob(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHost()
		role := Role{Image: "job", Weight: 1, Max: 4}
		ctx, stop := context.WithCancel(t.Context())
		w, _ := newWorker(h, role)
		w.scale(ctx, nil, stats(1))
		synctest.Wait()
		n := w.names()[0]
		stop()
		w.wg.Wait()

		next, _ := newWorker(h, role)
		next.gate, next.express = &gate{slots: 1}, []string{"issue_comment"}
		ctx, stop = context.WithCancel(t.Context())
		next.adopt(ctx, n)
		next.scale(ctx, nil, given(2, "7"))
		synctest.Wait()
		if h.up() != 2 || next.gate.used != 1 {
			t.Errorf("up %d used %d", h.up(), next.gate.used)
		}
		stop()
		next.wg.Wait()
	})
}

func TestExpressThatHadRoomLetsNobodyPast(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHost()
		w, _ := newWorker(h, Role{Image: "job", Weight: 1, Max: 4})
		w.gate, w.express, w.hurry = &gate{slots: 1}, []string{"issue_comment"}, map[string]time.Time{"7": time.Now()}
		w.scale(t.Context(), nil, stats(1))
		synctest.Wait()
		m := stats(1)
		m.JobStartedMessages = []*scaleset.JobStarted{{RunnerName: w.names()[0], JobMessageBase: scaleset.JobMessageBase{JobID: "7", EventName: "issue_comment"}}}
		w.scale(t.Context(), nil, m)
		if w.gate.used != 0 || len(w.hurry) != 0 {
			t.Errorf("used %d hurry %v", w.gate.used, w.hurry)
		}
		w.scale(t.Context(), nil, stats(3))
		synctest.Wait()
		if h.up() != 2 { // the express one and one in its place
			t.Errorf("up %d", h.up())
		}
		w.scale(t.Context(), nil, stats(0))
		time.Sleep(keepFor)
		w.scale(t.Context(), nil, nil)
		h.endAll()
		w.wg.Wait()
	})
}

func TestQueueConfig(t *testing.T) {
	c := Config{Machine: "m", Owner: "o", Probe: []string{"true"}, Slots: -1, Express: []string{"issue_comment", "pull_request"},
		Roles: map[string]Role{"r": {Image: "i", Weight: -1}}}
	err := c.validate().Error()
	for _, want := range []string{"slots: negative", `express: "pull_request"`, "roles.r: weight"} {
		if !strings.Contains(err, want) {
			t.Errorf("no %q in %s", want, err)
		}
	}
	if slices.Contains(strings.Split(err, " "), `"issue_comment"`) {
		t.Error("issue_comment refused")
	}
}

func TestOneTooManyTakesOneAway(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHost()
		w, _ := newWorker(h, Role{Image: "job", Weight: 1, Max: 2})
		w.gate = &gate{slots: 1}
		w.scale(t.Context(), nil, stats(2)) // one up and idle, one in the queue
		up := w.waiting()
		time.Sleep(2 * spareAfter)
		w.scale(t.Context(), nil, stats(1))
		time.Sleep(keepFor)
		w.scale(t.Context(), nil, nil)
		synctest.Wait()
		if n := w.names(); len(up) != 1 || len(n) != 1 || n[0] == up[0] {
			t.Errorf("the one in the queue was %v, left is %v", up, n)
		}
		if len(w.names()) != 1 || h.up() != 1 {
			t.Errorf("left %v, up %d", w.names(), h.up())
		}
		w.note(stats(0))
		h.endAll()
		w.wg.Wait()
	})
}

func TestExpressIsRememberedWhileTheSetIsFull(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHost()
		w, _ := newWorker(h, Role{Image: "job", Weight: 1})
		w.gate, w.express = &gate{slots: 1}, []string{"issue_comment"}
		w.scale(t.Context(), nil, stats(1))
		synctest.Wait()
		long := w.names()[0]
		w.mark(long, func(r *runner) { r.busy = true })
		w.scale(t.Context(), nil, given(2, "7"))
		for range 6 {
			time.Sleep(5 * time.Minute)
			w.scale(t.Context(), nil, nil)
		}
		if len(w.hurry) != 1 {
			t.Fatalf("hurry %v", w.hurry)
		}
		other := w.gate.hold(1) // the machine is full when the long job ends
		h.set(long, "exited")
		time.Sleep(5 * time.Second)
		w.scale(t.Context(), nil, stats(1))
		synctest.Wait()
		if h.up() != 1 {
			t.Errorf("up %d", h.up())
		}
		w.note(stats(0))
		h.endAll()
		w.wg.Wait()
		w.gate.leave(other)
	})
}

func TestAJobGivenAgainKeepsItsPlace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, g := newHost(), &gate{slots: 1}
		other := g.hold(1)
		early, _ := newWorker(h, Role{Image: "job", Weight: 1})
		late, _ := newWorker(h, Role{Image: "job", Weight: 1})
		early.gate, late.gate, late.set.Repo = g, g, "late"
		early.scale(t.Context(), nil, stats(1))
		first := early.names()[0]
		late.scale(t.Context(), nil, stats(1))
		for range 3 {
			time.Sleep(5 * time.Minute)
			early.scale(t.Context(), nil, takenBack(0, "1"))
			time.Sleep(20 * time.Second)
			early.scale(t.Context(), nil, stats(1))
		}
		g.leave(other)
		synctest.Wait()
		if n := early.names(); len(n) != 1 || n[0] != first || h.up() != 1 || h.state[first] != "running" {
			t.Errorf("early %v, was %s, up %d", n, first, h.up())
		}
		for _, w := range []*worker{early, late} {
			w.scale(t.Context(), nil, stats(0))
			time.Sleep(keepFor)
			w.scale(t.Context(), nil, nil)
		}
		h.endAll()
		early.wg.Wait()
		late.wg.Wait()
	})
}

func TestExpressTakenBackAndGivenInOneMessage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, _ := newWorker(newHost(), Role{Image: "job", Weight: 1})
		w.express = []string{"issue_comment"}
		w.note(given(1, "7"))
		m := takenBack(1, "7")
		m.JobAssignedMessages = given(1, "7").JobAssignedMessages
		w.note(m)
		if len(w.hurry) != 1 {
			t.Error("the job given again waits like any other")
		}
		w.note(takenBack(0, "7"))
		if len(w.hurry) != 0 {
			t.Error("a cancelled job is still in a hurry")
		}
	})
}

func TestEachJobTakenBackHasItsOwnMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, _ := newWorker(newHost(), Role{Image: "job", Weight: 1, Max: 3})
		w.gate = &gate{slots: 1}
		w.gate.hold(1)
		w.scale(t.Context(), nil, stats(3))
		w.scale(t.Context(), nil, takenBack(2, "1")) // cancelled for good
		time.Sleep(keepFor - time.Second)
		w.scale(t.Context(), nil, takenBack(1, "2"))
		time.Sleep(10 * time.Second)
		w.scale(t.Context(), nil, stats(2)) // and given again
		if len(w.names()) != 3 {
			t.Errorf("left %v", w.names())
		}
		time.Sleep(keepFor)
		w.scale(t.Context(), nil, nil)
		if len(w.names()) != 2 || !w.surplus.IsZero() {
			t.Errorf("left %v, surplus since %v", w.names(), w.surplus)
		}
		w.scale(t.Context(), nil, stats(0))
		time.Sleep(keepFor)
		w.scale(t.Context(), nil, nil)
		w.wg.Wait()
	})
}

// heavy is a message about a pull request's job of a run: given to the set, or taken back from it.
func heavy(asked int, run int64, id string, back bool) *scaleset.RunnerScaleSetMessage {
	m := stats(asked)
	j := scaleset.JobMessageBase{JobID: id, WorkflowRunID: run, JobDisplayName: "check", EventName: "pull_request"}
	if back {
		m.JobCompletedMessages = []*scaleset.JobCompleted{{Result: "canceled", JobMessageBase: j}}
	} else {
		m.JobAssignedMessages = []*scaleset.JobAssigned{{JobMessageBase: j}}
	}
	return m
}

// autohubkorea-site, 26.12: every five minutes the merge-gate of the same set took the runner the check stood in the queue
// with, and the check waited anew while the jobs of other sets went by.
func TestAHeavyJobKeepsItsAgeWhenAnExpressOneTakesItsRunner(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, g := newHost(), &gate{slots: 6}
		w, _ := newWorker(h, Role{Image: "job", Weight: 6})
		w.gate, w.express = g, []string{"issue_comment"}
		light := g.enter(1, false, time.Now()) // other sets keep the machine from ever being empty
		w.scale(t.Context(), nil, heavy(1, 7, "a", false))
		time.Sleep(patience - time.Second)
		w.scale(t.Context(), nil, heavy(0, 7, "a", true))
		w.scale(t.Context(), nil, given(1, "gate"))
		synctest.Wait()
		n := w.names()[0]
		if h.up() != 1 {
			t.Fatal("the express job waits")
		}
		m := heavy(1, 7, "b", false) // the check again, under a new id
		m.JobStartedMessages = []*scaleset.JobStarted{{RunnerName: n, JobMessageBase: scaleset.JobMessageBase{JobID: "gate", EventName: "issue_comment"}}}
		m.JobCompletedMessages = []*scaleset.JobCompleted{{RunnerName: n, JobMessageBase: scaleset.JobMessageBase{JobID: "gate", EventName: "issue_comment"}}}
		w.scale(t.Context(), nil, m)
		h.set(n, "exited")
		time.Sleep(5 * time.Second)
		if next := g.enter(1, false, time.Now()); next.granted {
			t.Error("the check has waited its five minutes, and is passed again")
		}
		g.leave(light)
		synctest.Wait()
		if h.up() != 1 {
			t.Error("the check has the machine to itself and does not run")
		}
		start := stats(1)
		start.JobStartedMessages = []*scaleset.JobStarted{{RunnerName: w.names()[0], JobMessageBase: scaleset.JobMessageBase{WorkflowRunID: 7, JobDisplayName: "check", EventName: "pull_request"}}}
		w.note(start)
		if len(w.owed) != 0 {
			t.Errorf("a job that runs is still owed: %v", w.owed)
		}
		w.note(stats(0))
		h.endAll()
		w.wg.Wait()
	})
}

func TestAgeOfTheSet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, _ := newWorker(newHost(), Role{Image: "job"})
		w.express = []string{"issue_comment"}
		w.note(given(1, "gate"))
		time.Sleep(time.Minute)
		if !w.oldest().Equal(time.Now()) {
			t.Error("an express job gives the set an age: it has a way of its own")
		}
		came := time.Now()
		w.note(heavy(1, 7, "a", false))
		time.Sleep(time.Minute)
		w.note(heavy(1, 8, "b", false))
		if !w.oldest().Equal(came) {
			t.Error("not the oldest job's")
		}
		w.note(heavy(1, 7, "a", true)) // cancelled for good, the other goes on waiting
		for range 7 {
			time.Sleep(5 * time.Minute)
			w.note(heavy(1, 8, "b", true))
			w.note(heavy(1, 8, "b", false))
		}
		if !w.oldest().Equal(came.Add(time.Minute)) {
			t.Error("a cancelled job still counts")
		}
		time.Sleep(48 * time.Hour)
		w.note(heavy(1, 8, "b", false)) // run again: the same run and name
		if !w.oldest().Equal(time.Now()) {
			t.Error("a job run again is as old as its first time")
		}
		// After a restart the age is what GitHub knows of the job.
		m := heavy(1, 9, "c", false)
		m.JobAssignedMessages[0].QueueTime = came.Add(-time.Hour)
		w.note(m)
		if !w.oldest().Equal(came.Add(-time.Hour)) {
			t.Error("a restart makes the job young")
		}
	})
}
