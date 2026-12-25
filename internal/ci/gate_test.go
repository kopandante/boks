package ci

import (
	"context"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/actions/scaleset"
	"github.com/actions/scaleset/listener"
)

func TestGateOrder(t *testing.T) {
	g := &gate{slots: 3}
	a := g.enter(2, false)
	heavy := g.enter(3, false)
	light := g.enter(1, false)
	main := g.enter(1, true)
	free := g.enter(0, false)
	if !a.granted || heavy.granted || light.granted || !main.granted == (g.used == 3) || !free.granted {
		t.Fatalf("a %v heavy %v light %v main %v free %v used %d", a.granted, heavy.granted, light.granted, main.granted, free.granted, g.used)
	}
	g.leave(a)
	g.leave(main)
	if !heavy.granted || light.granted {
		t.Error("the light one slipped past the heavy one")
	}
	g.leave(heavy)
	g.leave(heavy) // twice is once
	if !light.granted || g.used != 1 {
		t.Errorf("light %v used %d", light.granted, g.used)
	}
	huge := g.enter(9, false)
	g.leave(light)
	if !huge.granted {
		t.Error("a job heavier than the machine waits for ever")
	}
}

func TestGateGivesUpAndHoldsOver(t *testing.T) {
	g := &gate{slots: 1}
	up := g.hold(1)
	second := g.hold(1) // adopted: it runs, room or not
	quits, next := g.enter(1, false), g.enter(1, false)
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

// taker is a session that gets every job it asks for.
type taker struct {
	listener.Client
	only int64 // 0 is all
}

func (s taker) AcquireJobs(_ context.Context, ids []int64) ([]int64, error) {
	if s.only != 0 {
		return []int64{s.only}, nil
	}
	return ids, nil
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
		// The message that offers a job does not count it yet; the next one does.
		offer := stats(1)
		offer.JobAvailableMessages = []*scaleset.JobAvailable{{JobMessageBase: scaleset.JobMessageBase{RunnerRequestID: 7, EventName: "issue_comment"}}}
		w.scale(t.Context(), taker{}, offer)
		synctest.Wait()
		w.scale(t.Context(), nil, stats(2))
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
			m.JobStartedMessages = []*scaleset.JobStarted{{RunnerName: first, JobMessageBase: scaleset.JobMessageBase{RunnerRequestID: 3, EventName: event}}}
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

func TestExpressThatHadRoomLetsNobodyPast(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHost()
		w, _ := newWorker(h, Role{Image: "job", Weight: 1, Max: 4})
		w.gate, w.express, w.hurry = &gate{slots: 1}, []string{"issue_comment"}, map[int64]time.Time{7: time.Now()}
		w.scale(t.Context(), nil, stats(1))
		synctest.Wait()
		m := stats(1)
		m.JobStartedMessages = []*scaleset.JobStarted{{RunnerName: w.names()[0], JobMessageBase: scaleset.JobMessageBase{RunnerRequestID: 7, EventName: "issue_comment"}}}
		w.scale(t.Context(), nil, m)
		if w.gate.used != 0 || len(w.hurry) != 0 {
			t.Errorf("used %d hurry %v", w.gate.used, w.hurry)
		}
		w.scale(t.Context(), nil, stats(3))
		synctest.Wait()
		if h.up() != 2 { // the express one and one in its place
			t.Errorf("up %d", h.up())
		}
		w.note(stats(0))
		w.reconcile(t.Context())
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
		time.Sleep(2 * spareAfter)
		w.scale(t.Context(), nil, stats(1))
		synctest.Wait()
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
		offer := stats(2)
		for _, id := range []int64{7, 8} { // GitHub gives 7 alone
			offer.JobAvailableMessages = append(offer.JobAvailableMessages, &scaleset.JobAvailable{JobMessageBase: scaleset.JobMessageBase{RunnerRequestID: id, EventName: "issue_comment"}})
		}
		w.scale(t.Context(), taker{only: 7}, offer)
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
