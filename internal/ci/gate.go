package ci

import (
	"slices"
	"sync"
	"time"
)

// gate is the queue of the whole machine. A job waits in it before anything of its own is up: GitHub still calls it
// queued, so the wait does not eat the timeout-minutes of the job, and a waiting job takes no memory or disk.
type gate struct {
	mu    sync.Mutex
	slots int // 0 is no limit
	// room is whether the machine can take weight more next to the fresh, those let in lately; nil is always.
	room  func(weight, fresh int) bool
	fresh []*ticket
	used  int
	queue []*ticket
}

// ticket is the place of one runner. Its fields belong to the gate's lock.
type ticket struct {
	weight  int
	first   bool
	granted bool
	since   time.Time     // since when its job waits, then when it was granted
	ready   chan struct{} // closed once granted
	gone    chan struct{} // closed once it left the queue without a place
}

// enter puts a runner in the queue. One that is first goes before all that are not; among its equals it stands where its
// job, waiting since then, would.
func (g *gate) enter(weight int, first bool, since time.Time) *ticket {
	g.mu.Lock()
	defer g.mu.Unlock()
	t := &ticket{weight: weight, first: first, since: since, ready: make(chan struct{}), gone: make(chan struct{})}
	if g.slots > 0 {
		t.weight = min(weight, g.slots) // a job heavier than the machine runs alone, it does not wait for ever
	}
	at := slices.IndexFunc(g.queue, func(q *ticket) bool {
		if q.first != first {
			return first
		}
		return q.since.After(since)
	})
	if at < 0 {
		at = len(g.queue)
	}
	g.queue = slices.Insert(g.queue, at, t)
	g.pump()
	return t
}

// hold is the ticket of a runner that is up already: it counts even when there is no room.
func (g *gate) hold(weight int) *ticket {
	g.mu.Lock()
	defer g.mu.Unlock()
	t := &ticket{weight: weight, ready: make(chan struct{}), gone: make(chan struct{})}
	g.grant(t)
	return t
}

func (g *gate) grant(t *ticket) {
	t.granted = true
	g.renew(t)
	g.used += t.weight
	close(t.ready)
}

// renew starts the time a job is given to take its memory.
func (g *gate) renew(t *ticket) {
	t.since = time.Now()
	if g.room != nil && !slices.Contains(g.fresh, t) {
		g.fresh = append(g.fresh, t)
	}
}

// patience is how long the jobs behind may pass one that has no room yet. Then they stop, and what is freed is kept
// for it: without the first a heavy job idles the machine, without the second light ones keep it waiting for ever.
// One that is first is not passed at all.
const patience = 5 * time.Minute

// pump lets in what has room, in the order of the queue. What takes no place does not wait for one.
func (g *gate) pump() {
	g.queue = slices.DeleteFunc(g.queue, func(t *ticket) bool {
		if t.weight == 0 {
			g.grant(t)
		}
		return t.granted
	})
	for i := 0; i < len(g.queue); {
		t := g.queue[i]
		switch {
		case (g.slots == 0 || g.used+t.weight <= g.slots) && (g.room == nil || g.room(t.weight, g.unsettled())):
			g.grant(t)
			g.queue = slices.Delete(g.queue, i, i+1)
		case t.first || time.Since(t.since) >= patience:
			return
		default:
			i++
		}
	}
}

// unsettled is the weight of the jobs that may not have taken their memory yet. One that left weighs nothing.
func (g *gate) unsettled() (weight int) {
	g.fresh = slices.DeleteFunc(g.fresh, func(t *ticket) bool { return t.weight == 0 || time.Since(t.since) >= settles })
	for _, t := range g.fresh {
		weight += t.weight
	}
	return weight
}

// look lets in what has got room since: memory is freed by others too, and nobody tells the gate. It returns how
// many still wait.
func (g *gate) look() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.pump()
	return len(g.queue)
}

// quit takes a runner out of the queue. It is false when the runner has been let in already.
func (g *gate) quit(t *ticket) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	i := slices.Index(g.queue, t)
	if i < 0 {
		return false
	}
	g.queue = slices.Delete(g.queue, i, i+1)
	close(t.gone)
	g.pump()
	return true
}

// leave gives back the place of a runner that was let in.
func (g *gate) leave(t *ticket) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if t.granted {
		g.used -= t.weight
		t.weight = 0
	}
	g.pump()
}

// weigh changes what a runner counts for. One that comes to nothing stops waiting; one that is up is not stopped when
// the new weight has no room.
func (g *gate) weigh(t *ticket, weight int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if t.granted {
		g.used += weight - t.weight
		g.renew(t) // the job starts now, its runner may have been up for long
	}
	t.weight = weight
	g.pump()
}

func (g *gate) waits(t *ticket) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Contains(g.queue, t)
}
