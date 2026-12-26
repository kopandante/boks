package ci

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/actions/scaleset"
	"github.com/actions/scaleset/listener"
)

const (
	// spareAfter is how long a runner nobody asked for any more is kept: GitHub takes a job back and gives it again
	// within that time, and the runner is still there for it.
	spareAfter = 2 * time.Minute
	// doneAfter is how long a container may outlive the job GitHub calls ended.
	doneAfter = time.Minute
	// stuckAfter is how long a runner may wait for a job that is there for it. GitHub is asked then: one with a job it
	// refuses to forget, any other never connected and only holds the place.
	stuckAfter = 10 * time.Minute
	// launchIn bounds a launch: one that hangs would count as a runner for good.
	launchIn = 10 * time.Minute
)

// worker keeps as many runners of one set as GitHub asks for.
type worker struct {
	set     Set
	role    Role
	machine string
	probe   []string
	docker  docker
	gate    *gate
	express []string
	log     *slog.Logger
	poll    time.Duration

	mu      sync.Mutex
	hub     hub
	runners map[string]*runner
	desired int
	// hurry are the express jobs that came and have not started yet, by job, and when they came.
	hurry map[string]time.Time
	// owed are the other jobs that came and have not started yet, by run and name: GitHub takes a waiting job back every
	// five minutes and gives it again under a new id.
	owed map[string]owed
	// surplus is since when more runners are there than asked for; zero when not so.
	surplus time.Time
	wg      sync.WaitGroup
}

// owed is a job that waits for a runner.
type owed struct {
	since time.Time // when it came first
	heard time.Time // when GitHub spoke of it last
}

// owedFor is how long a job GitHub is silent about is remembered: one that waits is heard of every few minutes, one that
// was cancelled no more.
const owedFor = 30 * time.Minute

func jobKey(j scaleset.JobMessageBase) string {
	return fmt.Sprintf("%d/%s", j.WorkflowRunID, j.JobDisplayName)
}

// oldest is since when the set waits. A runner is asked for by the set, not by a job, and an express job may take the one
// that stood in the queue: the next one takes over the age of the job still waiting, or a heavy job would start its wait
// anew each time and light ones of other sets pass it for ever.
func (w *worker) oldest() time.Time {
	at := time.Now()
	for key, o := range w.owed {
		if time.Since(o.heard) > owedFor {
			delete(w.owed, key)
		} else if o.since.Before(at) {
			at = o.since
		}
	}
	return at
}

type runner struct {
	// since is when it came up; until then it is still being launched, and nobody may take it away.
	since time.Time
	up    bool
	busy  bool
	// adopted is one an earlier dispatcher started: whether it has a job is not known, GitHub does not tell it again.
	adopted bool
	// ticket is its place in the queue of the machine.
	ticket *ticket
	// done is when GitHub reported the end of its job or forgot it. It takes no other job, and its container is on
	// its way out, but holds its place under the limit until it is gone: some roles share a volume between jobs.
	done time.Time
}

func (w *worker) max() int { return max(w.role.Max, 1) }

// hurryFor is how long an express job may take to start before its message is held to be lost.
const hurryFor = 10 * time.Minute

// keepFor is how long a runner nobody asks for keeps its place in the queue.
const keepFor = time.Minute

// decide compares what GitHub asks for with what is up: how many runners to start and which to try to take away.
func decide(desired, limit int, runners map[string]*runner, now time.Time) (start int, spare []string) {
	alive := 0
	var stuck []string
	for name, r := range runners {
		if !r.done.IsZero() {
			continue
		}
		alive++
		if idle := now.Sub(r.since); r.up && !r.busy && idle > spareAfter {
			spare = append(spare, name)
			if idle > stuckAfter {
				stuck = append(stuck, name)
			}
		}
	}
	want := min(desired, limit)
	if alive <= want {
		return max(min(want-alive, limit-len(runners)), 0), stuck
	}
	sort.Slice(spare, func(i, j int) bool { return runners[spare[i]].since.Before(runners[spare[j]].since) })
	return 0, spare[:min(len(spare), alive-want)]
}

// scale is called with each message of the session, and with nil when a poll brought none.
func (w *worker) scale(ctx context.Context, session listener.Client, m *scaleset.RunnerScaleSetMessage) error {
	if m != nil {
		if len(m.JobAvailableMessages) > 0 {
			ids := make([]int64, 0, len(m.JobAvailableMessages))
			for _, j := range m.JobAvailableMessages {
				ids = append(ids, j.RunnerRequestID)
			}
			if _, err := session.AcquireJobs(ctx, ids); err != nil {
				return fmt.Errorf("acquire jobs: %w", err)
			}
		}
		w.note(m)
	}
	w.reconcile(ctx)
	return nil
}

func (w *worker) note(m *scaleset.RunnerScaleSetMessage) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, j := range m.JobCompletedMessages {
		if r := w.runners[j.RunnerName]; r != nil {
			r.done = time.Now()
		}
		if j.RunnerName == "" {
			w.surplus = time.Now() // each job taken back has its own minute to come again
		}
		delete(w.hurry, j.JobID)
		if o, ok := w.owed[jobKey(j.JobMessageBase)]; ok && j.RunnerName == "" {
			o.heard = time.Now()
			w.owed[jobKey(j.JobMessageBase)] = o
		} else {
			delete(w.owed, jobKey(j.JobMessageBase))
		}
		w.log.Info("job completed", "runner", j.RunnerName, "job", j.JobDisplayName, "run", j.WorkflowRunID, "result", j.Result)
	} // Told of every job that comes, by itself or acquired. One that waits for five minutes GitHub takes back and gives
	// again: that is "completed" with no runner, and "assigned" after it, at times in one message.
	for _, j := range m.JobAssignedMessages {
		if slices.Contains(w.express, j.EventName) {
			if w.hurry == nil {
				w.hurry = map[string]time.Time{}
			}
			w.hurry[j.JobID] = time.Now()
		} else {
			if w.owed == nil {
				w.owed = map[string]owed{}
			}
			o, ok := w.owed[jobKey(j.JobMessageBase)]
			if !ok || time.Since(o.heard) > owedFor {
				o.since = time.Now()
				// Known to GitHub for longer when this dispatcher has just started.
				if !j.QueueTime.IsZero() && j.QueueTime.Before(o.since) {
					o.since = j.QueueTime
				}
			}
			o.heard = time.Now()
			w.owed[jobKey(j.JobMessageBase)] = o
		}
		w.log.Info("job assigned", "event", j.EventName, "id", j.JobID, "job", j.JobDisplayName, "run", j.WorkflowRunID, "queued", j.QueueTime)
	}
	for _, j := range m.JobStartedMessages {
		if r := w.runners[j.RunnerName]; r != nil {
			r.busy = true
			// GitHub gives a runner any job of its set, so only now is it known what the runner counts for.
			if slices.Contains(w.express, j.EventName) {
				w.gate.weigh(r.ticket, 0)
			} else {
				w.gate.weigh(r.ticket, w.role.Weight)
			}
		}
		delete(w.hurry, j.JobID)
		delete(w.owed, jobKey(j.JobMessageBase))
		w.log.Info("job started", "runner", j.RunnerName, "job", j.JobDisplayName, "run", j.WorkflowRunID)
	}

	if m.Statistics != nil {
		w.desired = m.Statistics.TotalAssignedJobs
	}
}

func (w *worker) reconcile(ctx context.Context) {
	w.mu.Lock()
	w.drop()
	start, spare := decide(w.desired, w.max(), w.runners, time.Now())
	if !w.surplus.IsZero() { // one in the queue goes before one that is up, only not yet
		spare = spare[:max(len(spare)-len(w.waiting()), 0)]
	}
	if start > 0 || len(spare) > 0 {
		w.log.Info("scale", "asked", w.desired, "up", len(w.runners), "start", start, "spare", len(spare))
	}
	tickets := map[string]*ticket{}
	for range start {
		name := runnerName(w.machine, w.set.Repo)
		tickets[name] = w.gate.enter(w.role.Weight, w.role.First, w.oldest())
		w.runners[name] = &runner{since: time.Now(), ticket: tickets[name]}
	}
	w.pass()
	h := w.hub
	w.mu.Unlock()

	for name, t := range tickets {
		w.wg.Go(func() {
			asked := time.Now()
			select {
			case <-t.ready:
			case <-t.gone:
				w.log.Info("no longer asked for", "runner", name, "waited", time.Since(asked).Round(time.Second).String())
				return
			case <-ctx.Done():
				if !w.gate.quit(t) {
					w.gate.leave(t)
				}
				return
			}
			w.log.Info("launch", "runner", name, "waited", time.Since(asked).Round(time.Second).String())
			if err := w.launch(ctx, h, name); err != nil {
				w.log.Error("runner not started", "runner", name, "err", err)
				w.finish(ctx, name)
				return
			}
			w.mark(name, func(r *runner) { r.since, r.up = time.Now(), true })
			w.watch(ctx, name)
		})
	}
	for _, name := range spare {
		// GitHub refuses to forget a runner that has a job; only then is it known to be free to stop.
		switch err := h.Remove(ctx, name); {
		case errors.Is(err, errBusy):
			// Not marked busy: the end of the job may have been missed, so it is asked about again later.
			w.mark(name, func(r *runner) { r.since = time.Now() })
		case err != nil:
			w.log.Error("spare runner not removed", "runner", name, "err", err)
		default:
			w.log.Info("spare runner removed", "runner", name)
			w.mark(name, func(r *runner) { r.done = time.Now() })
			kill, cancel := context.WithTimeout(ctx, 30*time.Second)
			if _, err := w.docker(kill, nil, "kill", name); err != nil {
				w.log.Warn("spare runner's container", "runner", name, "err", err)
			}
			cancel()
		}
	}
}

// waiting are the runners still in the queue, the newest first.
func (w *worker) waiting() (names []string) {
	for name, r := range w.runners {
		if w.gate.waits(r.ticket) {
			names = append(names, name)
		}
	}
	sort.Slice(names, func(i, j int) bool { return w.runners[names[i]].since.After(w.runners[names[j]].since) })
	return names
}

// drop takes out of the queue the runners nobody asks for any more. Not at once: a job GitHub takes back to give it again
// is not asked for in between, and its runner would go to the end of the queue every five minutes.
func (w *worker) drop() {
	alive := 0
	for _, r := range w.runners {
		if r.done.IsZero() {
			alive++
		}
	}
	if alive <= w.desired {
		w.surplus = time.Time{}
		return
	}
	if w.surplus.IsZero() {
		w.surplus = time.Now()
	}
	if time.Since(w.surplus) < keepFor {
		return
	}
	for _, name := range w.waiting() {
		// The end of another set's job may have let it in since: then it is on its way up, and decide sees to it.
		if alive > w.desired && w.gate.quit(w.runners[name].ticket) {
			alive--
			delete(w.runners, name)
		}
	}
	if alive <= w.desired {
		w.surplus = time.Time{}
	}
}

// pass lets a runner past the queue for every express job that no free runner is there for. An adopted one is not held to
// be free: it most likely has a job, and the express one would wait for it to end.
func (w *worker) pass() {
	waiting, free := w.waiting(), 0
	for _, r := range w.runners {
		if r.done.IsZero() && !r.busy && !r.adopted {
			free++
		}
	}
	free -= len(waiting)
	for id, came := range w.hurry {
		if free == 0 && len(w.runners) >= w.max() {
			w.hurry[id] = time.Now() // the set is full: the job had no chance to start
		} else if time.Since(came) > hurryFor {
			delete(w.hurry, id)
		}
	}
	for _, name := range waiting {
		if len(w.hurry) > free {
			free++
			w.gate.weigh(w.runners[name].ticket, 0)
		}
	}
}

func (w *worker) mark(name string, set func(*runner)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if r := w.runners[name]; r != nil {
		set(r)
	}
}

// runnerName is a new one each time: GitHub may still remember the runner of a request whose answer was lost.
func runnerName(machine, repo string) string {
	b := make([]byte, 4)
	rand.Read(b)
	return fmt.Sprintf("%.16s-%.36s-%s", machine, repo, hex.EncodeToString(b))
}

func (w *worker) launch(ctx context.Context, h hub, name string) error {
	ctx, cancel := context.WithTimeout(ctx, launchIn)
	defer cancel()
	if len(w.probe) > 0 {
		cmd := exec.CommandContext(ctx, w.probe[0], w.probe[1:]...)
		cmd.WaitDelay = waitDelay
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("probe: %w: %s", err, strings.TrimSpace(string(out)))
		}
	}
	if err := w.docker.prepare(ctx, name, w.set, w.role); err != nil {
		return err
	}
	// Last: a runner is registered only once everything its job needs is up.
	jit, err := h.JIT(ctx, name)
	if err != nil {
		return fmt.Errorf("jit config: %w", err)
	}
	return w.docker.start(ctx, name, w.set, w.role, jit)
}

// watch waits for the job's container to end and clears up. A sidecar that died takes the job with it: a check whose
// database is gone would only wait for its timeout. When ctx ends the job goes on, for the next dispatcher to adopt.
func (w *worker) watch(ctx context.Context, name string) {
	// What the job came up with, not what its role lists now: an adopted job may be of an earlier config.
	sidecars := map[string]bool{}
	for down := 0; down < 2; {
		if !sleep(ctx, w.poll) {
			return
		}
		ask, cancel := context.WithTimeout(ctx, time.Minute)
		parts, err := w.docker.parts(ask, name)
		cancel()
		if err != nil {
			if ctx.Err() == nil {
				w.log.Warn("docker does not answer", "runner", name, "err", err)
			}
			continue
		}
		if parts[partJob] != "running" || w.overdue(name) {
			break
		}
		for p := range parts {
			sidecars[p] = true
		}
		before := down
		for p := range sidecars {
			if parts[p] != "running" {
				w.log.Warn("sidecar is down", "runner", name, "sidecar", p)
				down = before + 1
			}
		}
		if down == before {
			down = 0
		}
	}
	w.finish(ctx, name)
}

func (w *worker) overdue(name string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	r := w.runners[name]
	return r != nil && !r.done.IsZero() && time.Since(r.done) > doneAfter
}

// finish removes what is left of a runner, and tries until it is gone: nobody else knows of it before the next start.
func (w *worker) finish(ctx context.Context, name string) {
	for wait := w.poll; ; wait = min(2*wait, time.Minute) {
		// A stop does not cut it off, or it would leave more behind.
		rm, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		err := w.docker.remove(rm, name)
		cancel()
		if err == nil {
			break
		}
		w.log.Error("containers left", "runner", name, "err", err)
		if !sleep(ctx, wait) {
			return
		}
	}
	w.mu.Lock()
	r := w.runners[name]
	told := r != nil && !r.done.IsZero()
	delete(w.runners, name)
	w.mu.Unlock()
	if r != nil {
		w.gate.leave(r.ticket)
	}
	w.log.Info("runner gone", "runner", name)
	// The end of its job is in w.desired already, so what is still asked for had no place until now. A runner GitHub
	// has not reported on yet would be counted there still; its message comes and starts the next.
	if told && ctx.Err() == nil {
		w.reconcile(ctx)
	}
	w.forget(ctx, name)
}

// forget unregisters a runner that ended without a job. After a start the set may not be connected yet.
func (w *worker) forget(ctx context.Context, name string) {
	for range 24 {
		w.mu.Lock()
		h := w.hub
		w.mu.Unlock()
		if h != nil {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			if err := h.Remove(ctx, name); err != nil && !errors.Is(err, errBusy) {
				w.log.Warn("registration left", "runner", name, "err", err)
			}
			return
		}
		if !sleep(ctx, 5*time.Second) {
			return
		}
	}
	w.log.Warn("registration left: the set did not connect", "runner", name)
}

// adopt takes over a job an earlier dispatcher started. One whose container never started is cleared up.
func (w *worker) adopt(ctx context.Context, name string) {
	w.mu.Lock()
	w.runners[name] = &runner{since: time.Now(), up: true, adopted: true, ticket: w.gate.hold(w.role.Weight)}
	w.mu.Unlock()
	w.log.Info("adopted", "runner", name)
	w.wg.Go(func() { w.watch(ctx, name) })
}

// retire sees off what was left of a set that is no longer in the config: its jobs end, its idle runners go.
func (w *worker) retire(ctx context.Context) {
	for sleep(ctx, time.Minute) {
		w.mu.Lock()
		n := len(w.runners)
		w.mu.Unlock()
		if n == 0 {
			return
		}
		w.reconcile(ctx)
	}
}
