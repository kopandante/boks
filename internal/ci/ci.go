package ci

import (
	"context"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/actions/scaleset"
	"github.com/actions/scaleset/listener"
)

// Run serves the sets of c until ctx ends. The jobs that run then go on; the next Run adopts them.
func Run(ctx context.Context, c *Config, log *slog.Logger) error {
	appID, err := os.ReadFile(c.App.ID)
	if err != nil {
		return err
	}
	key, err := os.ReadFile(c.App.Key)
	if err != nil {
		return err
	}
	d := docker(dockerCLI)
	build := func() {
		log.Info("building the images")
		// Bounded: until the first build ends no set is served.
		ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
		defer cancel()
		if err := d.build(ctx, c.Images); err != nil {
			log.Error("images", "err", err)
		}
	}
	build()

	g := &gate{slots: c.Slots}
	if m := c.Memory; m != nil {
		m.meminfo = "/proc/meminfo"
		if err := m.fits(c.Roles); err != nil {
			return err
		}
		g.room = func(weight, fresh int) bool {
			ok, err := m.room(weight, fresh)
			if err != nil {
				log.Error("memory", "err", err)
			}
			return ok
		}
	}
	workers := map[string]*worker{}
	for _, s := range c.Sets {
		workers[s.String()] = &worker{set: s, role: c.Roles[s.Role], machine: c.Machine, probe: c.Probe, docker: d, gate: g, express: c.Express,
			log: log.With("set", s.String()), poll: 3 * time.Second, runners: map[string]*runner{}}
	}
	ask, cancel := context.WithTimeout(ctx, time.Minute)
	left, err := d.jobs(ask)
	cancel()
	if err != nil {
		return err
	}
	var retired []*worker
	for name, set := range left {
		w := workers[set]
		if w == nil {
			repo, label, _ := strings.Cut(set, "/")
			w = &worker{set: Set{Repo: repo, Label: label}, docker: d, gate: g, log: log.With("set", set), poll: 3 * time.Second, runners: map[string]*runner{}}
			if w.hub, err = newScaleSet(c, w.set, strings.TrimSpace(string(appID)), string(key), slog.New(slog.DiscardHandler)); err != nil {
				return err
			}
			workers[set] = w
			retired = append(retired, w)
		}
		w.adopt(ctx, name)
	}

	polls := &polls{last: map[Set]time.Time{}}
	for _, s := range c.Sets { // a set that never connects must grow old in the metric, not be absent from it
		polls.seen(s)
	}
	var wg sync.WaitGroup
	for _, w := range retired {
		wg.Go(func() { w.retire(ctx) })
	}
	for i, s := range c.Sets {
		w := workers[s.String()]
		wg.Go(func() {
			// Spread out: GitHub limits bursts of an App, and a start opens a session for every set.
			if !sleep(ctx, time.Duration(i)*300*time.Millisecond) {
				return
			}
			w.serve(ctx, c, strings.TrimSpace(string(appID)), string(key), polls)
		})
	}
	wg.Go(func() {
		for sleep(ctx, 24*time.Hour) {
			build()
		}
	})
	if c.Memory != nil {
		wg.Go(func() {
			var said time.Time
			for sleep(ctx, 5*time.Second) {
				if n := g.look(); n > 0 && time.Since(said) >= 5*time.Minute {
					log.Info("jobs wait for a place or for memory", "jobs", n)
					said = time.Now()
				}
			}
		})
	}
	if c.Metrics != "" {
		wg.Go(func() {
			for sleep(ctx, 15*time.Second) {
				if err := polls.write(c.Metrics); err != nil {
					log.Error("metrics", "err", err)
				}
			}
		})
	}
	wg.Wait()
	for _, w := range workers {
		w.wg.Wait()
	}
	return nil
}

// serve keeps the session of one set open. A failure is this set's alone: it waits and connects again.
func (w *worker) serve(ctx context.Context, c *Config, appID, key string, p *polls) {
	const first, last = 5 * time.Second, 2 * time.Minute
	wait := first
	for ctx.Err() == nil {
		began := time.Now()
		err := func() error {
			s, err := connect(ctx, c, w.set, appID, key, slog.New(slog.DiscardHandler))
			if err != nil {
				return err
			}
			w.mu.Lock()
			w.hub = s
			w.mu.Unlock()
			polled := false
			return s.listen(ctx, w.machine, w.max(), func(ctx context.Context, l listener.Client, m *scaleset.RunnerScaleSetMessage) error {
				if polled { // the first call comes with the session, before any poll
					p.seen(w.set)
				}
				polled = true
				return w.scale(ctx, l, m)
			})
		}()
		if ctx.Err() != nil {
			return
		}
		if time.Since(began) > last {
			wait = first
		}
		w.log.Error("session lost", "err", err, "again in", wait.String())
		sleep(ctx, wait+rand.N(wait/2))
		wait = min(wait*2, last)
	}
}

func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// polls remembers when GitHub last answered each set.
type polls struct {
	mu   sync.Mutex
	last map[Set]time.Time
}

func (p *polls) seen(s Set) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.last[s] = time.Now()
}

func (p *polls) write(path string) error {
	var b strings.Builder
	b.WriteString("# HELP boks_ci_poll_timestamp_seconds When GitHub last answered the poll of a scale set.\n# TYPE boks_ci_poll_timestamp_seconds gauge\n")
	p.mu.Lock()
	for s, t := range p.last {
		fmt.Fprintf(&b, "boks_ci_poll_timestamp_seconds{repo=%q,label=%q} %d\n", s.Repo, s.Label, t.Unix())
	}
	p.mu.Unlock()
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".tmp")
	if err := os.WriteFile(tmp, []byte(b.String()), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
