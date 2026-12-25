package ci

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/actions/scaleset"
)

func TestDecide(t *testing.T) {
	now := time.Now()
	fresh, old := now.Add(-time.Second), now.Add(-time.Hour)
	for name, c := range map[string]struct {
		desired, limit int
		up             map[string]*runner
		start          int
		spare          []string
	}{
		"nothing asked":                 {0, 2, nil, 0, nil},
		"asked":                         {1, 2, nil, 1, nil},
		"up to the limit":               {5, 2, nil, 2, nil},
		"one is on its way":             {1, 2, map[string]*runner{"a": {since: fresh}}, 0, nil},
		"a finished one takes no job":   {1, 2, map[string]*runner{"a": {up: true, since: old, busy: true, done: now}}, 1, nil},
		"still launching, not spare":    {0, 1, map[string]*runner{"a": {since: old}}, 0, nil},
		"waits too long for its job":    {1, 1, map[string]*runner{"a": {up: true, since: now.Add(-time.Hour)}}, 0, []string{"a"}},
		"busy is never stuck":           {1, 1, map[string]*runner{"a": {up: true, busy: true, since: now.Add(-time.Hour)}}, 0, nil},
		"it still holds its place":      {1, 1, map[string]*runner{"a": {up: true, since: old, busy: true, done: now}}, 0, nil},
		"cancelled before it started":   {0, 2, map[string]*runner{"a": {up: true, since: old}}, 0, []string{"a"}},
		"a fresh spare is kept":         {0, 2, map[string]*runner{"a": {since: fresh}}, 0, nil},
		"a busy one is not spare":       {0, 2, map[string]*runner{"a": {up: true, since: old, busy: true}}, 0, nil},
		"no more spares than too many":  {1, 2, map[string]*runner{"a": {up: true, since: old}, "b": {up: true, since: old.Add(-time.Hour)}}, 0, []string{"b"}},
		"the busy one is what is asked": {1, 2, map[string]*runner{"a": {up: true, since: old, busy: true}, "b": {up: true, since: old}}, 0, []string{"b"}},
	} {
		start, spare := decide(c.desired, c.limit, c.up, now)
		if start != c.start || !slices.Equal(spare, c.spare) {
			t.Errorf("%s: start %d spare %v, want %d %v", name, start, spare, c.start, c.spare)
		}
	}
}

// host is a docker with containers in memory.
type host struct {
	mu    sync.Mutex
	state map[string]string            // container -> state
	label map[string]map[string]string // container or volume -> labels
	log   []string
	fail  string // a command that starts with it fails
	jit   string
}

func newHost() *host {
	return &host{state: map[string]string{}, label: map[string]map[string]string{}}
}

func (h *host) run(_ context.Context, stdin io.Reader, args ...string) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	line := strings.Join(args, " ")
	h.log = append(h.log, line)
	if h.fail != "" && strings.HasPrefix(line, h.fail) {
		return "", errors.New("refused")
	}
	labels := map[string]string{}
	name, filter := "", ""
	for i, a := range args {
		switch a {
		case "--label":
			k, v, _ := strings.Cut(args[i+1], "=")
			labels[k] = v
		case "--name":
			name = args[i+1]
		case "--filter":
			filter = strings.TrimPrefix(args[i+1], "label=")
		}
	}
	match := func(c string) bool {
		k, v, exact := strings.Cut(filter, "=")
		got, ok := h.label[c][k]
		return ok && (!exact || got == v)
	}
	var out []string
	switch args[0] {
	case "run", "create":
		h.state[name], h.label[name] = map[string]string{"run": "running", "create": "created"}[args[0]], labels
	case "cp":
		b, _ := io.ReadAll(stdin)
		h.jit = string(b)
	case "start":
		h.state[args[1]] = "running"
	case "kill":
		h.state[args[1]] = "exited"
	case "rm":
		for _, c := range args[2:] {
			delete(h.state, c)
			delete(h.label, c)
		}
	case "ps":
		for c, s := range h.state {
			if !match(c) {
				continue
			}
			switch {
			case slices.Contains(args, "-aq"):
				out = append(out, c)
			case strings.Contains(line, "State"):
				out = append(out, h.label[c][labelPart]+" "+s)
			default:
				out = append(out, h.label[c][labelJob]+" "+h.label[c][labelSet])
			}
		}
	case "volume":
		switch args[1] {
		case "create":
			h.label[args[len(args)-1]] = labels
		case "rm":
			for _, v := range args[3:] {
				delete(h.label, v)
			}
		case "ls":
			for v := range h.label {
				if _, container := h.state[v]; container || !match(v) {
					continue
				}
				if slices.Contains(args, "-q") {
					out = append(out, v)
				} else {
					out = append(out, h.label[v][labelJob]+" "+h.label[v][labelSet])
				}
			}
		}
	}
	return strings.Join(out, "\n"), nil
}

func (h *host) set(container, state string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.state[container] = state
}

func (h *host) left() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var l []string
	for n := range h.label {
		l = append(l, n)
	}
	slices.Sort(l)
	return l
}

type fakeHub struct {
	mu   sync.Mutex
	reg  map[string]bool
	busy bool
}

func (f *fakeHub) JIT(_ context.Context, name string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reg[name] = true
	return "secret-jit", nil
}

func (f *fakeHub) Remove(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.busy && f.reg[name] {
		return errBusy
	}
	delete(f.reg, name)
	return nil
}

var withPG = Role{Image: "job", Run: []string{"--network", "container:{job}-pg"}, Max: 2,
	Volumes:  map[string][]string{"sock": {"--opt", "type=tmpfs"}},
	Sidecars: []Sidecar{{Name: "pg", Image: "postgres", Ready: []string{"pg_isready"}}}}

func newWorker(h *host, r Role) (*worker, *fakeHub) {
	f := &fakeHub{reg: map[string]bool{}}
	return &worker{set: Set{Repo: "app", Label: "ci"}, role: r, machine: "m", docker: h.run, hub: f, gate: &gate{},
		log: slog.New(slog.DiscardHandler), poll: time.Second, runners: map[string]*runner{}}, f
}

func stats(assigned int) *scaleset.RunnerScaleSetMessage {
	return &scaleset.RunnerScaleSetMessage{Statistics: &scaleset.RunnerScaleSetStatistic{TotalAssignedJobs: assigned}}
}

func (w *worker) names() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var n []string
	for name := range w.runners {
		n = append(n, name)
	}
	return n
}

func TestJobLeavesNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHost()
		w, hub := newWorker(h, withPG)
		w.scale(t.Context(), nil, stats(1))
		synctest.Wait()
		w.scale(t.Context(), nil, stats(1)) // the same news again starts no second one
		w.scale(t.Context(), nil, nil)
		synctest.Wait()
		names := w.names()
		if len(names) != 1 || !hub.reg[names[0]] {
			t.Fatalf("runners %v, registered %v", names, hub.reg)
		}
		n := names[0]
		if got := h.left(); !slices.Equal(got, []string{n, n + "-pg", n + "-sock"}) {
			t.Fatalf("up: %v", got)
		}
		if !strings.Contains(h.jit, "secret-jit") {
			t.Error("the config did not reach the container")
		}
		for _, l := range h.log {
			if strings.Contains(l, "secret-jit") {
				t.Errorf("the config is in a command line: %s", l)
			}
		}
		h.set(n, "exited")
		w.scale(t.Context(), nil, stats(0))
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if got := h.left(); len(got) != 0 || len(hub.reg) != 0 || len(w.names()) != 0 {
			t.Errorf("left: %v, registered %v, runners %v", got, hub.reg, w.names())
		}
	})
}

func TestNextJobStartsOnceThereIsRoom(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHost()
		w, _ := newWorker(h, Role{Image: "job"})
		w.scale(t.Context(), nil, stats(1))
		synctest.Wait()
		first := w.names()[0]
		m := stats(1)
		m.JobCompletedMessages = []*scaleset.JobCompleted{{RunnerName: first}}
		w.scale(t.Context(), nil, m)
		synctest.Wait()
		if n := w.names(); !slices.Equal(n, []string{first}) {
			t.Errorf("over the limit: %v", n)
		}
		time.Sleep(doneAfter + 5*time.Second) // the container does not end by itself, and no message comes
		synctest.Wait()
		if n := w.names(); len(n) != 1 || n[0] == first {
			t.Errorf("runners %v, the first was %s", n, first)
		}
		for _, n := range w.names() {
			h.set(n, "exited")
		}
		w.wg.Wait()
	})
}

func TestCancelledJobsRunnerGoesUnlessItGotAnother(t *testing.T) {
	for _, busy := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			h := newHost()
			w, hub := newWorker(h, withPG)
			w.scale(t.Context(), nil, stats(1))
			synctest.Wait()
			hub.busy = busy
			w.scale(t.Context(), nil, stats(0))
			time.Sleep(spareAfter + time.Second)
			w.scale(t.Context(), nil, nil)
			time.Sleep(5 * time.Second)
			synctest.Wait()
			if up := len(h.left()) > 0; up != busy {
				t.Errorf("busy %v: left %v", busy, h.left())
			}
			for _, n := range w.names() {
				h.set(n, "exited")
			}
			w.wg.Wait()
		})
	}
}

func TestDeadSidecarStopsTheJob(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHost()
		w, _ := newWorker(h, withPG)
		w.scale(t.Context(), nil, stats(1))
		synctest.Wait()
		h.set(w.names()[0]+"-pg", "exited")
		w.wg.Wait()
		if got := h.left(); len(got) != 0 {
			t.Errorf("left: %v", got)
		}
	})
}

func TestAdoptedJobIsNotHeldToTheNewRole(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHost()
		ctx, stop := context.WithCancel(t.Context())
		w, _ := newWorker(h, withPG)
		w.scale(ctx, nil, stats(1))
		synctest.Wait()
		n := w.names()[0]
		stop()
		w.wg.Wait()
		role := withPG
		role.Sidecars = append(slices.Clone(role.Sidecars), Sidecar{Name: "redis", Image: "redis"})
		next, _ := newWorker(h, role)
		next.adopt(t.Context(), n)
		time.Sleep(time.Minute)
		synctest.Wait()
		if len(h.left()) != 3 {
			t.Errorf("the job was taken down: %v", h.left())
		}
		h.set(n+"-pg", "exited") // its own sidecar still counts
		next.wg.Wait()
		if got := h.left(); len(got) != 0 {
			t.Errorf("left: %v", got)
		}
	})
}

func TestRemovalIsTriedUntilItWorks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHost()
		w, _ := newWorker(h, withPG)
		w.scale(t.Context(), nil, stats(1))
		synctest.Wait()
		h.mu.Lock()
		h.fail = "rm"
		h.mu.Unlock()
		h.set(w.names()[0], "exited")
		time.Sleep(10 * time.Minute)
		if len(w.names()) != 1 {
			t.Error("forgotten with its containers up")
		}
		h.mu.Lock()
		h.fail = ""
		h.mu.Unlock()
		w.wg.Wait()
		if got := h.left(); len(got) != 0 {
			t.Errorf("left: %v", got)
		}
	})
}

func TestSetThatNeverConnectedIsInTheMetric(t *testing.T) {
	p := &polls{last: map[Set]time.Time{}}
	p.seen(Set{Repo: "app", Label: "ci"})
	f := filepath.Join(t.TempDir(), "ci.prom")
	if err := p.write(f); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(f)
	if !strings.Contains(string(b), `boks_ci_poll_timestamp_seconds{repo="app",label="ci"} `) {
		t.Errorf("%s", b)
	}
}

func TestFailedStartLeavesNothingAndIsTriedAgain(t *testing.T) {
	for _, fail := range []string{"volume create", "run", "exec", "create", "cp", "start"} {
		synctest.Test(t, func(t *testing.T) {
			h := newHost()
			h.fail = fail
			w, hub := newWorker(h, withPG)
			w.scale(t.Context(), nil, stats(1))
			w.wg.Wait()
			if got := h.left(); len(got) != 0 || len(hub.reg) != 0 {
				t.Errorf("%s: left %v, registered %v", fail, got, hub.reg)
			}
			h.mu.Lock()
			h.fail = ""
			h.mu.Unlock()
			w.scale(t.Context(), nil, nil) // the next poll brings no news, the job still waits
			synctest.Wait()
			if len(w.names()) != 1 {
				t.Errorf("%s: not tried again", fail)
			}
			for _, n := range w.names() {
				h.set(n, "exited")
			}
			w.wg.Wait()
		})
	}
}

func TestProbeStopsTheJob(t *testing.T) {
	h := newHost()
	w, hub := newWorker(h, Role{Image: "job"})
	w.probe = []string{"false"}
	w.scale(t.Context(), nil, stats(1))
	w.wg.Wait()
	for _, l := range h.log {
		if strings.HasPrefix(l, "create") {
			t.Error("a job started although the probe failed")
		}
	}
	if len(hub.reg) != 0 {
		t.Error("a runner is registered")
	}
}

func TestRestartAdopts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHost()
		ctx, stop := context.WithCancel(t.Context())
		w, _ := newWorker(h, withPG)
		w.scale(ctx, nil, stats(1))
		synctest.Wait()
		n := w.names()[0]
		stop()
		w.wg.Wait()
		if len(h.left()) != 3 {
			t.Fatalf("a stop took the job with it: %v", h.left())
		}
		// An orphan: its dispatcher died between the sidecar and the job.
		h.run(t.Context(), nil, sidecarArgs("m-app-dead", w.set, withPG.Sidecars[0])...)

		next, _ := newWorker(h, withPG)
		left, err := next.docker.jobs(t.Context())
		if err != nil || len(left) != 2 || left[n] != "app/ci" {
			t.Fatalf("found %v, %v", left, err)
		}
		for name := range left {
			next.adopt(t.Context(), name)
		}
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if got := next.names(); !slices.Equal(got, []string{n}) {
			t.Errorf("adopted %v, want %s alone", got, n)
		}
		next.scale(t.Context(), nil, stats(1)) // the adopted one is what GitHub asks for
		if len(next.names()) != 1 {
			t.Errorf("a second runner for the same job: %v", next.names())
		}
		h.set(n, "exited")
		next.wg.Wait()
		if got := h.left(); len(got) != 0 {
			t.Errorf("left: %v", got)
		}
	})
}

func TestTokenIsForOneRepository(t *testing.T) {
	var body, path string
	n := narrow{"app", roundTrip(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		body, path = string(b), r.URL.Path
		return &http.Response{StatusCode: 201, Body: http.NoBody}, nil
	})}
	for url, want := range map[string]string{
		"https://api.github.com/app/installations/7/access_tokens":              `{"permissions":{"administration":"write"},"repositories":["app"]}`,
		"https://api.github.com/repos/o/app/actions/runners/registration-token": "as it was",
	} {
		r, _ := http.NewRequest(http.MethodPost, url, strings.NewReader("as it was"))
		if _, err := n.RoundTrip(r); err != nil || body != want {
			t.Errorf("%s: %q, %v", path, body, err)
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

const good = `
machine: m
owner: o
app: {id_file: /id, key_file: /key, installation: 1}
probe: [/probe]
mounts: [/files]
networks: [ci]
roles:
  check: {image: job, run: [--cpus, "1.5", --network, ci, -v, "/files:/files:ro", -v, "locks:/locks"]}
sets:
  - {repo: app, label: ci, role: check}
`

func TestLoad(t *testing.T) {
	load := func(s string) error {
		p := filepath.Join(t.TempDir(), "ci.yml")
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Load(p)
		return err
	}
	if err := load(good); err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string][2]string{
		"unknown key":     {"machine: m", "machine: m\nmachnie: x"},
		"no probe":        {"probe: [/probe]", ""},
		"no role":         {"role: check}", "role: chekc}"},
		"twice":           {"sets:", "sets:\n  - {repo: app, label: ci, role: check}"},
		"privileged":      {"--cpus, \"1.5\"", "--privileged"},
		"privileged=":     {"--cpus, \"1.5\"", "--privileged=true"},
		"docker.sock":     {"--cpus, \"1.5\"", "-v, \"/var/run/docker.sock:/s\""},
		"root":            {"--cpus, \"1.5\"", "-v, \"/:/host:ro\""},
		"writable":        {"--cpus, \"1.5\"", "-v, \"/files:/files\""},
		"mount":           {"--cpus, \"1.5\"", "--mount, \"type=bind,src=/,dst=/h\""},
		"device":          {"--cpus, \"1.5\"", "--device, /dev/sda"},
		"capability":      {"--cpus, \"1.5\"", "--cap-add, ALL"},
		"image an option": {"image: job,", "image: --privileged,"},
		"sidecar's image": {"image: job,", "image: job, sidecars: [{name: a, image: --privileged}],"},
		"other's network": {"--network, ci", "--network, \"container:hb-agent\""},
		"no network":      {"--network, ci, ", ""},
		"open network":    {"--network, ci", "--network, bridge"},
		"unmasked /proc":  {"--network, ci", "--network, ci, --security-opt, systempaths=unconfined"},
		"no slice":        {"--network, ci", "--network, ci, --cgroup-parent, /"},
		"host's variable": {"--network, ci", "--network, ci, -e, GH_TOKEN"},
		"no value":        {"--network, ci", "--network"},
		"name=host":       {"--network, ci", "--network, name=host"},
		"bind volume":     {"image: job,", "image: job, volumes: {v: [--opt, type=none, --opt, o=bind, --opt, device=/]},"},
		"part's name":     {"image: job,", "image: job, sidecars: [{name: job, image: x}],"},
		"host network":    {"--network, ci", "--network, host"},
		"host network=":   {"--network, ci", "--network=host"},
		"option name":     {"repo: app", "repo: --rm"},
	} {
		if err := load(strings.Replace(good, r[0], r[1], 1)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSetNoLongerInTheConfig(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHost()
		ctx, stop := context.WithCancel(t.Context())
		w, _ := newWorker(h, withPG)
		w.scale(ctx, nil, stats(1))
		synctest.Wait()
		n := w.names()[0]
		stop()
		w.wg.Wait()
		next, _ := newWorker(h, Role{})
		next.adopt(t.Context(), n)
		next.retire(t.Context())
		next.wg.Wait()
		if got := h.left(); len(got) != 0 {
			t.Errorf("an idle runner stays: %v", got)
		}
	})
}

func TestSameLabels(t *testing.T) {
	l := func(names ...string) (out []scaleset.Label) {
		for _, n := range names {
			out = append(out, scaleset.Label{Name: n})
		}
		return
	}
	if sameLabels(l("ci", "deploy"), l("ci", "ci")) || !sameLabels(l("CI", "x64"), l("X64", "ci", "ci")) {
		t.Error("labels are compared as sets")
	}
}
