package deploy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kopandante/boks/internal/config"
	"github.com/kopandante/boks/internal/proxy"
	"github.com/kopandante/boks/internal/release"
	"github.com/kopandante/boks/internal/remote"
)

// simServer is a server that remembers: its containers, the config Caddy runs, its files and locks. A
// signal reaches the run while call number at is under way, and the server treats it as remote's
// runners do: that call acts to its end — or is cut, for a pull and a question to the proxy — and none
// starts under the cancelled context.
type simServer struct {
	*fake
	t      *testing.T
	app    string
	boxes  map[string]*simBox
	caddy  string
	locks  map[string]bool
	admit  string
	n, at  int
	hit    string // the call the signal came at
	signal context.CancelCauseFunc
	// kill is the call boks is gone at: that call acts to its end, and no other comes.
	kill int
	dead bool
	// slow is how many times a new copy is asked before it is healthy.
	slow  int
	asked int
	// single is an app two copies of which must never run at once.
	single bool
	// neighbours are the addresses other containers hold on the app's network.
	neighbours []int
	// fragile is an app that exits when it cannot reach its database, as while it is off its network;
	// docker starts it again.
	fragile bool
	broken  []string // what was wrong at some moment of the run
	// tick is what others did on the server by the time of a call. It runs in the goroutine of the run, which is
	// what keeps a test that waits free of races.
	tick func()
}

type simBox struct {
	app, ports, replace string
	running             bool
	// named is a copy the app's name leads to; healthy, one that has passed its health check.
	named, healthy bool
	// addr is its address on the app's network while it runs, and born the one its process started on.
	addr, born int
}

// address is the lowest free one, as docker gives it.
func (s *simServer) address() int {
	for a := 2; ; a++ {
		free := !slices.Contains(s.neighbours, a)
		for _, b := range s.boxes {
			free = free && b.addr != a
		}
		if free {
			return a
		}
	}
}

const oldCopy = "demo-v1-1"

func newSim(t *testing.T, app string, routed bool) *simServer {
	s := &simServer{fake: newFake(), t: t, app: app, boxes: map[string]*simBox{}, locks: map[string]bool{}, slow: 2}
	s.fake.out["docker inspect -f {{json .Config.Healthcheck"] = ""
	s.fake.out["docker image inspect --format {{if .Config.Healthcheck}}"] = `["CMD","true"]`
	s.boxes[oldCopy] = &simBox{app: app, ports: "[]", replace: "stop-first", running: true, named: true, healthy: true, addr: 2, born: 2}
	if routed {
		s.boxes[oldCopy].ports, s.boxes[oldCopy].replace = ports(t, webPort), "overlap"
		s.files[".boks/_proxy/routes/"+app+".json"] = fragment(t, app, oldCopy, webPort)
		s.caddy = `{"dial":"` + oldCopy + `:3000"}`
	}
	return s
}

func (s *simServer) runningCopies() []string {
	var up []string
	for n, b := range s.boxes {
		if b.running {
			up = append(up, n)
		}
	}
	slices.Sort(up)
	return up
}

// names are what is wrong, when copies overlap, with where the app's name leads: to a copy that has not
// passed its health check, or to none.
func (s *simServer) names() (bad []string) {
	reached := false
	for n, b := range s.boxes {
		if b.running && b.named {
			reached = true
			if b.addr != b.born {
				bad = append(bad, fmt.Sprintf("the name leads to %s, whose process started on address %d and is on %d", n, b.born, b.addr))
			}
			if !s.single && !b.healthy && !s.fragile {
				bad = append(bad, "the name leads to "+n+", which has not passed its health check")
			}
		}
	}
	if !s.single && !reached {
		bad = append(bad, "the name leads nowhere")
	}
	return bad
}

var dialRe = regexp.MustCompile(`"dial":\s*"([^":]+):`)

// served is the container Caddy sends the app's requests to, "" for none.
func (s *simServer) served() string {
	if m := dialRe.FindStringSubmatch(s.caddy); m != nil {
		return m[1]
	}
	return ""
}

func (s *simServer) step(ctx context.Context, cmd string, act func() (string, error)) (string, error) {
	if ctx.Err() != nil {
		return "", fmt.Errorf("not started: %w", context.Cause(ctx))
	}
	s.n++
	if s.dead {
		return "", errors.New("boks is gone")
	}
	if s.tick != nil {
		s.tick()
	}
	if s.n == s.kill {
		_, _ = act()
		s.dead = true
		s.signal(remote.ErrInterrupted)
		return "", errors.New("boks is gone")
	}
	now := s.n == s.at
	if now {
		s.hit = cmd
		s.signal(remote.ErrInterrupted)
	}
	out, err := act()
	if up := s.runningCopies(); s.single && len(up) > 1 {
		s.broken = append(s.broken, fmt.Sprintf("two copies at once after %q: %v", cmd, up))
	}
	if to := s.served(); s.boxes[to] != nil && !s.boxes[to].healthy {
		s.broken = append(s.broken, fmt.Sprintf("the proxy sends to %s, which has not passed its health check since it started, after %q", to, cmd))
	}
	if to := s.served(); !s.single && to != "" && (s.boxes[to] == nil || !s.boxes[to].running) {
		s.broken = append(s.broken, fmt.Sprintf("the proxy sends to %s, which is not running, after %q", to, cmd))
	}
	for _, bad := range s.names() {
		s.broken = append(s.broken, fmt.Sprintf("%s, after %q", bad, cmd))
	}
	if now && (strings.HasPrefix(cmd, "docker pull") || strings.HasPrefix(cmd, probe) || strings.HasPrefix(cmd, upstreams)) {
		return "", errors.New("signal: killed")
	}
	return out, err
}

func (s *simServer) Pipe(ctx context.Context, content []byte, args ...string) (string, error) {
	return s.step(ctx, "pipe "+args[len(args)-1], func() (string, error) {
		return s.fake.Pipe(context.WithoutCancel(ctx), content, args...)
	})
}

func (s *simServer) Run(ctx context.Context, args ...string) (string, error) {
	// The beats of the guard and of the claim on the image, sent beside the run: they change nothing here.
	if args[0] == "touch" {
		return "", nil
	}
	if len(args) > 5 && args[3] == StartName {
		args = args[5:]
	}
	cmd := strings.Join(args, " ")
	return s.step(ctx, cmd, func() (string, error) { return s.do(ctx, cmd, args) })
}

var (
	quoted    = regexp.MustCompile(`'([^']+)'`)
	nameFlag  = regexp.MustCompile(` --name (\S+) `)
	exactName = regexp.MustCompile(`name=\^(.+)\$ `)
	probed    = regexp.MustCompile(`http://([^:/]+):`)
)

func (s *simServer) do(ctx context.Context, cmd string, args []string) (string, error) {
	last := args[len(args)-1]
	has := func(p string) bool { return strings.HasPrefix(cmd, p) }
	// What a guard does, a real shell shows (cmd/boks/guard_test.go).
	if len(args) > 3 && (args[3] == GuardName || args[3] == DisarmName) {
		return "", nil
	}
	if c, names, ok := rejoined(args); ok {
		if s.single {
			s.broken = append(s.broken, c+" is taken off its network, with no other copy to serve")
		}
		b := s.boxes[c]
		if b == nil {
			return "", errors.New("No such container")
		}
		if !b.running {
			return "off", nil
		}
		if b.named {
			s.broken = append(s.broken, c+" is taken off its network with the connections open to it")
		}
		b.addr = 0
		if b.addr = s.address(); b.addr != b.born {
			b.born, b.healthy, s.asked = b.addr, false, 0
			return "moved", nil
		}
		if s.fragile {
			b.healthy, s.asked = false, 0
		}
		b.named = slices.Contains(names, s.app)
		return "", nil
	}
	switch {
	case isSwapBack(cmd):
		return swappedBack(args[2], func(a ...string) (string, error) { return s.do(ctx, strings.Join(a, " "), a) })
	case has("mkdir /tmp/"):
		if s.locks[last] {
			return "", errors.New("exists")
		}
		s.locks[last] = true
	case has("rmdir /tmp/"):
		delete(s.locks, last)
	case has("ln -sn "):
		if s.admit != "" {
			return "", errors.New("exists")
		}
		s.admit = args[2]
	case has("sh -c readlink " + admitLock):
		return s.admit, nil
	case has("sh -c [ \"$(readlink " + admitLock):
		if quoted.FindStringSubmatch(cmd)[1] == s.admit {
			s.admit = ""
		}
	case has("docker ps -a --filter name=^boks-proxy$"):
		return caddyUp, nil
	case has("docker ps -a --filter name="):
		n := strings.ReplaceAll(exactName.FindStringSubmatch(cmd)[1], `\`, "")
		if b := s.boxes[n]; b != nil {
			return n + "\t" + b.app, nil
		}
	case has("docker ps -a --filter label=boks.app="):
		var out []string
		for n, b := range s.boxes {
			out = append(out, n+"\t"+b.ports+"\t"+b.replace+"\t"+map[bool]string{true: "running", false: "exited"}[b.running])
		}
		return strings.Join(out, "\n"), nil
	case has("docker ps --filter label=boks.app="):
		return strings.Join(s.runningCopies(), "\n"), nil
	case has("docker run -d "), has("docker create --name "):
		n := nameFlag.FindStringSubmatch(cmd)[1]
		s.boxes[n] = &simBox{app: s.app, running: has("docker run"), named: strings.Contains(cmd, "--network-alias "+s.app+" "),
			ports:   strings.TrimPrefix(args[slices.IndexFunc(args, func(a string) bool { return strings.HasPrefix(a, "boks.ports=") })], "boks.ports="),
			replace: strings.TrimPrefix(args[slices.IndexFunc(args, func(a string) bool { return strings.HasPrefix(a, "boks.replace=") })], "boks.replace=")}
		if b := s.boxes[n]; b.running {
			b.addr = s.address()
			b.born = b.addr
		}
		s.asked = 0
	case has("docker start "), has("docker stop "):
		if s.boxes[last] == nil {
			return "", errors.New("No such container")
		}
		b := s.boxes[last]
		if b.running = args[1] == "start"; !b.running {
			b.addr = 0
		} else if b.addr == 0 {
			b.addr = s.address()
		}
		b.born = b.addr
	case has("docker rm "):
		if b := s.boxes[last]; b != nil && b.running && !slices.Contains(args, "-f") {
			return "", errors.New("container is running")
		}
		delete(s.boxes, last)
	case has(isRunningQuery):
		if s.boxes[last] == nil {
			return "", errors.New("No such container")
		}
		return fmt.Sprint(s.boxes[last].running), nil
	case has("docker inspect --format " + healthFormat):
		if s.asked++; s.asked <= s.slow {
			return "starting", nil
		}
		s.boxes[last].healthy = true
		return "healthy", nil
	case has(probe):
		if s.asked++; s.asked <= s.slow {
			return "\nboks-probe 502 0", nil
		}
		s.boxes[probed.FindStringSubmatch(cmd)[1]].healthy = true
		return "\nboks-probe 200 0", nil
	case has(frags):
		var out []string
		for p, body := range s.files {
			if strings.HasPrefix(p, ".boks/_proxy/routes/") {
				out = append(out, body)
			}
		}
		return strings.Join(out, "\n"), nil
	case has("sh -c if [ -f '"):
		if body, ok := s.files[quoted.FindStringSubmatch(cmd)[1]]; ok {
			return strings.TrimSpace("present\n" + body), nil
		}
		return "absent", nil
	case has("sh -c cat '") && strings.HasSuffix(cmd, "2>/dev/null || true"):
		return strings.TrimSpace(s.files[quoted.FindStringSubmatch(cmd)[1]]), nil
	case has(reloadVia):
		s.caddy = s.files[".boks/_proxy/caddy.next.json"]
	case has("docker exec boks-proxy wget -q -O - http://127.0.0.1:2019/config/"):
		return s.caddy, nil
	case has("mv .boks/"):
		s.files[args[2]] = s.files[args[1]]
		delete(s.files, args[1])
	case has("rm -f .boks/"):
		delete(s.files, last)
	default:
		return s.fake.Run(context.WithoutCancel(ctx), args...)
	}
	return "", nil
}

// check is what must hold whenever a run has ended, interrupted or not.
func (s *simServer) check(routed bool) []string {
	bad := slices.Clone(s.broken)
	if len(s.locks) > 0 || s.admit != "" {
		bad = append(bad, fmt.Sprintf("locks left: %v %q", s.locks, s.admit))
	}
	up := s.runningCopies()
	if routed {
		if to := s.served(); !slices.Contains(up, to) {
			bad = append(bad, fmt.Sprintf("the proxy sends to %q, running are %v", to, up))
		}
		if frag := s.files[".boks/_proxy/routes/"+s.app+".json"]; !strings.Contains(strings.ReplaceAll(frag, " ", ""), `"dial":"`+s.served()+":") {
			bad = append(bad, fmt.Sprintf("the proxy sends to %s and the recorded routes are %s", s.served(), frag))
		}
	}
	if (s.single || !routed) && len(up) != 1 {
		bad = append(bad, fmt.Sprintf("want one copy running, got %v", up))
	}
	if open, err := release.Unfinished(context.Background(), s, s.app); err != nil || open != nil {
		bad = append(bad, fmt.Sprintf("the journal is left open: %+v %v", open, err))
	}
	return bad
}

// The proof of boks#54: a signal at every call of a deploy, in every shape it takes. Whenever it comes,
// the site keeps a live copy — with routes, the one the proxy sends to — a single-writer app never has
// two, the locks this run took are given back, the journal is closed, a copy that serves is the
// recorded one, and the next deploy goes through and leaves its copy alone.
func TestAnInterruptAtEveryStepOfADeployLeavesTheSiteServed(t *testing.T) {
	const worker = "\napp: demo\nimage: ghcr.io/x/y\nservers: [lab]\n"
	for _, c := range []struct {
		name, yaml     string
		routed, single bool
		uses, fragile  bool
	}{
		{name: "overlap", yaml: onePort, routed: true},
		{name: "overlap, exits without its database", yaml: onePort, routed: true, fragile: true},
		{name: "stop-first", yaml: stopFirst, routed: true, single: true},
		{name: "worker", yaml: worker, single: true},
		{name: "worker with uses", yaml: worker + "uses: [db]\n", single: true, uses: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			back, forward := 0, 0
			for at := 1; ; at++ {
				s := newSim(t, "demo", c.routed)
				s.single, s.at, s.fragile = c.single, at, c.fragile
				if c.uses {
					s.fake.out[netOwnerQuery("boks-db")] = `{"boks.app":"db"}`
					s.fake.out[boxes] = `{"id":"0123456789abcdef","name":"/db-1","hostname":"db","labels":{"boks.app":"db"},` +
						`"networks":{"boks-db":{"Aliases":["db"]}},"ports":{},"running":true,"health":"healthy"}`
				}
				ctx, cancel := context.WithCancelCause(context.Background())
				s.signal = cancel
				o := Options{Env: []byte("SECRET=1\n"), Now: func() time.Time { return time.Unix(1700000000, 0) }, Poll: time.Millisecond}
				var log strings.Builder
				err := Run(ctx, s, &log, parse(t, c.yaml), "v2", o)
				if s.hit == "" { // the deploy ended before call number at: every step was tried
					if err != nil {
						t.Fatalf("an uninterrupted deploy failed: %v\n%s", err, log.String())
					}
					t.Logf("%d steps: %d left the old copy, %d the new one", at-1, back, forward)
					break
				}
				hit := s.hit
				if len(hit) > 160 {
					hit = hit[:160]
				}
				where := fmt.Sprintf("signal at call %d (%s)", at, hit)
				for _, bad := range s.check(c.routed) {
					t.Errorf("%s: %s\nerr: %v", where, bad, err)
				}
				up := s.runningCopies()
				serving := up[len(up)-1]
				if c.routed {
					serving = s.served()
				}
				current := strings.TrimSpace(s.files[".boks/demo/current"])
				switch serving {
				case oldCopy:
					back++
					if err == nil || !errors.Is(context.Cause(ctx), remote.ErrInterrupted) || current != "" || len(s.boxes) != 1 {
						t.Errorf("%s: want the run undone and said so: err %v, current %q, containers %d", where, err, current, len(s.boxes))
					}
				case newCopy:
					forward++
					if current != newCopy {
						t.Errorf("%s: the new copy serves, recorded is %q (err %v)", where, current, err)
					}
				default:
					t.Errorf("%s: %q serves", where, serving)
				}
				s.at, s.asked = 0, 0
				o.Now = func() time.Time { return time.Unix(1700000100, 0) }
				if err := Run(context.Background(), s, io.Discard, parse(t, c.yaml), "v3", o); err != nil {
					t.Errorf("%s: the next deploy failed: %v", where, err)
				}
				if up := s.runningCopies(); !slices.Equal(up, []string{"demo-v3-1700000100"}) || len(s.boxes) != 1 {
					t.Errorf("%s: after the next deploy run %v of %d", where, up, len(s.boxes))
				}
				if t.Failed() {
					return
				}
			}
			if back == 0 || forward == 0 {
				t.Errorf("the signals must fall on both sides of the switch: %d back, %d forward", back, forward)
			}
		})
	}
}

// A second signal ends boks wherever the cleanup is, and must leave the app no worse than the first
// alone would have without any cleanup: where a boks gone at the first signal leaves a copy serving, so
// does one gone at any call after it (boks#222).
func TestASecondSignalNeverTakesTheAppDown(t *testing.T) {
	const worker = "\napp: demo\nimage: ghcr.io/x/y\nservers: [lab]\n"
	for _, c := range []struct {
		name, yaml string
		routed     bool
	}{{"overlap", onePort, true}, {"stop-first", stopFirst, true}, {"worker", worker, false}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			// gone is the server left by a boks signalled at call at and gone at call kill.
			gone := func(at, kill int) (s *simServer, alive bool) {
				s = newSim(t, "demo", c.routed)
				s.single, s.at, s.kill = c.yaml != onePort, at, kill
				ctx, cancel := context.WithCancelCause(context.Background())
				defer cancel(nil)
				s.signal = cancel
				_ = Run(ctx, s, io.Discard, parse(t, c.yaml), "v2",
					Options{Now: func() time.Time { return time.Unix(1700000000, 0) }, Poll: time.Microsecond})
				if bad := s.names(); len(bad) > 0 {
					t.Errorf("signalled at call %d, gone at %d: %v", at, kill, bad)
				}
				up := s.runningCopies()
				if c.routed {
					return s, slices.Contains(up, s.served())
				}
				return s, len(up) > 0
			}
			pairs, down := 0, 0
			for at := 1; ; at++ {
				first, alive := gone(0, at)
				if !first.dead {
					break
				}
				for kill := at + 1; ; kill++ {
					s, still := gone(at, kill)
					if !s.dead {
						break
					}
					pairs++
					if !still {
						down++
					}
					if alive && !still {
						t.Fatalf("signals at calls %d (%.120s) and %d: running %v, the proxy sends to %q; without a cleanup a copy serves",
							at, s.hit, kill, s.runningCopies(), s.served())
					}
				}
			}
			t.Logf("%d pairs of signals, %d in the time no copy runs with one signal either", pairs, down)
			if pairs == 0 {
				t.Error("no pair of signals was tried")
			}
		})
	}
}

// Put back from a reload whose answer was lost, the routes return whenever the signal comes, the
// put-back included.
func TestAnInterruptWhileRoutesArePutBack(t *testing.T) {
	for _, yaml := range []string{onePort, stopFirst} {
		for at := 1; ; at++ {
			s := newSim(t, "demo", true)
			s.single, s.at = yaml == stopFirst, at
			refused := false
			ctx, cancel := context.WithCancelCause(context.Background())
			s.signal = cancel
			r := &lostReload{simServer: s, refused: &refused}
			o := Options{Now: func() time.Time { return time.Unix(1700000000, 0) }, Poll: time.Millisecond}
			if err := Run(ctx, r, io.Discard, parse(t, yaml), "v2", o); err == nil {
				t.Fatal("want the lost reload reported")
			}
			if s.hit == "" {
				break
			}
			for _, bad := range s.check(true) {
				t.Errorf("signal at call %d (%.120s): %s", at, s.hit, bad)
			}
			if s.served() != oldCopy {
				t.Errorf("signal at call %d (%.120s): %s serves", at, s.hit, s.served())
			}
			if t.Failed() {
				return
			}
		}
	}
}

// lostReload takes the reload onto the new copy, loses its answer and does not say which config runs.
type lostReload struct {
	*simServer
	refused *bool
}

func (l *lostReload) Run(ctx context.Context, args ...string) (string, error) {
	out, err := l.simServer.Run(ctx, args...)
	cmd := strings.Join(args, " ")
	if err == nil && !*l.refused && strings.HasPrefix(cmd, reloadVia) && l.served() == newCopy {
		*l.refused = true
		return "", errors.New("connection reset")
	}
	if err == nil && *l.refused && strings.HasSuffix(cmd, "2019/config/") {
		return "", errors.New("connection reset")
	}
	return out, err
}

// A deploy interrupted while it waits for another app's admission stops waiting, gives its own lock back
// and leaves the other's alone.
func TestAnInterruptLeavesAnotherAppsAdmissionAlone(t *testing.T) {
	s := newSim(t, "demo", true)
	s.admit = "other.1"
	ctx, cancel := context.WithCancelCause(context.Background())
	s.signal = cancel
	s.at = -1
	time.AfterFunc(50*time.Millisecond, func() { cancel(remote.ErrInterrupted) })
	err := Run(ctx, s, io.Discard, parse(t, onePort), "v2", Options{Now: time.Now, Poll: time.Millisecond})
	if !errors.Is(err, remote.ErrInterrupted) {
		t.Errorf("err = %v", err)
	}
	if s.admit != "other.1" || len(s.locks) != 0 || s.served() != oldCopy {
		t.Errorf("admission %q, locks %v, serves %s", s.admit, s.locks, s.served())
	}
}

// signalledFake is a fake whose run is interrupted while call number at is under way.
type signalledFake struct {
	*fake
	n, at  int
	signal context.CancelCauseFunc
}

func (s *signalledFake) call(ctx context.Context) error {
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if s.n++; s.n == s.at {
		s.signal(remote.ErrInterrupted)
	}
	return nil
}

func (s *signalledFake) Run(ctx context.Context, args ...string) (string, error) {
	if err := s.call(ctx); err != nil {
		return "", err
	}
	return s.fake.Run(ctx, args...)
}

func (s *signalledFake) Pipe(ctx context.Context, content []byte, args ...string) (string, error) {
	if err := s.call(ctx); err != nil {
		return "", err
	}
	return s.fake.Pipe(ctx, content, args...)
}

// Interrupted at any call, `server apply` leaves the proxy publishing the port of the policy on the server:
// both changed or neither.
func TestAnInterruptedApplyKeepsPortAndPolicyTogether(t *testing.T) {
	before, after := 0, 0
	for at := 1; ; at++ {
		f := serverFake(t, proxy.Policy{Revision: 1, Floor: 1})
		f.out["docker inspect -f {{range"] = "443/tcp 80/tcp |"
		f.out["docker exec boks-proxy caddy list-modules"] = "http.handlers.forward_proxy"
		f.out[proxyImage] = config.DefaultProxyImage
		s := &signalledFake{fake: f, at: at}
		ctx, cancel := context.WithCancelCause(context.Background())
		s.signal = cancel
		_ = ApplyServer(ctx, s, io.Discard, proxy.Policy{Revision: 2, Egress: &proxy.Egress{Port: 3128, Allow: []string{"203.0.113.10/32"}, Ports: []int{443}}}, fixed)
		if s.n < at {
			break
		}
		published, applied := f.has("docker create --name boks-proxy"), strings.Contains(f.files[policyFile], `"egress"`)
		if published != applied {
			t.Errorf("interrupted at call %d: the port published %v, its policy applied %v", at, published, applied)
		}
		if applied {
			after++
		} else {
			before++
		}
	}
	if before == 0 || after == 0 {
		t.Errorf("%d before the change, %d after", before, after)
	}
}

// A new copy docker would not remove is reported with docker's own words, in the error (boks#235).
func TestACopyThatWouldNotGoSaysWhy(t *testing.T) {
	f := routelessFake("unhealthy")
	f.fail["docker rm -f -v bot-v2-1700000000"] = errors.New("container is marked for removal and cannot be started")
	ran := false
	f.onRun = func(cmd string) {
		if ran = ran || strings.HasPrefix(cmd, "docker run -d"); ran {
			f.out["docker ps -a --filter name=^bot-v2-1700000000$"] = "bot-v2-1700000000\tbot"
		}
	}
	err := Run(context.Background(), f, io.Discard, parse(t, noPorts), "v2", quick())
	if err == nil || !strings.Contains(err.Error(), "could not be confirmed removed") || !strings.Contains(err.Error(), "marked for removal") {
		t.Errorf("want docker's reason: %v", err)
	}
	if f.has("docker start bot-v1-1") {
		t.Errorf("the old copy started beside it: %v", f.calls)
	}
}

// lostReplies is a server whose cleanup scripts act and lose their answers. direct is every start of a
// container it was asked for outside such a script.
type lostReplies struct {
	*fake
	direct []string
}

func (l *lostReplies) Run(ctx context.Context, args ...string) (string, error) {
	cmd := strings.Join(args, " ")
	if strings.HasPrefix(cmd, "docker start ") {
		l.direct = append(l.direct, cmd)
	}
	out, err := l.fake.Run(ctx, args...)
	if isSwapBack(cmd) {
		return "", errors.New("connection lost")
	}
	return out, err
}

// The old copies are started by the script on the server alone, under the app's lock: a boks that lost its
// answers does not start them on its own, beside whatever another run may have running by then.
func TestOnlyTheScriptStartsAnEarlierCopy(t *testing.T) {
	for name, set := range map[string]func(*fake){
		"the new copy unhealthy": func(*fake) {},
		"no room after the stop": func(f *fake) { f.server(900, nil) },
	} {
		f := routelessFake("unhealthy")
		set(f)
		l := &lostReplies{fake: f}
		cfg := noPorts
		if name != "the new copy unhealthy" {
			cfg += "memory: 512m\n"
			f.onRun = func(cmd string) {
				if strings.HasPrefix(cmd, "docker stop ") {
					f.out[memInfo] = meminfo(300)
				}
			}
		}
		err := Run(context.Background(), l, io.Discard, parse(t, cfg), "v2", quick())
		if err == nil || !strings.Contains(err.Error(), "connection lost") {
			t.Errorf("%s: want the lost answer said, got %v", name, err)
		}
		if len(l.direct) > 0 || !f.has("docker start bot-v1-1") {
			t.Errorf("%s: started outside the script: %v; started at all: %v", name, l.direct, f.has("docker start bot-v1-1"))
		}
	}
}

// Two copies ran before the deploy — a run cut after its switch left the one it replaced — and it is a
// stop-first one, which stops them in turn. Interrupted at any call, the copy the proxy sends to runs, and a
// second signal leaves the site no worse than the first would have without a cleanup.
func TestAnInterruptWithTwoCopiesBefore(t *testing.T) {
	const other = "demo-v9-1"
	run := func(serving string, at, kill int) *simServer {
		s := newSim(t, "demo", true)
		s.boxes[other] = &simBox{app: "demo", ports: ports(t, webPort), replace: "overlap", running: true}
		s.files[".boks/_proxy/routes/demo.json"] = fragment(t, "demo", serving, webPort)
		s.caddy = `{"dial":"` + serving + `:3000"}`
		s.single, s.at, s.kill = true, at, kill // broken is not looked at: two did run before
		ctx, cancel := context.WithCancelCause(context.Background())
		defer cancel(nil)
		s.signal = cancel
		_ = Run(ctx, s, io.Discard, parse(t, stopFirst), "v2", Options{Now: func() time.Time { return time.Unix(1700000000, 0) }, Poll: time.Microsecond})
		return s
	}
	up := func(s *simServer) bool { return slices.Contains(s.runningCopies(), s.served()) }
	for _, serving := range []string{oldCopy, other} {
		at := 1
		for ; ; at++ {
			s := run(serving, at, 0)
			if s.hit == "" {
				break
			}
			if !up(s) || len(s.locks) > 0 || s.admit != "" {
				t.Errorf("%s serves, signal at call %d (%.120s): the proxy sends to %s, running %v, locks %v %q", serving, at, s.hit, s.served(), s.runningCopies(), s.locks, s.admit)
			}
			first := up(run(serving, 0, at))
			for kill := at + 1; ; kill++ {
				k := run(serving, at, kill)
				if !k.dead {
					break
				}
				if first && !up(k) {
					t.Fatalf("%s serves, signals at calls %d (%.120s) and %d: the proxy sends to %s, running %v", serving, at, k.hit, kill, k.served(), k.runningCopies())
				}
			}
		}
		if at < 50 {
			t.Errorf("only %d calls", at)
		}
	}
}
