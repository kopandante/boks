package proxy

import (
	"context"
	"errors"
	"github.com/kopandante/boks/internal/proxy/attachsim"
	"github.com/kopandante/boks/internal/remote"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// box is a container on the swap server.
type box struct{ state, image, kind string }

// swap is a server for an upgrade that keeps its containers, so that each step acts on what the ones
// before it left: docker's name filter is a regular expression, as docker reads it. fail refuses a
// command by prefix and does nothing; lost does it and then fails, as a reply lost over SSH would.
// only refuses by prefix while the container under the proxy's name is made from newImage. slow
// makes the proxy's stop fail in its reply while docker is still at it: the container goes on
// running, a start meanwhile does nothing, and the stop lands after it — or with the next stop. Every
// other command answers by its longest prefix in out. A prefix that ends in a space names a whole word.
//
// sent is whether the server's firewall sends the traffic to the stand-in; dark are the calls after which no
// running proxy had it.
type swap struct {
	boxes    map[string]box
	out      map[string]string
	fail     map[string]error
	only     map[string]error
	lost     map[string]bool
	slow     bool
	stopping bool
	sent     bool
	dark     []string
	calls    []string
}

// served is whether the proxy that has the traffic runs.
func (s *swap) served() bool {
	if s.sent {
		return s.boxes[StandIn].state == "running"
	}
	return s.boxes[Container].state == "running"
}

// script is what the firewall scripts do on the server; ok is false for any other call.
func (s *swap) script(args []string) (out string, ok bool, err error) {
	if len(args) < 4 || args[0] != "sh" {
		return "", false, nil
	}
	switch args[3] {
	case firewallCall:
	case standInCall:
		if s.boxes[args[4]].state != "running" {
			return "", true, errors.New("no address")
		}
		s.sent = true
	case standDownCall:
		s.sent = false
		delete(s.boxes, args[4])
	case leftCall:
		if _, there := s.boxes[args[4]]; there {
			out = "container"
		}
		if s.sent {
			out = strings.TrimSpace(out + "\nrules")
		}
	default:
		return "", false, nil
	}
	return out, true, nil
}

const (
	oldImage = "caddy:2.11.7-alpine"
	newImage = "caddy:2.12.0-alpine"
)

// newSwap is a server whose Caddy runs current and routes one app, web, whose copy is on boks-web.
func newSwap(current string) *swap {
	return &swap{
		boxes: map[string]box{Container: {"running", current, Kind}},
		fail:  map[string]error{}, only: map[string]error{}, lost: map[string]bool{},
		out: map[string]string{
			"sh -c cd '.boks/_proxy' && pwd -P":    "/home/u/.boks/_proxy",
			"sh -c for f in '.boks/_proxy/routes'": `{"app":"web","routes":[{"host":"web.example.com","dial":"web-v1:80"}]}`,
			"sh -c out=$(docker container inspect": "web|boks-web ",
			"sh -c if [ -f ":                       "absent",
		},
	}
}

var filterArg = regexp.MustCompile(`^docker ps -a --filter name=(\S+) --format (.*)$`)

func (s *swap) Run(ctx context.Context, args ...string) (string, error) {
	if attachsim.Is(args) {
		return attachsim.Run(func(a ...string) (string, error) { return s.Run(ctx, a...) }, args)
	}
	cmd := strings.Join(args, " ")
	if len(args) > 3 && slices.Contains([]string{firewallCall, leftCall, standInCall, standDownCall}, args[3]) {
		cmd = strings.Join(args[3:], " ")
	}
	s.calls = append(s.calls, cmd)
	defer func() {
		if !s.served() {
			s.dark = append(s.dark, cmd)
		}
	}()
	for p, err := range s.fail {
		if strings.HasPrefix(cmd+" ", p) {
			return "", err
		}
	}
	for p, err := range s.only {
		if strings.HasPrefix(cmd+" ", p) && s.boxes[Container].image == newImage {
			return "", err
		}
	}
	stopping := strings.HasPrefix(cmd, "docker stop ") && args[len(args)-1] == Container
	if s.slow && stopping && !s.stopping {
		s.stopping = true
		return "", errors.New("connection lost")
	}
	if s.stopping && cmd == "docker start "+Container {
		s.stopping = false
		b := s.boxes[Container]
		b.state = "exited"
		s.boxes[Container] = b
		return "", nil
	}
	s.stopping = s.stopping && !stopping
	out, err := s.act(cmd, args)
	for p := range s.lost {
		if strings.HasPrefix(cmd+" ", p) {
			return "", errors.New("connection lost")
		}
	}
	return out, err
}

func (s *swap) act(cmd string, args []string) (string, error) {
	if out, ok, err := s.script(args); ok {
		return out, err
	}
	switch {
	case filterArg.MatchString(cmd):
		m := filterArg.FindStringSubmatch(cmd)
		re := regexp.MustCompile(m[1])
		for _, n := range slices.Sorted(maps.Keys(s.boxes)) {
			if re.MatchString(n) {
				if m[2] == "{{.Names}}" {
					return n, nil
				}
				return s.boxes[n].state + "\t" + s.boxes[n].kind, nil
			}
		}
		return "", nil
	case strings.HasPrefix(cmd, "sh -c docker inspect -f"):
		return s.boxes[Container].image, nil
	case strings.HasPrefix(cmd, "docker stop "):
		if b, ok := s.boxes[args[len(args)-1]]; ok {
			b.state = "exited"
			s.boxes[args[len(args)-1]] = b
		}
	case strings.HasPrefix(cmd, "docker rename "):
		b, ok := s.boxes[args[2]]
		if _, taken := s.boxes[args[3]]; !ok || taken {
			return "", errors.New("rename refused")
		}
		delete(s.boxes, args[2])
		s.boxes[args[3]] = b
	case strings.HasPrefix(cmd, "docker create --name "+Container):
		if _, taken := s.boxes[args[3]]; taken {
			return "", errors.New("name in use")
		}
		s.boxes[args[3]] = box{"created", args[len(args)-5], Kind}
	case strings.HasPrefix(cmd, "docker start "):
		b, ok := s.boxes[args[2]]
		if !ok {
			return "", errors.New("no such container")
		}
		b.state = "running"
		s.boxes[args[2]] = b
	case strings.HasPrefix(cmd, "docker rm "):
		if st := s.boxes[args[len(args)-1]].state; args[2] != "-f" && slices.Contains([]string{"running", "restarting", "paused"}, st) {
			return "", errors.New("cannot remove container: container is " + st)
		}
		delete(s.boxes, args[len(args)-1])
	case strings.HasPrefix(cmd, "docker container ls -a --filter name=^"+Container):
		return "boks", nil
	case strings.HasPrefix(cmd, "docker exec "+Container):
		if s.boxes[args[2]].state != "running" {
			return "", errors.New("not running")
		}
		if strings.Contains(cmd, "/proc/sys/") {
			return "1", nil
		}
	}
	best := ""
	for k := range s.out {
		if strings.HasPrefix(cmd, k) && len(k) > len(best) {
			best = k
		}
	}
	return s.out[best], nil
}

func (s *swap) Pipe(ctx context.Context, _ []byte, args ...string) (string, error) {
	return s.Run(ctx, args...)
}

func (s *swap) at(prefix string) int {
	for i, c := range s.calls {
		if strings.HasPrefix(c+" ", prefix) {
			return i
		}
	}
	return -1
}

// upgrade runs Upgrade to newImage; begin is recorded among the calls as BEGIN <from>.
func (s *swap) upgrade(t *testing.T) (string, error) {
	t.Helper()
	var log strings.Builder
	err := Upgrade(context.Background(), s, &log, newImage, false, func(from string) error {
		s.calls = append(s.calls, "BEGIN "+from)
		if err, ok := s.fail["BEGIN"]; ok {
			return err
		}
		return nil
	})
	return log.String(), err
}

func quick(t *testing.T) {
	w, p := answerWait, answerPoll
	answerWait, answerPoll = 50*time.Millisecond, 5*time.Millisecond
	t.Cleanup(func() { answerWait, answerPoll = w, p })
}

// Everything that can refuse runs before begin, and begin before the stand-in, which has the traffic before
// the stop and until the new proxy answers; then the old proxy is set aside, the new one made from the new image, put on the routes' networks before it starts, checked,
// and only then is the old one removed.
func TestUpgradeChecksFirstThenSwaps(t *testing.T) {
	s := newSwap(oldImage)
	if _, err := s.upgrade(t); err != nil {
		t.Fatal(err)
	}
	order := []string{"sh -c for d in /tmp/boks-*.lock", "docker pull " + newImage, "docker run --rm", "BEGIN " + oldImage,
		firewallCall, "docker create --name boks-proxy.standin ", "docker network connect boks-web boks-proxy.standin ",
		"docker start boks-proxy.standin ", "docker exec boks-proxy.standin wget", standInCall + " boks-proxy.standin 80,443 ",
		"docker stop -t 3 boks-proxy ", "docker rename boks-proxy boks-proxy.old", "docker create --name boks-proxy ",
		"docker network connect boks-web boks-proxy ", "docker start boks-proxy ", "docker exec boks-proxy wget",
		"docker exec boks-proxy cat /proc/sys", "docker rm -v boks-proxy.old", standDownCall}
	last := -1
	for _, p := range order {
		i := s.at(p)
		if i <= last {
			t.Fatalf("want %q after the step before it:\n%s", p, strings.Join(s.calls, "\n"))
		}
		last = i
	}
	if !strings.Contains(s.calls[s.at("docker run --rm")], newImage+" caddy validate --config /etc/boks/caddy.json") {
		t.Errorf("want the config asked of the new image:\n%s", strings.Join(s.calls, "\n"))
	}
	if want := map[string]box{Container: {"running", newImage, Kind}}; !maps.Equal(s.boxes, want) {
		t.Errorf("want the new proxy alone, running: %v", s.boxes)
	}
	if len(s.dark) > 0 || s.sent {
		t.Errorf("want a proxy with the traffic after every call, and the new one with it at the end; none after %q", s.dark)
	}
	if c := s.calls[s.at("docker create --name boks-proxy.standin ")]; strings.Contains(c, " -p ") {
		t.Errorf("the stand-in publishes ports the old proxy still holds: %s", c)
	}
}

// The egress port the old proxy publishes goes to the stand-in with 80 and 443.
func TestTheStandInTakesTheEgressPort(t *testing.T) {
	s := drifted(oldImage)
	s.boxes[Container] = box{"running", oldImage, Kind}
	s.out["docker inspect -f {{range"] = "3128/tcp 443/tcp 80/tcp |"
	if _, err := s.upgrade(t); err != nil || s.at(standInCall+" boks-proxy.standin 80,443,3128 ") < 0 {
		t.Errorf("%v\n%s", err, strings.Join(s.calls, "\n"))
	}
}

// A new proxy that cannot serve is found out beside the old one, which is neither stopped nor without the
// traffic for a moment; nothing of the attempt is left.
func TestUpgradeLeavesTheOldProxyAloneWhenTheStandInFails(t *testing.T) {
	quick(t)
	for name, setup := range map[string]func(*swap){
		"no root for iptables":     func(s *swap) { s.fail[firewallCall] = errors.New("a password is required") },
		"it is not created":        func(s *swap) { s.fail["docker create"] = errors.New("no space left") },
		"a network fails":          func(s *swap) { s.fail["docker network connect"] = errors.New("network not found") },
		"it does not start":        func(s *swap) { s.fail["docker start "+StandIn] = errors.New("refused") },
		"it does not answer":       func(s *swap) { s.fail["docker exec "+StandIn+" wget"] = errors.New("connection refused") },
		"it has no sysctl":         func(s *swap) { s.fail["docker exec "+StandIn+" cat"] = errors.New("no such file") },
		"the rules fail":           func(s *swap) { s.fail[standInCall] = errors.New("no chain") },
		"the rules' reply is lost": func(s *swap) { s.lost[standInCall] = true },
	} {
		s := newSwap(oldImage)
		setup(s)
		_, err := s.upgrade(t)
		if err == nil || !strings.Contains(err.Error(), "the proxy was not touched") {
			t.Errorf("%s: %v", name, err)
		}
		if s.at("docker stop") >= 0 || len(s.dark) > 0 || s.sent || !maps.Equal(s.boxes, map[string]box{Container: {"running", oldImage, Kind}}) {
			t.Errorf("%s: want the old proxy alone and untouched: %v, dark after %q\n%s", name, s.boxes, s.dark, strings.Join(s.calls, "\n"))
		}
	}
}

// cutSwap is a swap server whose run dies: call number at and every later one do nothing.
type cutSwap struct {
	*swap
	n, at int
}

func (s *cutSwap) Run(ctx context.Context, args ...string) (string, error) {
	if s.n++; s.n >= s.at {
		return "", errors.New("connection lost")
	}
	return s.swap.Run(ctx, args...)
}

// Cut at any call for good, an upgrade leaves a running proxy with the traffic, and the next boot — every
// deploy begins with one — leaves the proxy under its own name with it, and no stand-in.
func TestACutUpgradeLeavesAProxyServing(t *testing.T) {
	quick(t)
	stoodIn := 0
	for at := 1; ; at++ {
		s := &cutSwap{swap: newSwap(oldImage), at: at}
		err := Upgrade(context.Background(), s, io.Discard, newImage, false, func(string) error { return nil })
		if s.n < at {
			break
		}
		if err == nil && s.at < s.n {
			t.Errorf("cut at call %d: no error", at)
		}
		if s.sent {
			stoodIn++
		}
		left := maps.Clone(s.boxes)
		if err := Boot(context.Background(), s.swap, io.Discard, newImage, true); err != nil {
			t.Errorf("cut at call %d, left %v: the next boot: %v", at, left, err)
		}
		if _, there := s.boxes[StandIn]; there || s.sent || s.boxes[Container].state != "running" {
			t.Errorf("cut at call %d, left %v: after the next boot %v", at, left, s.boxes)
		}
		if len(s.dark) > 0 {
			t.Errorf("cut at call %d, left %v: no proxy had the traffic after %q", at, left, s.dark)
		}
	}
	if stoodIn == 0 {
		t.Error("never cut while the stand-in served")
	}
}

// A boot does not take the traffic from the stand-in for a proxy that runs and does not answer.
func TestBootKeepsTheStandInWhileTheProxyDoesNotAnswer(t *testing.T) {
	quick(t)
	s := newSwap(newImage)
	s.boxes[StandIn], s.sent = box{"running", newImage, Kind}, true
	s.fail["docker exec "+Container+" wget"] = errors.New("connection refused")
	if err := Boot(context.Background(), s, io.Discard, newImage, true); err == nil || !strings.Contains(err.Error(), "has the traffic") ||
		!s.sent || len(s.dark) > 0 {
		t.Errorf("err %v, sent %v, %v", err, s.sent, s.boxes)
	}
}

// Each refusal before the stop leaves the proxy untouched and opens nothing in the journal.
func TestUpgradeRefusesBeforeTheStop(t *testing.T) {
	cases := map[string]func(*swap){
		"a deploy is in progress": func(s *swap) {
			s.out["sh -c for d in /tmp/boks-*.lock"] = "/tmp/boks-demo.lock"
		},
		"refuses the proxy's config": func(s *swap) { s.fail["docker run --rm"] = errors.New("loading config: unknown module") },
		"was not touched":            func(s *swap) { s.fail["docker pull"] = errors.New("manifest unknown") },
		"left from an upgrade":       func(s *swap) { s.boxes[asideName] = box{"exited", oldImage, Kind} },
		"what a cut swap":            func(s *swap) { s.fail[leftCall] = errors.New("iptables: Permission denied") },
		"no proxy":                   func(s *swap) { delete(s.boxes, Container) },
		"not the Caddy":              func(s *swap) { s.boxes[Container] = box{"running", "basecamp/kamal-proxy", ""} },
		"but is exited":              func(s *swap) { s.boxes[Container] = box{"exited", newImage, Kind} },
	}
	for want, setup := range cases {
		s := newSwap(oldImage)
		setup(s)
		before := maps.Clone(s.boxes)
		if _, err := s.upgrade(t); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: want the refusal, got %v", want, err)
		}
		if s.at("docker stop") >= 0 || s.at("BEGIN") >= 0 || !maps.Equal(s.boxes, before) {
			t.Errorf("%s: the proxy was touched or the journal opened:\n%s", want, strings.Join(s.calls, "\n"))
		}
	}
	// A running proxy of the image asked for: nothing to do, and nothing journaled.
	s := newSwap(newImage)
	if log, err := s.upgrade(t); err != nil || !strings.Contains(log, "already runs") || s.at("BEGIN") >= 0 || s.at("docker pull") >= 0 {
		t.Errorf("already runs: %v %s\n%s", err, log, strings.Join(s.calls, "\n"))
	}
	// A journal that cannot be opened stops the upgrade before the stop.
	s = newSwap(oldImage)
	s.fail["BEGIN"] = errors.New("disk full")
	if _, err := s.upgrade(t); err == nil || !strings.Contains(err.Error(), "not touched") || s.at("docker stop") >= 0 {
		t.Errorf("begin failed: want a refusal before the stop, got %v\n%s", err, strings.Join(s.calls, "\n"))
	}
}

// A swap cut after the new proxy was made, before it started, leaves a proxy of the asked-for image
// under the proxy's name and the old one aside: that is the cut swap named, not "already runs".
func TestUpgradeNamesACutSwapOfTheSameImage(t *testing.T) {
	s := newSwap(newImage)
	s.boxes[Container] = box{"created", newImage, Kind}
	s.boxes[asideName] = box{"exited", oldImage, Kind}
	if _, err := s.upgrade(t); err == nil || !strings.Contains(err.Error(), "left from an upgrade") {
		t.Fatalf("want the cut swap named, got %v", err)
	}
}

// boks-proxy.old is a name, not a pattern: a container whose name differs in the dot does not block.
func TestUpgradeIgnoresALookalikeOfTheSetAsideName(t *testing.T) {
	s := newSwap(oldImage)
	s.boxes["boks-proxy-old"] = box{"running", "nginx", ""}
	if _, err := s.upgrade(t); err != nil {
		t.Fatalf("an unrelated boks-proxy-old blocked the upgrade: %v", err)
	}
	if _, ok := s.boxes["boks-proxy-old"]; !ok {
		t.Error("the unrelated container was removed")
	}
}

// Whatever step of the swap fails — or fails only in its reply, docker having acted — the old proxy
// ends up running under its name, the new one gone, and the error says the old one serves. The stand-in has
// the traffic meanwhile.
func TestUpgradePutsTheOldProxyBack(t *testing.T) {
	quick(t)
	cases := map[string]func(*swap){
		"the new one does not answer": func(s *swap) { s.only["docker exec boks-proxy wget"] = errors.New("connection refused") },
		"the new one does not start":  func(s *swap) { s.only["docker start boks-proxy"] = errors.New("port is allocated") },
		"create fails":                func(s *swap) { s.fail["docker create --name boks-proxy "] = errors.New("no space left") },
		"a network does not connect":  func(s *swap) { s.fail["docker network connect boks-web boks-proxy "] = errors.New("network not found") },
		"the stop fails":              func(s *swap) { s.fail["docker stop"] = errors.New("timeout") },
		"the stop's reply is lost":    func(s *swap) { s.lost["docker stop"] = true },
		"the stop is still under way": func(s *swap) { s.slow = true },
		"the rename fails":            func(s *swap) { s.fail["docker rename boks-proxy boks-proxy.old"] = errors.New("refused") },
		"the rename's reply is lost":  func(s *swap) { s.lost["docker rename boks-proxy boks-proxy.old"] = true },
	}
	for name, setup := range cases {
		s := newSwap(oldImage)
		setup(s)
		_, err := s.upgrade(t)
		if err == nil || !strings.Contains(err.Error(), oldImage+" serves again") {
			t.Errorf("%s: want the failure and the old proxy back, got %v", name, err)
		}
		if want := map[string]box{Container: {"running", oldImage, Kind}}; !maps.Equal(s.boxes, want) {
			t.Errorf("%s: want the old proxy alone, running: %v\n%s", name, s.boxes, strings.Join(s.calls, "\n"))
		}
		if len(s.dark) > 0 {
			t.Errorf("%s: no proxy had the traffic after %q", name, s.dark)
		}
	}
}

// When the old proxy cannot be put back either — or is put back and does not answer — the error says
// so, and does not claim it serves; the stand-in goes on serving.
func TestUpgradeSaysWhenThePutBackFails(t *testing.T) {
	quick(t)
	cases := map[string]func(*swap){
		"the rename back fails": func(s *swap) {
			s.only["docker exec boks-proxy wget"] = errors.New("connection refused")
			s.fail["docker rename boks-proxy.old boks-proxy"] = errors.New("refused")
		},
		"the old one does not answer": func(s *swap) { s.fail["docker exec boks-proxy wget"] = errors.New("connection refused") },
	}
	for name, setup := range cases {
		s := newSwap(oldImage)
		setup(s)
		_, err := s.upgrade(t)
		if err == nil || !strings.Contains(err.Error(), "putting the old proxy back failed too") || strings.Contains(err.Error(), "serves again") ||
			!strings.Contains(err.Error(), "the new proxy failed") {
			t.Errorf("%s: want the failed put-back named, got %v", name, err)
		}
		if len(s.dark) > 0 || !s.sent || !strings.Contains(err.Error(), StandIn+" serves in its place") {
			t.Errorf("%s: want the stand-in left serving, and named: %v, dark after %q", name, err, s.dark)
		}
	}
}

// A boot leaves a running proxy alone whatever the config names, but says so.
func TestBootNamesAnotherImage(t *testing.T) {
	s := newSwap(oldImage)
	var log strings.Builder
	if err := Boot(context.Background(), s, &log, newImage, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "and the config names "+newImage+"; `boks proxy upgrade` replaces it once proxy_image names it") {
		t.Errorf("want the other image named: %s", log.String())
	}
	if s.at("docker stop") >= 0 || s.at("docker create") >= 0 {
		t.Errorf("a boot replaced the running proxy:\n%s", strings.Join(s.calls, "\n"))
	}
	s = newSwap(newImage)
	log.Reset()
	if err := Boot(context.Background(), s, &log, newImage, true); err != nil || strings.Contains(log.String(), "warning") {
		t.Errorf("the image the config names: want no warning, got %v %s", err, log.String())
	}
	// An older image the config names: the warning says so and that upgrade will not take it (boks#145).
	const running, older = "boks-caddy:2.11.7-ban10-gate9-go1.27.3", "boks-caddy:2.11.7-ban9-gate4-go1.27.3"
	s = newSwap(running)
	log.Reset()
	if err := Boot(context.Background(), s, &log, older, true); err != nil ||
		!strings.Contains(log.String(), "the config names the older "+older+"; `boks proxy upgrade` refuses") {
		t.Errorf("an older image: want it named older, got %v %s", err, log.String())
	}
}

// The ban and gate of a boks-caddy tag, with or without a registry and digest; gate 0 for a ban without
// one; no numbers for an image boks does not number.
func TestImageLevel(t *testing.T) {
	for _, c := range []struct {
		image     string
		ban, gate int
		ok        bool
	}{
		{"ghcr.io/kopandante/boks-caddy:2.11.7-fp0aab84d-ban10-gate9-go1.27.3@sha256:30f5", 10, 9, true},
		{"boks-caddy:2.11.7-fp0aab84d-ban9-gate4-go1.27.3", 9, 4, true},
		{"boks-caddy:2.11.7-ban10-gate11-go1.27.3-1a2b3c4", 10, 11, true},
		{"ghcr.io/kopandante/boks-caddy:2.11.7-ban8", 8, 0, true},
		{"localhost:5000/boks-caddy:2.11.7-ban3-go1.26", 3, 0, true},
		{"caddy:2.11.7-alpine", 0, 0, false},
		{"ghcr.io/x/urban12:1", 0, 0, false},
		{"", 0, 0, false},
	} {
		ban, gate, ok := imageLevel(c.image)
		if ban != c.ban || gate != c.gate || ok != c.ok {
			t.Errorf("%s: %d %d %v", c.image, ban, gate, ok)
		}
	}
}

// An upgrade to an image older than the running one by ban or gate is refused before anything is
// pulled or stopped — the fleet's boks with an old default would take a newer proxy back; --force
// takes it on purpose, and a newer image or one boks does not number goes as before (boks#145).
func TestUpgradeRefusesAnOlderImage(t *testing.T) {
	const running = "ghcr.io/kopandante/boks-caddy:2.11.7-fp0aab84d-ban10-gate9-go1.27.3@sha256:aa"
	older := "ghcr.io/kopandante/boks-caddy:2.11.7-fp0aab84d-ban9-gate4-go1.27.3@sha256:bb"
	for _, c := range []struct {
		image   string
		force   bool
		refused bool
	}{
		{older, false, true},
		{"ghcr.io/kopandante/boks-caddy:2.11.7-fp0aab84d-ban10-gate8-go1.27.3", false, true},
		{"ghcr.io/kopandante/boks-caddy:2.11.7-fp0aab84d-ban11-gate4-go1.27.3", false, true},
		{older, true, false},
		{"ghcr.io/kopandante/boks-caddy:2.11.7-fp0aab84d-ban10-gate10-go1.27.3", false, false},
		{"caddy:2.12.0-alpine", false, false},
	} {
		s := newSwap(running)
		var log strings.Builder
		err := Upgrade(context.Background(), s, &log, c.image, c.force, func(string) error { return nil })
		if refused := err != nil && strings.Contains(err.Error(), "older than the running"); refused != c.refused {
			t.Errorf("%s force=%v: %v", c.image, c.force, err)
			continue
		}
		if c.refused {
			if s.at("docker pull") >= 0 || s.at("docker stop") >= 0 || s.boxes[Container].image != running {
				t.Errorf("%s: touched the proxy before refusing: %v", c.image, s.calls)
			}
		} else if err != nil || s.boxes[Container].image != c.image {
			t.Errorf("%s force=%v: %v, runs %s", c.image, c.force, err, s.boxes[Container].image)
		}
	}
}

// An upgrade gives the old proxy 3 seconds to stop, not docker's 10: the wait is for its last requests. The stop that puts the old proxy back, and the swap of
// Reshape, keep docker's own.
func TestUpgradeStopsTheOldProxyIn3Seconds(t *testing.T) {
	s := newSwap(oldImage)
	if _, err := s.upgrade(t); err != nil {
		t.Fatal(err)
	}
	var stops []string
	for _, c := range s.calls {
		if strings.HasPrefix(c, "docker stop ") {
			stops = append(stops, c)
		}
	}
	if want := []string{"docker stop -t 3 " + Container}; !slices.Equal(stops, want) {
		t.Errorf("want %v, got %v", want, stops)
	}
	s = newSwap(oldImage)
	s.slow = true
	s.upgrade(t)
	if i := s.at("docker stop " + Container); i < 0 || s.calls[i] != "docker stop "+Container {
		t.Errorf("want the put-back stop with docker's own wait:\n%s", strings.Join(s.calls, "\n"))
	}
}

// signalledSwap is a swap server whose run is interrupted while call number at is under way.
type signalledSwap struct {
	*swap
	n, at  int
	signal context.CancelCauseFunc
}

func (s *signalledSwap) Run(ctx context.Context, args ...string) (string, error) {
	if ctx.Err() != nil {
		return "", context.Cause(ctx)
	}
	if s.n++; s.n == s.at {
		s.signal(remote.ErrInterrupted)
	}
	return s.swap.Run(ctx, args...)
}

// Interrupted at any call, an upgrade leaves one proxy running and none aside; once the old one is
// stopped it goes on to the new one rather than turn back.
func TestAnInterruptedUpgradeLeavesOneProxyRunning(t *testing.T) {
	before, after := 0, 0
	for at := 1; ; at++ {
		s := &signalledSwap{swap: newSwap(oldImage), at: at}
		ctx, cancel := context.WithCancelCause(context.Background())
		s.signal = cancel
		err := Upgrade(ctx, s, io.Discard, newImage, false, func(string) error { return nil })
		if s.n < at {
			break
		}
		b := s.boxes[Container]
		if b.state != "running" || len(s.boxes) != 1 {
			t.Fatalf("interrupted at call %d (%s): %v", at, s.calls[at-1], s.boxes)
		}
		if stopped := s.swap.at("docker stop") >= 0; stopped != (b.image == newImage) || stopped != (err == nil) {
			t.Errorf("interrupted at call %d (%s): runs %s, stopped %v, err %v", at, s.calls[at-1], b.image, stopped, err)
		}
		if b.image == newImage {
			after++
		} else {
			before++
		}
	}
	if before == 0 || after == 0 {
		t.Errorf("%d before the swap, %d after", before, after)
	}
}

// cutLeft are what a cut swap can leave of its stand-in, the proxy under its own name running: with the
// container gone the rules send the visitors nowhere.
func cutLeft() map[string]func(*swap) {
	stand := box{"running", oldImage, Kind}
	return map[string]func(*swap){
		"the container and the rules": func(s *swap) { s.boxes[StandIn], s.sent = stand, true },
		"the rules alone":             func(s *swap) { s.sent = true },
		"the container alone":         func(s *swap) { s.boxes[StandIn] = stand },
	}
}

// A boot, an upgrade and a policy's new container end whatever a cut swap left before they go on, and leave
// nothing of it themselves.
func TestWhatACutSwapLeftIsSettledFirst(t *testing.T) {
	quick(t)
	for name, run := range map[string]func(*swap) error{
		"boot":    func(s *swap) error { return Boot(context.Background(), s, io.Discard, oldImage, true) },
		"upgrade": func(s *swap) error { _, err := s.upgrade(t); return err },
		"upgrade to the image it runs": func(s *swap) error {
			return Upgrade(context.Background(), s, io.Discard, oldImage, false, func(string) error { return nil })
		},
	} {
		for left, setup := range cutLeft() {
			s := newSwap(oldImage)
			setup(s)
			if err := run(s); err != nil {
				t.Errorf("%s, %s: %v", name, left, err)
			}
			if s.sent || len(s.boxes) != 1 || s.boxes[Container].state != "running" {
				t.Errorf("%s, %s: rules %v, containers %v", name, left, s.sent, s.boxes)
			}
			// And while the proxy does not answer, no success and no traffic taken from the stand-in.
			s = newSwap(oldImage)
			setup(s)
			s.fail["docker exec "+Container+" wget"] = errors.New("connection refused")
			before, sent := maps.Clone(s.boxes), s.sent
			if err := run(s); err == nil || !strings.Contains(err.Error(), "`boks proxy boot`") || s.sent != sent || !maps.Equal(s.boxes, before) {
				t.Errorf("%s, %s, no answer: %v, rules %v, containers %v", name, left, err, s.sent, s.boxes)
			}
		}
	}
}

// The stand-in's failure to go does not fail the swap — the egress port the new proxy publishes waits for its
// policy — but an upgrade, which has nothing to apply after, says it is still there.
func TestAStandInThatDoesNotGo(t *testing.T) {
	s := reshapeServer()
	s.fail[standDownCall] = errors.New("connection lost")
	var log strings.Builder
	if err := Reshape(context.Background(), s, &log, openEgress); err != nil || !strings.Contains(log.String(), "warning: "+StandIn) {
		t.Errorf("reshape: %v\n%s", err, log.String())
	}
	s = newSwap(oldImage)
	s.fail[standDownCall] = errors.New("connection lost")
	if _, err := s.upgrade(t); err == nil || !strings.Contains(err.Error(), "may still serve") {
		t.Errorf("upgrade: %v", err)
	}
	// Only its reply lost, there is nothing to say.
	s = newSwap(oldImage)
	s.lost[standDownCall] = true
	if _, err := s.upgrade(t); err != nil || s.sent || len(s.boxes) != 1 {
		t.Errorf("the reply lost: %v %v", err, s.boxes)
	}
}

// A proxy that is not running has no traffic to hand over, and another container may publish its ports by now:
// no rule takes them from it, and an upgrade is what it was without a stand-in.
func TestAStoppedProxyIsReplacedWithoutAStandIn(t *testing.T) {
	quick(t)
	for _, taken := range []bool{false, true} {
		s := newSwap(oldImage)
		s.boxes[Container] = box{"exited", oldImage, Kind}
		if taken {
			s.fail["docker start "+Container+" "] = errors.New("port is already allocated")
		}
		_, err := s.upgrade(t)
		if (err != nil) != taken || s.sent || s.at(standInCall) >= 0 || s.at(firewallCall) >= 0 || s.at("docker create --name "+StandIn) >= 0 {
			t.Errorf("port taken %v: %v\n%s", taken, err, strings.Join(s.calls, "\n"))
		}
		if taken && strings.Contains(err.Error(), StandIn) {
			t.Errorf("names a stand-in there never was: %v", err)
		}
	}
}
