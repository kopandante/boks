package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"testing"
)

const (
	tagBan9  = "ghcr.io/kopandante/boks-caddy:2.11.7-fp0aab84d-ban9-gate4-go1.27.3"
	tagBan10 = "ghcr.io/kopandante/boks-caddy:2.11.7-fp0aab84d-ban10-gate9-go1.27.3"
	tagBan13 = "ghcr.io/kopandante/boks-caddy:2.11.7-fp0aab84d-ban13-gate18-go1.27.3"
)

// drifted is a server whose stopped proxy of image lacks the egress port its policy needs.
func drifted(image string) *swap {
	pol, _ := json.Marshal(openEgress)
	s := newSwap(image)
	s.boxes[Container] = box{"exited", image, Kind}
	s.out["sh -c if [ -f '.boks/_server/policy.json' ]"] = "present\n" + string(pol)
	s.out["docker inspect -f {{range"] = "443/tcp 80/tcp |"
	return s
}

func alone(image string) map[string]box { return map[string]box{Container: {"running", image, Kind}} }

// A boot that makes a stopped proxy again takes the config's image only where `boks proxy upgrade` would:
// named, and no older. Otherwise the proxy keeps its own, and the log says so (boks#147).
func TestBootMakesAStoppedProxyAgainWithoutTakingItBack(t *testing.T) {
	for name, c := range map[string]struct {
		has, config string
		named       bool
		want, says  string
	}{
		"the config names an older one":         {tagBan10, tagBan9, true, tagBan10, "keeps its image " + tagBan10 + ": the config names the older " + tagBan9},
		"the older one is built into boks":      {tagBan10, tagBan9, false, tagBan10, "names no proxy_image"},
		"the built-in one cannot be compared":   {oldImage, tagBan9, false, oldImage, "names no proxy_image"},
		"a newer one is built into boks":        {tagBan10, tagBan13, false, tagBan10, "names no proxy_image"},
		"the config names a newer one":          {tagBan10, tagBan13, true, tagBan13, ""},
		"the config names one without a number": {tagBan10, newImage, true, newImage, ""},
		"the config names the one it has":       {tagBan10, tagBan10, true, tagBan10, ""},
	} {
		s := drifted(c.has)
		var log strings.Builder
		if err := Boot(context.Background(), s, &log, c.config, c.named); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if !maps.Equal(s.boxes, alone(c.want)) {
			t.Errorf("%s: want %s alone, running: %v", name, c.want, s.boxes)
		}
		if i := s.at("docker create"); i < 0 || !strings.Contains(s.calls[i], "-p 3128:3128") {
			t.Errorf("%s: want the proxy made with the egress port: %v", name, s.calls)
		}
		if !strings.Contains(log.String(), c.says) || (c.says == "") == strings.Contains(log.String(), "warning") {
			t.Errorf("%s: want the log to say %q: %s", name, c.says, log.String())
		}
	}
}

// Wherever a boot is cut or fails while it makes the proxy again, the next one still knows the image the
// server ran, and leaves that proxy alone and running.
func TestABootAfterACutOneKeepsTheImage(t *testing.T) {
	lost := errors.New("connection lost")
	for name, c := range map[string]struct {
		setup  func(*swap)
		shaped bool // the container the next boot finds has the shape the policy needs
	}{
		"the create fails": {setup: func(s *swap) { s.fail["docker create"] = lost }},
		"cut before the create": {setup: func(s *swap) {
			s.fail["docker create"], s.fail["docker rename "+asideName] = lost, lost
		}},
		"the create's reply is lost":  {setup: func(s *swap) { s.lost["docker create"] = true }, shaped: true},
		"the rename's reply is lost":  {setup: func(s *swap) { s.lost["docker rename "+Container+" "+asideName] = true }},
		"the state directory is lost": {setup: func(s *swap) { s.fail["sh -c cd "] = lost }},
	} {
		s := drifted(tagBan10)
		c.setup(s)
		var log strings.Builder
		// On a command this boot does not run, the injected failure never fires: only the outcome counts.
		_ = Boot(context.Background(), s, &log, tagBan9, false)
		clear(s.fail)
		clear(s.lost)
		if c.shaped {
			s.out["docker inspect -f {{range"] = "3128/tcp 443/tcp 80/tcp |"
		}
		if err := Boot(context.Background(), s, &log, tagBan9, false); err != nil {
			t.Errorf("%s: the next boot: %v", name, err)
		}
		if !maps.Equal(s.boxes, alone(tagBan10)) {
			t.Errorf("%s: want %s alone, running: %v\n%s", name, tagBan10, s.boxes, log.String())
		}
	}
}

// An upgrade cut with the old proxy aside and nothing in its place is no server without a proxy either.
func TestBootPutsBackAProxyACutUpgradeSetAside(t *testing.T) {
	s := newSwap(tagBan10)
	s.boxes = map[string]box{asideName: {"exited", tagBan10, Kind}}
	var log strings.Builder
	if err := Boot(context.Background(), s, &log, tagBan9, false); err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(s.boxes, alone(tagBan10)) || !strings.Contains(log.String(), "putting back "+asideName) {
		t.Errorf("want the proxy put back: %v %s", s.boxes, log.String())
	}
}

// What cannot be decided safely is refused with the containers as they were: an image that cannot be
// read, and a second proxy aside, whose image only it knows.
func TestBootRefusesToMakeAgainWhatItCannotKeep(t *testing.T) {
	for want, setup := range map[string]func(*swap){
		"could not be read": func(s *swap) { s.boxes[Container] = box{"exited", "", Kind} },
		"cut short":         func(s *swap) { s.boxes[asideName] = box{"exited", tagBan13, Kind} },
	} {
		s := drifted(tagBan10)
		setup(s)
		before := maps.Clone(s.boxes)
		var log strings.Builder
		if err := Boot(context.Background(), s, &log, tagBan9, true); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: want the refusal, got %v", want, err)
		}
		if !maps.Equal(s.boxes, before) {
			t.Errorf("%s: want the containers as they were: %v", want, s.boxes)
		}
	}
}

// A proxy that docker keeps restarting, or a paused one, is not running and not stopped either: it is
// stopped before it is set aside, or stays under its name. Aside as it was, docker would not remove it, and
// with its restart policy it would take 80 and 443 from the new one when the daemon starts again.
func TestBootStopsWhatItSetsAside(t *testing.T) {
	for _, state := range []string{"restarting", "paused"} {
		s := drifted(tagBan10)
		s.boxes[Container] = box{state, tagBan10, Kind}
		var log strings.Builder
		if err := Boot(context.Background(), s, &log, tagBan9, false); err != nil || strings.Contains(log.String(), "could not be removed") {
			t.Errorf("%s: %v %s", state, err, log.String())
		}
		if !maps.Equal(s.boxes, alone(tagBan10)) {
			t.Errorf("%s: want one proxy, running: %v", state, s.boxes)
		}

		s = drifted(tagBan10)
		s.boxes[Container] = box{state, tagBan10, Kind}
		s.fail["docker stop"] = errors.New("did not stop")
		before := maps.Clone(s.boxes)
		if err := Boot(context.Background(), s, &log, tagBan9, false); err == nil || !maps.Equal(s.boxes, before) && !maps.Equal(s.boxes, alone(tagBan10)) {
			t.Errorf("%s, and it does not stop: want a refusal and the proxy as it was or running, got %v %v", state, err, s.boxes)
		}
	}
}

// A boot that could not make the proxy again leaves it as it was: one that was not stopped runs, for docker,
// told to stop it, will not start it any more, and its config may be good by now (boks#242).
func TestAFailedRecreateStartsWhatItStopped(t *testing.T) {
	lost := errors.New("connection lost")
	for name, setup := range map[string]func(*swap){
		"the create fails":                func(s *swap) { s.fail["docker create"] = lost },
		"the state directory is lost":     func(s *swap) { s.fail["sh -c cd "] = lost },
		"the rename fails":                func(s *swap) { s.fail["docker rename "+Container+" "+asideName] = lost },
		"the reply to the stop is lost":   func(s *swap) { s.lost["docker stop"] = true },
		"the reply to the rename is lost": func(s *swap) { s.lost["docker rename "+Container+" "+asideName] = true },
	} {
		for state, after := range map[string]string{"restarting": "running", "paused": "running", "exited": "exited", "created": "exited"} {
			s := drifted(tagBan10)
			s.boxes[Container] = box{state, tagBan10, Kind}
			setup(s)
			var log strings.Builder
			if err := Boot(context.Background(), s, &log, tagBan9, false); err == nil {
				t.Errorf("%s, %s: want the boot to fail", name, state)
			}
			if got := s.boxes[Container]; len(s.boxes) != 1 || got.image != tagBan10 || got.state != after && got.state != state {
				t.Errorf("%s, %s: want the proxy %s under its name, got %v", name, state, after, s.boxes)
			}
			if after == "running" && s.boxes[Container].state != "running" {
				t.Errorf("%s, %s: the proxy was left %s", name, state, s.boxes[Container].state)
			}
		}
	}
}
