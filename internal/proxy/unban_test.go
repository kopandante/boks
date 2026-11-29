package proxy

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

const (
	imageOf  = "sh -c docker inspect -f '{{.Config.Image}}' boks-proxy"
	askUnban = "docker exec boks-proxy curl"
	ban13    = "ghcr.io/kopandante/boks-caddy:2.11.7-fp0aab84d-ban13-gate18-go1.27.3"
)

func unbanFake(image, answer string) *fake {
	return &fake{state: running, out: map[string]string{imageOf: image, askUnban: answer}, fail: map[string]error{}}
}

// One IP address alone, keyed as the ban handler keys it.
func TestUnbanAddrTakesOneAddress(t *testing.T) {
	for in, want := range map[string]string{"198.51.100.7": "198.51.100.7", " 2001:db8::1 ": "2001:db8::1", "::ffff:198.51.100.7": "198.51.100.7"} {
		if a, err := UnbanAddr(in); err != nil || a.String() != want {
			t.Errorf("%q: want %s, got %v %v", in, want, a, err)
		}
	}
	for _, in := range []string{"", "198.51.100.0/24", "198.51.100.7-198.51.100.9", "scanner.example.com", "fe80::1%eth0"} {
		if _, err := UnbanAddr(in); err == nil || !strings.Contains(err.Error(), "not one IP address") {
			t.Errorf("%q: want a refusal, got %v", in, err)
		}
	}
}

// The unban asks the module's admin route from inside the proxy, as a reload reaches Caddy, with the
// address form-encoded, and returns what the route lifted.
func TestUnbanAsksTheAdminRoute(t *testing.T) {
	f := unbanFake(ban13, `{"addr":"198.51.100.7","rule":false,"trap":true,"trap_until":"2026-11-30T13:03:00Z"}`+"\n"+unbanMark+"200")
	a, _ := UnbanAddr("198.51.100.7")
	u, err := Unban(context.Background(), f, a)
	if err != nil || !u.Trap || u.Rule || u.Addr != "198.51.100.7" || !u.TrapUntil.Equal(time.Date(2026, 11, 30, 13, 3, 0, 0, time.UTC)) {
		t.Fatalf("want the trap's ban lifted: %+v %v", u, err)
	}
	ask := f.calls[at(f.calls, askUnban)]
	if !strings.Contains(ask, "--data-urlencode addr=198.51.100.7 ") || !strings.Contains(ask, " --noproxy * ") || !strings.Contains(ask, " -w \\n"+unbanMark+"%{http_code} ") || !strings.HasSuffix(ask, " http://127.0.0.1:2019/boks/ban/unban") {
		t.Errorf("want one address posted to the unban route: %s", ask)
	}
}

// What refuses refuses before the route is asked: no proxy, a proxy not running (its bans went with
// it), a kamal-proxy, an image before ban13 — with what to do instead.
func TestUnbanRefusesWhereNoRouteIs(t *testing.T) {
	a, _ := UnbanAddr("198.51.100.7")
	for name, c := range map[string]struct{ state, image, want string }{
		"no proxy":      {"", ban13, "there is no boks-proxy"},
		"stopped":       {"exited\tcaddy", ban13, "its bans went with its process"},
		"paused":        {"paused\tcaddy", ban13, "unpause it"},
		"kamal-proxy":   {"running\t", ban13, "boks proxy migrate"},
		"before ban13":  {running, "ghcr.io/kopandante/boks-caddy:2.11.7-fp0aab84d-ban12-gate18-go1.27.3", "before ban13"},
		"before, a sha": {running, "ghcr.io/kopandante/boks-caddy:2.11.7-fp0aab84d-ban12-gate18-go1.27.3-95ebccd", "exempt_ranges"},
	} {
		f := unbanFake(c.image, "")
		f.state = c.state
		if _, err := Unban(context.Background(), f, a); err == nil || !strings.Contains(err.Error(), c.want) || at(f.calls, askUnban) >= 0 {
			t.Errorf("%s: want a refusal with %q and the route not asked, got %v", name, c.want, err)
		}
	}
}

// The route's own answers: 404 is an image boks does not number, without the route; another status is
// said with its body; a transport failure is said as one.
func TestUnbanSaysTheRoutesRefusal(t *testing.T) {
	a, _ := UnbanAddr("198.51.100.7")
	for answer, want := range map[string]string{
		"404 page not found\n" + unbanMark + "404":                                                                        "an image boks does not number, without the unban route",
		`{"error":"not one IP address"}` + "\n" + unbanMark + "400":                                                       `400 {"error":"not one IP address"}`,
		"{}garbage\n" + unbanMark + "200":                                                                                 "answered the unban",
		"{}\n" + unbanMark + "200":                                                                                        "not the answer of the unban route",
		`{"addr":"198.51.100.7"}` + "\n" + unbanMark + "200":                                                              "not the answer of the unban route",
		`{"addr":"198.51.100.7","rule":true,"trap":false}` + "\n" + unbanMark + "200":                                     "not the answer of the unban route",
		`{"addr":"198.51.100.8","rule":false,"trap":true,"trap_until":"2026-11-30T13:03:00Z"}` + "\n" + unbanMark + "200": "not the answer of the unban route",
	} {
		f := unbanFake("caddy:custom", answer)
		if _, err := Unban(context.Background(), f, a); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: want %q, got %v", answer, want, err)
		}
	}
	f := unbanFake(ban13, "404 page not found\n"+unbanMark+"404")
	if _, err := Unban(context.Background(), f, a); err == nil || !strings.Contains(err.Error(), "of ban13, and still its admin API has no /boks/ban/unban") {
		t.Errorf("a ban13 image without the route: want it said as such, got %v", err)
	}
	f = unbanFake(ban13, "")
	f.fail[askUnban] = errors.New("curl: (7) Failed to connect")
	if _, err := Unban(context.Background(), f, a); err == nil || !strings.Contains(err.Error(), "Failed to connect") {
		t.Errorf("want the transport's failure said, got %v", err)
	}
}

// The client and the module are separate Go modules: the path, the form field and the answer's fields
// are written in both, and read here from the module's source.
func TestUnbanAsksTheRouteTheModuleServes(t *testing.T) {
	src, err := os.ReadFile("../../proxy/ban/admin.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`unbanPath = "` + unbanPath + `"`, `PostForm.Get("addr")`,
		`json:"addr"`, `json:"rule"`, `json:"rule_until,omitzero"`, `json:"trap"`, `json:"trap_until,omitzero"`} {
		if !strings.Contains(string(src), s) {
			t.Errorf("proxy/ban/admin.go has no %s", s)
		}
	}
	tag, err := os.ReadFile("../../proxy/TAG")
	if err != nil {
		t.Fatal(err)
	}
	if ban, _, ok := imageLevel("boks-caddy:" + strings.TrimSpace(string(tag))); !ok || ban < unbanLevel {
		t.Errorf("proxy/TAG %s is before ban%d, the image with the route", tag, unbanLevel)
	}
}
