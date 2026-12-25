package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kopandante/boks/internal/remote"
)

// rmBot is a server with one copy of bot on its network.
func rmBot() *recorder {
	return &recorder{server: server{
		noNetwork:                         `{"boks.app":"bot"}`,
		"sh -c ids=$(docker ps -aq":       `{"id":"0123456789abcdef","name":"/bot-v1-1","labels":{"boks.app":"bot"},"networks":{"boks-bot":{}},"running":true}`,
		"docker volume ls":                "bot.data",
		"sh -c if [ -f '.boks/_proxy/cad": "absent",
	}}
}

func (r *recorder) removed() bool {
	return slices.ContainsFunc(r.calls, func(c string) bool {
		return strings.HasPrefix(c, "mkdir") || strings.HasPrefix(c, "ln ") || strings.HasPrefix(c, "rm ") ||
			strings.HasPrefix(c, "docker stop") || strings.HasPrefix(c, "docker rm") || strings.HasPrefix(c, "docker network rm")
	})
}

// Without its confirmation, or with another name anywhere, rm changes no server; alone it says what
// would go on each.
func TestRmActsOnlyOnItsConfirmation(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
		look bool
	}{
		{[]string{"rm"}, "takes the app's name", false},
		{[]string{"rm", "bot"}, "rm bot --confirm bot", true},
		{[]string{"rm", "bot-web"}, "describes bot, not bot-web", false},
		{[]string{"rm", "bot-web", "--confirm", "bot-web"}, "describes bot, not bot-web", false},
		{[]string{"rm", "bot", "--confirm"}, "takes the app's name", false},
		{[]string{"rm", "bot", "--confirm", "bot-web"}, "does not name bot", false},
		{[]string{"rm", "bot", "bot-web"}, "takes the app's name", false},
		{[]string{"rm", "bot", "--purge", "bot"}, "takes the app's name", false},
	} {
		a, b := rmBot(), rmBot()
		fleet(t, map[string]*recorder{"a": a, "b": b}, time.Now)
		var out strings.Builder
		err := dispatch(context.Background(), parseConfig(t, twoServers), c.args, &out)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: want %q, got %v", c.args, c.want, err)
		}
		if a.removed() || b.removed() {
			t.Errorf("%v: a server was changed: %v %v", c.args, a.calls, b.calls)
		}
		if looked := strings.Count(out.String(), "container bot-v1-1") == 2 && strings.Count(out.String(), "docker volume rm 'bot.data'") == 2; looked != c.look {
			t.Errorf("%v: printed\n%s", c.args, out.String())
		}
	}
}

func TestRmConfirmedRemovesOnEveryServer(t *testing.T) {
	a, b := rmBot(), rmBot()
	fleet(t, map[string]*recorder{"a": a, "b": b}, time.Now)
	var out strings.Builder
	if err := dispatch(context.Background(), parseConfig(t, twoServers), []string{"rm", "bot", "--confirm", "bot"}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	for _, r := range []*recorder{a, b} {
		if !r.ran("docker rm bot-v1-1") || !r.ran("docker network rm boks-bot") {
			t.Errorf("not removed: %v", r.calls)
		}
	}
}

// A refusal of the second server leaves the first whole.
func TestRmAsksEveryServerBeforeTheFirstChanges(t *testing.T) {
	a, b := rmBot(), rmBot()
	b.server["sh -c ids=$(docker ps -aq"] += "\n" + `{"id":"0123456789abcdef","name":"/web-v1-1","labels":{"boks.app":"web"},"networks":{"boks-bot":{}},"running":true}`
	fleet(t, map[string]*recorder{"a": a, "b": b}, time.Now)
	err := dispatch(context.Background(), parseConfig(t, twoServers), []string{"rm", "bot", "--confirm", "bot"}, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "b: bot is used by web (web-v1-1)") || !strings.Contains(err.Error(), "no server was changed") {
		t.Errorf("err = %v", errors.Unwrap(err))
	}
	if a.removed() || b.removed() {
		t.Errorf("a server was changed: %v %v", a.calls, b.calls)
	}
}

// advised is the command a message tells to run, as the shell hands it to boks.
func advised(t *testing.T, msg string) []string {
	t.Helper()
	m := regexp.MustCompile("`(boks -f [^`]*)`").FindStringSubmatch(msg)
	if m == nil {
		t.Fatalf("no command with its -f in:\n%s", msg)
	}
	out, err := exec.Command("sh", "-c", `boks() { printf '%s\n' "$@"; }; `+m[1]).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
}

// cutOnce is a server whose first docker stop fails.
type cutOnce struct {
	*recorder
	cut bool
}

func (c *cutOnce) Run(ctx context.Context, args ...string) (string, error) {
	if len(args) > 1 && args[1] == "stop" && !c.cut {
		c.cut = true
		return "", errors.New("connection reset")
	}
	return c.recorder.Run(ctx, args...)
}

// Two configs of one app, as a lab's beside the production one: the command printed after the plan of one,
// and the one printed after a cut run, run word for word, change that one's server and no other.
func TestRmAdvisesTheConfigItWasRunWith(t *testing.T) {
	t.Chdir(t.TempDir())
	for file, server := range map[string]string{"boks.yml": "prod", "the lab's $HOME.yml": "lab"} {
		if err := os.WriteFile(file, []byte("app: bot\nimage: x\nservers: ["+server+"]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		args          []string
		server, other string
	}{
		{[]string{"-f", "the lab's $HOME.yml", "rm", "bot"}, "lab", "prod"},
		{[]string{"rm", "bot"}, "prod", "lab"},
	} {
		rs := map[string]*recorder{"lab": rmBot(), "prod": rmBot()}
		fleet(t, rs, time.Now)
		on := map[string]remote.Runner{c.server: &cutOnce{recorder: rs[c.server]}, c.other: rs[c.other]}
		connect = func(host string) remote.Runner { return on[host] }
		args := c.args
		for _, step := range []string{"the plan", "the cut run"} {
			var errw strings.Builder
			if code := run(args, &strings.Builder{}, &errw); code != 1 {
				t.Fatalf("%v: %s: code %d: %s", c.args, step, code, errw.String())
			}
			if step == "the plan" && rs[c.server].removed() {
				t.Errorf("%v: the plan changed the server", c.args)
			}
			args = advised(t, errw.String())
		}
		var errw strings.Builder
		if code := run(args, &strings.Builder{}, &errw); code != 0 {
			t.Errorf("%v: after the cut: code %d: %s", c.args, code, errw.String())
		}
		if !rs[c.server].ran("docker rm bot-v1-1") || len(rs[c.other].calls) != 0 {
			t.Errorf("%v: want %s changed and %s not even asked: %v", c.args, c.server, c.other, rs[c.other].calls)
		}
	}
}
