package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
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
		{[]string{"rm", "bot"}, "boks rm bot --confirm bot", true},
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
