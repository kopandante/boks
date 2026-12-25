package main

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"
)

// A rollback to a pruned private image logs in to the registry the release was recorded with when
// today's config does not (boks#60). A release recorded before the field goes as it always did, and a
// config that logs in to the release's registry keeps its own say on where the token is.
func TestRollbackLogsInToTheRegistryOfTheRelease(t *testing.T) {
	const (
		login    = "sh -c conf=${DOCKER_CONFIG:-$HOME/.docker}"
		state    = "sh -c out=$(docker image inspect"
		public   = "image: ghcr.io/x/bot\n"
		other    = "image: registry.other.dev/p\nregistry: {host: registry.other.dev, token_env: OTHER_TOKEN}\n"
		renamed  = "image: registry.depot.dev/p\nregistry: {host: registry.depot.dev, token_env: NEW_TOKEN}\n"
		recorded = `,"registry":{"host":"registry.depot.dev","user":"me","token_env":"DEPOT_TOKEN"}`
	)
	env := func(names ...string) map[string]string {
		m := map[string]string{}
		for _, n := range names {
			m[n] = "tok-" + n
		}
		return m
	}
	for _, c := range []struct {
		name, config, registry, image string
		env                           map[string]string
		token                         string // what the login is given; "" is no login
		user                          string
		anonymous                     bool   // the image is pulled without a login
		refused                       string // what the refusal says; the servers are then as they were
	}{
		{name: "block removed", config: public, registry: recorded, image: "absent", env: env("DEPOT_TOKEN"), token: "tok-DEPOT_TOKEN", user: "me"},
		{name: "another registry today", config: other, registry: recorded, image: "absent", env: env("DEPOT_TOKEN", "OTHER_TOKEN"), token: "tok-DEPOT_TOKEN", user: "me"},
		{name: "another registry today, its token missing", config: other, registry: recorded, image: "absent", env: env("DEPOT_TOKEN"), token: "tok-DEPOT_TOKEN", user: "me"},
		{name: "same registry, token renamed", config: renamed, registry: recorded, image: "absent", env: env("NEW_TOKEN"), token: "tok-NEW_TOKEN", user: "x-token"},
		{name: "image kept, no token", config: public, registry: recorded, image: "present"},
		{name: "no token", config: public, registry: recorded, image: "absent", refused: "DEPOT_TOKEN is not set"},
		{name: "no token, image unknown", config: public, registry: recorded, image: "unknown", refused: "could not tell whether"},
		{name: "old snapshot, block removed", config: public, image: "absent", env: env("DEPOT_TOKEN"), anonymous: true},
		{name: "old snapshot, block kept", config: renamed, image: "absent", env: env("NEW_TOKEN"), token: "tok-NEW_TOKEN", user: "x-token"},
	} {
		for _, servers := range []string{"[a]", "[a, b]"} {
			t.Run(c.name+" "+servers, func(t *testing.T) {
				boxes := map[string]*recorder{"a": botServer("bot-v2-2", "bot-v1-1"), "b": botServer("bot-v2-2", "bot-v1-1")}
				for _, s := range boxes {
					for k, v := range map[string]string{
						"cat .boks/bot/releases/bot-v1-1": `{"id":"bot-v1-1","app":"bot","image":"registry.depot.dev/p","tag":"v1","digest":"sha256:old","ports":[]` + c.registry + `}`,
						"docker image inspect":            `["CMD","true"]`,
						"docker inspect --format":         "healthy",
						"docker info --format":            `{"InsecureRegistryCIDRs":["127.0.0.0/8"],"IndexConfigs":{}}`,
						"getent ahosts":                   "34.1.2.3 STREAM registry.depot.dev",
						state:                             "present",
					} {
						s.server[k] = v
					}
				}
				last := boxes[strings.Trim(servers[len(servers)-2:], "]")]
				last.server[state] = c.image
				fleet(t, boxes, func() time.Time { return time.Unix(1700000000, 0) })
				lookup0 := lookupEnv
				lookupEnv = func(k string) (string, bool) { v, ok := c.env[k]; return v, ok }
				t.Cleanup(func() { lookupEnv = lookup0 })
				var log strings.Builder
				err := dispatch(context.Background(), parseConfig(t, "app: bot\nservers: "+servers+"\ndeploy_timeout: 2s\n"+c.config), []string{"rollback"}, &log)
				if c.refused != "" {
					if err == nil || !strings.Contains(err.Error(), c.refused) || !strings.Contains(err.Error(), "DEPOT_TOKEN") {
						t.Errorf("want a refusal with %q, got %v", c.refused, err)
					}
					for name, s := range boxes {
						if s.ran("docker run") || s.ran("docker stop") || s.ran("docker pull") || s.ran(login) {
							t.Errorf("%s must be left as it was: %v", name, s.calls)
						}
					}
					return
				}
				if err != nil || !last.ran("docker run -d --name bot-v1-1700000000") {
					t.Fatalf("want the rollback done: %v\n%v", err, last.calls)
				}
				if got := last.ran("docker pull registry.depot.dev/p@sha256:old"); got != c.anonymous {
					t.Errorf("pulled without a login: %v", got)
				}
				if last.ran(login) != (c.token != "") || c.token != "" && !slices.Contains(last.stdin, c.token) {
					t.Errorf("want the login given %q: %q", c.token, last.stdin)
				}
				for _, call := range last.calls {
					if strings.HasPrefix(call, login) && !strings.Contains(call, fmt.Sprintf("docker login 'registry.depot.dev' -u '%s'", c.user)) {
						t.Errorf("want the login of %s: %s", c.user, call)
					}
					if strings.HasPrefix(call, "docker run -d") && strings.Contains(call, " --pull never ") == c.anonymous {
						t.Errorf("only a private image is run with --pull never: %s", call)
					}
				}
				if strings.Contains(log.String(), "tok-") {
					t.Errorf("a token is printed: %s", log.String())
				}
			})
		}
	}
}

// The snapshot a deploy writes names the registry and the token's variable, never the token.
func TestADeployRecordsTheRegistryWithoutTheToken(t *testing.T) {
	a := botServer("bot-v2-2", "bot-v1-1")
	for k, v := range map[string]string{
		"docker info --format": `{"InsecureRegistryCIDRs":[],"IndexConfigs":{}}`, "docker image inspect": `["CMD","true"]`,
		"docker inspect --format": "healthy", "docker inspect --type image": "[]",
	} {
		a.server[k] = v
	}
	fleet(t, map[string]*recorder{"a": a}, func() time.Time { return time.Unix(1700000000, 0) })
	lookup0 := lookupEnv
	lookupEnv = func(k string) (string, bool) { return "tok-secret", k == "DEPOT_TOKEN" }
	t.Cleanup(func() { lookupEnv = lookup0 })
	cfg := parseConfig(t, "app: bot\nimage: registry.depot.dev/p\nservers: [a]\ndeploy_timeout: 2s\n"+
		"registry: {host: registry.depot.dev, token_env: DEPOT_TOKEN}\n")
	if err := dispatch(context.Background(), cfg, []string{"deploy", "v3"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	snapshot := ""
	for _, in := range a.stdin {
		if strings.Contains(in, `"id": "bot-v3-1700000000"`) {
			snapshot = in
		}
	}
	got := strings.Join(strings.Fields(snapshot), "")
	if !strings.Contains(got, `"registry":{"host":"registry.depot.dev","user":"x-token","token_env":"DEPOT_TOKEN"}`) || strings.Contains(got, "tok-secret") {
		t.Errorf("want the registry and no token: %s", snapshot)
	}
	// A boks before the field reads the snapshot still: on a newer format it would refuse every rollback.
	if !strings.Contains(got, `"version":12,`) {
		t.Errorf("the registry alone does not raise the format: %s", snapshot)
	}
}
