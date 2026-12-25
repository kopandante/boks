package main

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kopandante/boks/internal/remote"
)

// A rollback to a pruned private image logs in to the registry the release was recorded with, with the
// token of today's config for that host or in the variable a person named (boks#60). A release recorded before the field goes as it always did, and a
// config that logs in to the release's registry keeps its own say on where the token is.
func TestRollbackLogsInToTheRegistryOfTheRelease(t *testing.T) {
	const (
		login    = "sh -c conf=${DOCKER_CONFIG:-$HOME/.docker}"
		state    = "sh -c out=$(docker image inspect"
		public   = "image: ghcr.io/x/bot\n"
		other    = "image: registry.other.dev/p\nregistry: {host: registry.other.dev, token_env: OTHER_TOKEN}\n"
		renamed  = "image: registry.depot.dev/p\nregistry: {host: registry.depot.dev, token_env: NEW_TOKEN}\n"
		recorded = `,"registry":{"host":"registry.depot.dev","user":"me"}`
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
		args                          string
		env                           map[string]string
		token                         string // what the login is given; "" is no login
		user                          string
		anonymous                     bool   // the image is pulled without a login
		refused                       string // what the refusal says; the servers are then as they were
	}{
		{name: "block removed, variable named", config: public, registry: recorded, image: "absent", args: " --token-env DEPOT_TOKEN", env: env("DEPOT_TOKEN"), token: "tok-DEPOT_TOKEN", user: "me"},
		{name: "variable named, then the id", config: public, registry: recorded, image: "absent", args: " --token-env DEPOT_TOKEN bot-v1-1", env: env("DEPOT_TOKEN"), token: "tok-DEPOT_TOKEN", user: "me"},
		{name: "block removed", config: public, registry: recorded, image: "absent", env: env("DEPOT_TOKEN"), refused: "from registry.depot.dev as me"},
		{name: "block removed, image unknown", config: public, registry: recorded, image: "unknown", env: env("DEPOT_TOKEN"), refused: "could not tell whether"},
		{name: "another registry today, variable named", config: other, registry: recorded, image: "absent", args: " --token-env DEPOT_TOKEN", env: env("DEPOT_TOKEN", "OTHER_TOKEN"), token: "tok-DEPOT_TOKEN", user: "me"},
		{name: "another registry today", config: other, registry: recorded, image: "absent", env: env("DEPOT_TOKEN", "OTHER_TOKEN"), refused: "--token-env"},
		{name: "same registry today", config: renamed, registry: recorded, image: "absent", env: env("NEW_TOKEN"), token: "tok-NEW_TOKEN", user: "x-token"},
		{name: "same registry today, variable named", config: renamed, registry: recorded, image: "absent", args: " --token-env DEPOT_TOKEN", env: env("DEPOT_TOKEN"), token: "tok-DEPOT_TOKEN", user: "x-token"},
		{name: "image kept", config: public, registry: recorded, image: "present"},
		{name: "variable named and not set", config: public, registry: recorded, image: "present", args: " --token-env DEPOT_TOKEN", refused: "DEPOT_TOKEN is not set"},
		{name: "no variable after the flag", config: public, registry: recorded, image: "present", args: " --token-env", refused: "--token-env needs"},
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
				err := dispatch(context.Background(), parseConfig(t, "app: bot\nservers: "+servers+"\ndeploy_timeout: 2s\n"+c.config), strings.Fields("rollback"+c.args), &log)
				if c.refused != "" {
					if err == nil || !strings.Contains(err.Error(), c.refused) {
						t.Errorf("want a refusal with %q, got %v", c.refused, err)
					}
					for name, s := range boxes {
						if s.ran("docker run") || s.ran("docker stop") || s.ran("docker pull") || len(s.stdin) > 0 {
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

// The snapshot a deploy writes names the registry, and neither the token nor its variable.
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
	if !strings.Contains(got, `"registry":{"host":"registry.depot.dev","user":"x-token"}`) || strings.Contains(got, "tok-secret") || strings.Contains(got, "DEPOT_TOKEN") {
		t.Errorf("want the registry and neither the token nor its variable: %s", snapshot)
	}
	// A boks before the field reads the snapshot still: on a newer format it would refuse every rollback.
	if !strings.Contains(got, `"version":12,`) {
		t.Errorf("the registry alone does not raise the format: %s", snapshot)
	}
}

// Whoever holds a server can write its snapshots. One naming a registry and a variable of theirs is sent
// nothing, whatever today's config logs in to, and a registry boks.yml could not name is refused.
func TestATamperedSnapshotIsSentNoSecret(t *testing.T) {
	for _, reg := range []struct{ image, host, says string }{
		{"evil.example.com/p", "evil.example.com", "--token-env"},
		{"registry.depot.dev/p", "evil.example.com", ""},
		{"evil.example.com/p", "registry.depot.dev", ""},
		{"127.0.0.1:5000/p", "127.0.0.1:5000", "loopback"},
		{"docker.io/x/p", "docker.io", "Docker Hub"},
	} {
		for _, today := range []string{"image: ghcr.io/x/bot\n", "image: registry.depot.dev/p\nregistry: {host: registry.depot.dev, token_env: DEPOT_TOKEN}\n"} {
			a := botServer("bot-v2-2", "bot-v1-1")
			a.server["cat .boks/bot/releases/bot-v1-1"] = `{"id":"bot-v1-1","app":"bot","image":"` + reg.image + `","tag":"v1","ports":[],` +
				`"registry":{"host":"` + reg.host + `","user":"x","token_env":"BWS_ACCESS_TOKEN"}}`
			a.server["sh -c out=$(docker image inspect"] = "absent"
			a.server["docker info --format"] = `{"InsecureRegistryCIDRs":[],"IndexConfigs":{}}`
			fleet(t, map[string]*recorder{"a": a}, func() time.Time { return time.Unix(1700000000, 0) })
			lookup0 := lookupEnv
			lookupEnv = func(k string) (string, bool) {
				if k == "BWS_ACCESS_TOKEN" {
					t.Errorf("%+v: the snapshot's variable is read", reg)
				}
				return "secret-of-" + k, true
			}
			err := dispatch(context.Background(), parseConfig(t, "app: bot\nservers: [a]\ndeploy_timeout: 2s\n"+today), []string{"rollback"}, io.Discard)
			lookupEnv = lookup0
			// Of an image on today's own registry the login is today's, and the snapshot's registry has no say.
			own := reg.image == "registry.depot.dev/p" && strings.Contains(today, "DEPOT_TOKEN")
			if own {
				if !slices.Contains(a.stdin, "secret-of-DEPOT_TOKEN") || a.ran("sh -c conf=") && strings.Contains(strings.Join(a.calls, "\n"), "evil.example.com") {
					t.Errorf("%+v: want today's login alone: %v %v", reg, err, a.calls)
				}
				continue
			}
			if err == nil || !strings.Contains(err.Error(), reg.says) || a.changed() || strings.Contains(strings.Join(append(a.stdin, a.calls...), "\n"), "secret-of-") {
				t.Errorf("%+v, today %q: want a refusal, nothing sent, nothing changed: %v %q %v", reg, today, err, a.stdin, a.calls)
			}
		}
	}
}

// answers gives a server's answers about the image in turn, the last one for good.
type answers struct {
	*recorder
	image *[]string
}

func (a answers) Run(ctx context.Context, args ...string) (string, error) {
	out, err := a.recorder.Run(ctx, args...)
	if strings.HasPrefix(strings.Join(args, " "), "sh -c out=$(docker image inspect") {
		out = (*a.image)[0]
		if len(*a.image) > 1 {
			*a.image = (*a.image)[1:]
		}
	}
	return out, err
}

// Without a token the image is asked about once, on every server before the first changes: docker's
// unclear answer on the second one's turn does not leave the app on two versions.
func TestAnUnclearAnswerDoesNotStopARollbackHalfway(t *testing.T) {
	for _, today := range []string{"image: ghcr.io/x/bot\n", "image: registry.depot.dev/p\nregistry: {host: registry.depot.dev, token_env: DEPOT_TOKEN}\n"} {
		boxes := map[string]*recorder{"a": botServer("bot-v2-2", "bot-v1-1"), "b": botServer("bot-v2-2", "bot-v1-1")}
		said := map[string]*[]string{"a": {"present"}, "b": {"present", "unknown"}}
		for _, s := range boxes {
			s.server["cat .boks/bot/releases/bot-v1-1"] = `{"id":"bot-v1-1","app":"bot","image":"registry.depot.dev/p","tag":"v1","ports":[],"registry":{"host":"registry.depot.dev","user":"x-token"}}`
			s.server["docker image inspect"] = `["CMD","true"]`
			s.server["docker inspect --format"] = "healthy"
		}
		fleet(t, boxes, func() time.Time { return time.Unix(1700000000, 0) })
		connect = func(host string) remote.Runner { return answers{boxes[host], said[host]} }
		lookup0 := lookupEnv
		lookupEnv = func(string) (string, bool) { return "", false }
		err := dispatch(context.Background(), parseConfig(t, "app: bot\nservers: [a, b]\ndeploy_timeout: 2s\n"+today), []string{"rollback"}, io.Discard)
		lookupEnv = lookup0
		for name, s := range boxes {
			if err != nil || !s.ran("docker run -d --name bot-v1-1700000000") {
				t.Errorf("%s: want both servers rolled back: %v", name, err)
			}
		}
		if len(*said["b"]) != 1 || (*said["b"])[0] != "unknown" {
			t.Errorf("the unclear answer was never given: %v", *said["b"])
		}
	}
}
