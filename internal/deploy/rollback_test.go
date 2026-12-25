package deploy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kopandante/boks/internal/cert"
	"github.com/kopandante/boks/internal/config"
	"github.com/kopandante/boks/internal/proxy"
	"github.com/kopandante/boks/internal/release"
)

// The point of the journal: a rollback reproduces what actually ran — the image by digest, the
// ports and volumes of that release — rather than today's config with an old tag.
func TestRollbackRunsTheRecordedRelease(t *testing.T) {
	f := newFake()
	f.out["docker ps -a --filter name=^boks-proxy$"] = caddyUp
	f.out["sh -c ls -1"] = "demo-v1-1.json\ndemo-v2-2.json\n"
	f.out["sh -c cat '.boks/demo/current'"] = "demo-v2-2\n"
	f.out["cat .boks/demo/releases/demo-v2-2.json"] = `{"id":"demo-v2-2","previous":"demo-v1-1"}`
	f.out["cat .boks/demo/releases/demo-v1-1.json"] = `{
		"id":"demo-v1-1","app":"demo","image":"ghcr.io/x/y","tag":"v1","digest":"sha256:old",
		"ports":[{"name":"web","port":3000,"host":"demo.example.com","health_path":"/up","health_port":0}],
		"volumes":["data:/data"],"network":"boks","env_path":".boks/demo/demo-v1-1.env"}`
	f.out["sh -c test -f"] = "present"
	if err := Rollback(context.Background(), f, io.Discard, parse(t, onePort), "", fixed); err != nil {
		t.Fatal(err)
	}
	if !f.has("docker run -d --name demo-v1-1700000000") {
		t.Fatalf("no container started: %v", f.calls)
	}
	joined := strings.Join(f.calls, "\n")
	if !strings.Contains(joined, "ghcr.io/x/y@sha256:old") {
		t.Errorf("the image must be pinned by the recorded digest: %v", f.calls)
	}
	if !strings.Contains(joined, "--env-file .boks/demo/demo-v1-1.env") {
		t.Errorf("the environment of that release must be used: %v", f.calls)
	}
	if !strings.Contains(f.uploads[".boks/_proxy/caddy.next.json"], `"dial": "demo-v1-1700000000:3000"`) {
		t.Errorf("routes must point at the restored container: %v", f.calls)
	}
	if !strings.Contains(f.appends[".boks/demo/journal.jsonl"], `"action":"rollback"`) {
		t.Errorf("the rollback must be journalled: %q", f.appends[".boks/demo/journal.jsonl"])
	}
}

// Without the environment file the release cannot be reproduced, only approximated — say so
// instead of starting the app with today's variables under an old image.
func TestRollbackRefusesWhenTheReleaseEnvIsGone(t *testing.T) {
	f := newFake()
	f.out["docker ps -a --filter name=^boks-proxy$"] = caddyUp
	f.out["sh -c ls -1"] = "demo-v1-1.json\ndemo-v2-2.json\n"
	f.out["sh -c cat '.boks/demo/current'"] = "demo-v2-2\n"
	f.out["cat .boks/demo/releases/demo-v2-2.json"] = `{"id":"demo-v2-2","previous":"demo-v1-1"}`
	f.out["cat .boks/demo/releases/demo-v1-1.json"] = `{"id":"demo-v1-1","app":"demo","image":"ghcr.io/x/y","tag":"v1","env_path":".boks/demo/demo-v1-1.env"}`
	err := Rollback(context.Background(), f, io.Discard, parse(t, onePort), "", fixed)
	if err == nil || !strings.Contains(err.Error(), "cannot be reproduced") {
		t.Fatalf("want a refusal about the missing environment, got %v", err)
	}
	if f.has("docker") || len(f.appends) > 0 {
		t.Errorf("the refusal must come before anything on the server changes: %v", f.calls)
	}

	// An app without routes is where it matters most: the running copy would be stopped first.
	bot := botReleases("healthy")
	delete(bot.out, "sh -c test -f")
	if err := Rollback(context.Background(), bot, io.Discard, parse(t, noPorts), "", quick()); err == nil {
		t.Fatal("want a refusal about the missing environment")
	}
	if bot.has("docker") || len(bot.appends) > 0 {
		t.Errorf("the running copy must be left alone: %v", bot.calls)
	}
}

func TestRollbackWithoutAnyEarlierRelease(t *testing.T) {
	f := newFake()
	f.out["docker ps -a --filter name=^boks-proxy$"] = caddyUp
	err := Rollback(context.Background(), f, io.Discard, parse(t, onePort), "", fixed)
	if err == nil || !strings.Contains(err.Error(), "no earlier release") {
		t.Fatalf("want a clear refusal, got %v", err)
	}
}

// botReleases is a server where bot-v2-2 is current and running, and bot-v1-1 is the release
// before it, recorded with its digest and environment file.
func botReleases(health string) *fake {
	f := newFake()
	f.out["docker ps -a --filter label=boks.app=bot"] = "bot-v2-2\t[]\n"
	f.out["docker ps --filter label=boks.app=bot"] = "bot-v2-2\n"
	f.out["docker image inspect"] = `["CMD-SHELL","redis-cli ping"]`
	f.out["docker inspect --format"] = health
	f.out["sh -c test -f"] = "present"
	f.out["sh -c ls -1"] = "bot-v1-1.json\nbot-v2-2.json\n"
	f.out["sh -c cat '.boks/bot/current'"] = "bot-v2-2\n"
	f.out["cat .boks/bot/releases/bot-v2-2.json"] = `{"id":"bot-v2-2","previous":"bot-v1-1"}`
	f.out["cat .boks/bot/releases/bot-v1-1.json"] = `{"id":"bot-v1-1","app":"bot","image":"ghcr.io/x/bot","tag":"v1",
		"digest":"sha256:old","ports":[],"volumes":["data:/data"],"network":"boks","env_path":".boks/bot/bot-v1-1.env"}`
	return f
}

// A rollback of an app without routes replaces it in place, exactly as a deploy does: two copies
// of Redis on one volume, or two workers on one queue, are what this path exists to prevent.
func TestRoutelessRollbackStopsTheRunningCopyFirst(t *testing.T) {
	f := botReleases("healthy")
	// The config publishes a port today; the release being restored did not, and it is the
	// release that decides how it runs.
	routedNow := noPorts + "ports:\n  - {name: web, port: 80, host: bot.example.com}\n"
	if err := Rollback(context.Background(), f, io.Discard, parse(t, routedNow), "", quick()); err != nil {
		t.Fatal(err)
	}
	stop, run := f.callAt("docker stop bot-v2-2"), f.callAt("docker run -d --name bot-v1-1700000000")
	if stop < 0 || run < 0 || stop > run {
		t.Fatalf("the running copy must be stopped before the restored one starts: %v", f.calls)
	}
	if !strings.HasSuffix(f.calls[run], "-v bot.data:/data ghcr.io/x/bot@sha256:old") {
		t.Errorf("the recorded volumes and digest must be run: %s", f.calls[run])
	}
	if f.has("docker pull") || touchesProxy(f) {
		t.Errorf("a rollback of an app without routes neither pulls nor touches the proxy: %v", f.calls)
	}
}

// A restored release that never becomes healthy is removed before the copy it replaced comes back.
func TestRoutelessRollbackBringsTheOldCopyBack(t *testing.T) {
	f := botReleases("unhealthy")
	err := Rollback(context.Background(), f, io.Discard, parse(t, noPorts), "", quick())
	if err == nil {
		t.Fatal("want the unhealthy release to fail the rollback")
	}
	removed, restarted := f.callAt("docker rm -f -v bot-v1-1700000000"), f.callAt("docker start bot-v2-2")
	if removed < 0 || restarted < 0 || removed > restarted {
		t.Errorf("the restored copy must be gone before the old one restarts: %v", f.calls)
	}
	if f.uploads[".boks/bot/current"] != "" {
		t.Errorf("a failed rollback must not move current: %v", f.uploads)
	}
}

// A stop that fails is the guarantee failing: the restored copy must not start next to it.
func TestRoutelessRollbackRefusesWhenTheStopFails(t *testing.T) {
	f := botReleases("healthy")
	f.fail["docker stop bot-v2-2"] = errors.New("daemon busy")
	err := Rollback(context.Background(), f, io.Discard, parse(t, noPorts), "", quick())
	if err == nil || !strings.Contains(err.Error(), "could not stop bot-v2-2") {
		t.Fatalf("want a refusal about the stop, got %v", err)
	}
	if f.has("docker run") {
		t.Errorf("nothing may start after a failed stop: %v", f.calls)
	}
}

// The restored release keeps its id, so the next rollback goes further back instead of returning
// to the release just left.
func TestRollbackPointsCurrentAtTheRestoredRelease(t *testing.T) {
	f := botReleases("healthy")
	if err := Rollback(context.Background(), f, io.Discard, parse(t, noPorts), "", quick()); err != nil {
		t.Fatal(err)
	}
	if got := f.uploads[".boks/bot/current"]; got != "bot-v1-1\n" {
		t.Errorf("current must name the restored release, got %q", got)
	}
	for path := range f.uploads {
		if strings.HasPrefix(path, ".boks/bot/releases/") {
			t.Errorf("a rollback must not record a copy of the release under a new id: %s", path)
		}
	}
	if !strings.Contains(f.appends[botJournal], `"result":"ok"`) {
		t.Errorf("the rollback's entry must be closed: %q", f.appends[botJournal])
	}
}

// Without a record of what serves now, retiring the copy that served before would delete the last
// trace of it while `current` still names it.
func TestRollbackKeepsTheOldCopyWhenCurrentCannotBeMoved(t *testing.T) {
	f := botReleases("healthy")
	f.pipeFail = func(path, _ string) error {
		if path == ".boks/bot/current" {
			return errors.New("disk full")
		}
		return nil
	}
	err := Rollback(context.Background(), f, io.Discard, parse(t, noPorts), "", quick())
	if err == nil || !strings.Contains(err.Error(), "could not record it") || !strings.Contains(err.Error(), "`boks rollback bot-v1-1` again") {
		t.Fatalf("want the unrecorded rollback reported with the rollback to repeat, got %v", err)
	}
	if f.has("docker rm -v bot-v2-2") {
		t.Errorf("the previous copy must be kept: %v", f.calls)
	}
}

// A rollback routes the hosts through the current certificate, as a deploy does: it refuses while
// the file is missing and, once routed, records that the proxy has loaded it.
func TestRollbackHandlesTheCertificateLikeADeploy(t *testing.T) {
	withCert := onePort + "cert: {domains: [\"*.example.com\"], dns: cloudflare, email: a@example.com}\n"
	snapshot := func(f *fake) {
		f.out["sh -c ls -1"] = "demo-v1-1.json\ndemo-v2-2.json\n"
		f.out["sh -c cat '.boks/demo/current'"] = "demo-v2-2\n"
		f.out["cat .boks/demo/releases/demo-v2-2.json"] = `{"id":"demo-v2-2","previous":"demo-v1-1"}`
		f.out["cat .boks/demo/releases/demo-v1-1.json"] = `{"id":"demo-v1-1","app":"demo","image":"ghcr.io/x/y","tag":"v1",
			"ports":[{"name":"web","port":3000,"host":"demo.example.com"}],"network":"boks"}`
	}

	missing := routedFake(t)
	snapshot(missing)
	err := Rollback(context.Background(), missing, io.Discard, parse(t, withCert), "", fixed)
	if err == nil || !strings.Contains(err.Error(), "boks cert issue") {
		t.Fatalf("want a refusal while the certificate is missing, got %v", err)
	}
	if missing.has("docker run") {
		t.Errorf("nothing may start without the certificate: %v", missing.calls)
	}

	f := routedFake(t)
	snapshot(f)
	f.out["docker exec boks-proxy cat /certs/boks/_.example.com.crt"] = "-----BEGIN CERTIFICATE-----"
	if err := Rollback(context.Background(), f, io.Discard, parse(t, withCert), "", fixed); err != nil {
		t.Fatal(err)
	}
	marked := false
	for _, c := range f.calls {
		if strings.HasPrefix(c, "docker exec -i -u 0 boks-proxy sh -c") && strings.Contains(c, "_.example.com.restarted") {
			marked = true
		}
	}
	if !marked {
		t.Errorf("the reload read the certificate, which must be recorded as loaded: %v", f.calls)
	}
	if !strings.Contains(f.uploads[".boks/_proxy/caddy.next.json"], `"certificate": "/certs/boks/_.example.com.crt"`) {
		t.Errorf("the host under the certificate is served from its file:\n%s", f.uploads[".boks/_proxy/caddy.next.json"])
	}
}

// An explicit id is the release returned to, whatever the current one was deployed over; and the
// route and mounts are the recorded ones, not those the config names today.
func TestRollbackToAnExplicitRelease(t *testing.T) {
	f := newFake()
	f.out["docker ps -a --filter name=^boks-proxy$"] = caddyUp
	f.out["sh -c ls -1"] = "demo-v1-1.json\ndemo-v2-2.json\ndemo-v3-3.json\n"
	f.out["sh -c cat '.boks/demo/current'"] = "demo-v3-3\n"
	f.out["cat .boks/demo/releases/demo-v3-3.json"] = `{"id":"demo-v3-3","previous":"demo-v2-2"}`
	f.out["cat .boks/demo/releases/demo-v1-1.json"] = `{"id":"demo-v1-1","app":"demo","image":"ghcr.io/x/y","tag":"v1",
		"digest":"sha256:one","ports":[{"name":"web","port":4000,"host":"old.example.com"}],"volumes":["data:/data"],"network":"legacy"}`
	cfg := parse(t, strings.Replace(onePort, "volumes: [data:/data]", "volumes: [cache:/cache]", 1))
	if err := Rollback(context.Background(), f, io.Discard, cfg, "demo-v1-1", fixed); err != nil {
		t.Fatal(err)
	}
	run := f.callAt("docker run")
	if run < 0 || !strings.HasSuffix(f.calls[run], "-v demo.data:/data ghcr.io/x/y@sha256:one") || strings.Contains(f.calls[run], "cache") {
		t.Errorf("want release v1 with its own mounts only, got %v", f.calls)
	}
	// A release recorded before networks were (no version, a shared network named) comes back on the
	// app's own network under its alias, not on the shared network it ran on.
	if run >= 0 && !strings.Contains(f.calls[run], "--network boks-demo --network-alias demo ") {
		t.Errorf("want the app's own network, got %s", f.calls[run])
	}
	if next := f.uploads[".boks/_proxy/caddy.next.json"]; !strings.Contains(next, `"dial": "demo-v1-1700000000:4000"`) || !strings.Contains(next, `"old.example.com"`) {
		t.Errorf("the route must be the recorded one, port and host: %v", f.calls)
	}
	if got := f.uploads[".boks/demo/current"]; got != "demo-v1-1\n" {
		t.Errorf("current must name the release asked for, got %q", got)
	}
}

// A connection that drops while asking is not an answer that the file is gone.
func TestRollbackDoesNotMistakeAFailedCheckForAMissingEnv(t *testing.T) {
	f := botReleases("healthy")
	f.fail["sh -c test -f"] = errors.New("connection reset")
	err := Rollback(context.Background(), f, io.Discard, parse(t, noPorts), "", quick())
	if err == nil || strings.Contains(err.Error(), "cannot be reproduced") || !strings.Contains(err.Error(), "connection reset") {
		t.Fatalf("want the connection failure reported as such, got %v", err)
	}
	if f.has("docker") {
		t.Errorf("nothing may change: %v", f.calls)
	}
}

// keep applies to the recorded releases after a rollback too, as it did when a rollback was a
// deploy; the restored release is current, so it is never the one that goes.
func TestRollbackPrunesReleasesBeyondKeep(t *testing.T) {
	f := botReleases("healthy")
	f.out["cat .boks/bot/releases/bot-v2-2.json"] = `{"id":"bot-v2-2","image":"ghcr.io/x/bot","tag":"v2","previous":"bot-v1-1"}`
	f.out[recordedRead] = `{"image":"ghcr.io/x/bot","tag":"v1","digest":"sha256:old"}`
	f.out["docker images --digests ghcr.io/x/bot"] = "v2 <none> id-v2\nv1 sha256:old id-v1\n"
	cfg := parse(t, noPorts+"keep: 1\n")
	if err := Rollback(context.Background(), f, io.Discard, cfg, "", quick()); err != nil {
		t.Fatal(err)
	}
	if !f.has("rm -rf .boks/bot/releases/bot-v2-2.json") || f.has("rm -rf .boks/bot/releases/bot-v1-1.json") {
		t.Errorf("want the release left behind pruned and the restored one kept: %v", f.calls)
	}
	// And the image of the release left behind goes with it, once its copy is retired.
	if !f.has("docker rmi ghcr.io/x/bot:v2") || f.has("docker rmi ghcr.io/x/bot:v1") || f.lastAt("docker rm -v bot-v2-2") > f.callAt("docker rmi") {
		t.Errorf("want v2's image pruned after its copy is gone, v1's kept: %v", f.calls)
	}
}

// A command over several servers names its releases with one stamp, so a release has one id
// everywhere: the id `boks releases` prints for one server is the one `boks rollback` finds on all.
func TestStampNamesTheRelease(t *testing.T) {
	f := routedFake(t)
	o := fixed
	o.Stamp = time.Unix(1600000000, 0)
	if err := Run(context.Background(), f, io.Discard, parse(t, onePort), "v2", o); err != nil {
		t.Fatal(err)
	}
	if !f.has("docker run -d --name demo-v2-1600000000") || f.uploads[".boks/demo/current"] != "demo-v2-1600000000\n" {
		t.Errorf("want the release named by the stamp, not by the clock: %v", f.calls)
	}
}

// The check a multi-server rollback runs on every server first: it refuses where the release is
// not recorded and changes nothing anywhere.
func TestCheckRollbackChangesNothing(t *testing.T) {
	f := botReleases("healthy")
	if target, err := CheckRollback(context.Background(), f, parse(t, noPorts), ""); err != nil || target != "bot-v1-1" {
		t.Fatalf("want the previous release, which is there and reproducible: %q %v", target, err)
	}
	if _, err := CheckRollback(context.Background(), f, parse(t, noPorts), "bot-v9-9"); err == nil {
		t.Error("want a refusal for a release this server does not have")
	}
	// It reads (the proxy's state is asked, as below); it runs nothing that changes the server.
	for _, change := range []string{"docker run", "docker stop", "docker rm", "docker start", "docker create", "docker rename", "docker network create", "mkdir"} {
		if f.has(change) {
			t.Errorf("a check must not change the server (%s): %v", change, f.calls)
		}
	}
	if len(f.uploads) > 0 || len(f.appends) > 0 {
		t.Errorf("a check must not change the server: %v %v", f.uploads, f.appends)
	}
}

// The check refuses a release whose CPU cap this server cannot give, so a rollback over several
// servers stops before the first one moves.
func TestCheckRollbackRefusesMoreCPUsThanTheServerHas(t *testing.T) {
	f := botReleases("healthy")
	f.out["cat .boks/bot/releases/bot-v1-1.json"] = `{"version":12,"id":"bot-v1-1","app":"bot","image":"ghcr.io/x/bot","tag":"v1",
		"digest":"sha256:old","ports":[],"networks":[{"name":"boks-bot","aliases":["bot"]}],"env_path":".boks/bot/bot-v1-1.env","cpus":"4"}`
	f.out[ncpu] = "2"
	if _, err := CheckRollback(context.Background(), f, parse(t, noPorts), ""); err == nil || !strings.Contains(err.Error(), "more than the 2 CPUs") {
		t.Errorf("want the refusal, got %v", err)
	}
}

// A server still on kamal-proxy refuses a rollback with routes partway through: the check asks first,
// so a rollback over several servers does not leave the earlier ones on another release.
func TestCheckRollbackAsksForTheMigration(t *testing.T) {
	f := botReleases("healthy")
	f.out[proxyState] = "running\t"
	if _, err := CheckRollback(context.Background(), f, parse(t, noPorts), ""); err != nil {
		t.Errorf("no routes either side: kamal-proxy is not in the way, got %v", err)
	}
	f.out["cat .boks/bot/releases/bot-v1-1.json"] = strings.Replace(f.out["cat .boks/bot/releases/bot-v1-1.json"],
		`"ports":[]`, `"tls":true,"ports":[{"name":"web","port":80,"host":"bot.example.com"}]`, 1)
	if _, err := CheckRollback(context.Background(), f, parse(t, noPorts), ""); err == nil || !strings.Contains(err.Error(), "boks proxy migrate") {
		t.Errorf("want the migration asked for, got %v", err)
	}
}

// The health check belongs to the release: a rollback starts the restored copy with the one it
// recorded — a stock image would otherwise come back with none — and with none when it recorded
// none, whatever the config says today.
func TestRollbackRestoresTheHealthcheckOfTheRelease(t *testing.T) {
	f := botReleases("healthy")
	f.out["docker image inspect"] = ""
	f.out["cat .boks/bot/releases/bot-v1-1.json"] = `{"version":5,"id":"bot-v1-1","app":"bot","image":"ghcr.io/x/bot","tag":"v1",
		"digest":"sha256:old","ports":[],"volumes":["data:/data"],"networks":[{"name":"boks-bot","aliases":["bot"]}],
		"env_path":".boks/bot/bot-v1-1.env","healthcheck":{"cmd":"pg_isready","interval":"1s"}}`
	today := parse(t, noPorts+"healthcheck: {cmd: \"true\", interval: 1500ms}\n")
	if err := Rollback(context.Background(), f, io.Discard, today, "", quick()); err != nil {
		t.Fatal(err)
	}
	if run := f.calls[f.callAt("docker run")]; !strings.Contains(run, " --health-cmd pg_isready --health-interval 1s ") {
		t.Errorf("the restored copy must run the recorded check, not today's: %s", run)
	}

	g := botReleases("healthy")
	if err := Rollback(context.Background(), g, io.Discard, parse(t, noPorts+"healthcheck: {cmd: true, interval: 1s}\n"), "", quick()); err != nil {
		t.Fatal(err)
	}
	if run := g.calls[g.callAt("docker run")]; strings.Contains(run, "--health-cmd") {
		t.Errorf("a release recorded without a check runs with the image's own, not today's: %s", run)
	}
}

// The recorded check meets today's deploy_timeout only at a rollback: an interval the wait does not
// outlast is refused before anything is stopped, by the check as well as by the rollback.
func TestRollbackRefusesAHealthcheckTheDeployTimeoutCannotWaitFor(t *testing.T) {
	f := botReleases("healthy")
	f.out["cat .boks/bot/releases/bot-v1-1.json"] = `{"version":5,"id":"bot-v1-1","app":"bot","image":"ghcr.io/x/bot","tag":"v1",
		"digest":"sha256:old","ports":[],"volumes":["data:/data"],"networks":[{"name":"boks-bot","aliases":["bot"]}],
		"env_path":".boks/bot/bot-v1-1.env","healthcheck":{"cmd":"pg_isready","interval":"2s"}}`
	cfg := parse(t, noPorts) // deploy_timeout 2s: equal is not shorter
	if _, err := CheckRollback(context.Background(), f, cfg, ""); err == nil || !strings.Contains(err.Error(), "raise deploy_timeout") {
		t.Errorf("the check must refuse, got %v", err)
	}
	if err := Rollback(context.Background(), f, io.Discard, cfg, "", quick()); err == nil || !strings.Contains(err.Error(), "raise deploy_timeout") {
		t.Fatalf("want a refusal naming deploy_timeout, got %v", err)
	}
	if f.has("docker stop") || f.has("docker run") || f.has("docker create") {
		t.Errorf("nothing may be stopped or started: %v", f.calls)
	}
}

// A rollback serves the release's ports with today's TLS and certificate: a wildcard the release
// served without TLS cannot be served with TLS and no certificate for it — HTTP-01 does not issue one.
func TestRollbackRefusesAWildcardTodaysTLSCannotServe(t *testing.T) {
	f := botReleases("healthy")
	f.out["cat .boks/bot/releases/bot-v1-1.json"] = `{"version":9,"id":"bot-v1-1","app":"bot","image":"ghcr.io/x/bot","tag":"v1",
		"digest":"sha256:old","ports":[{"name":"web","port":80,"host":"*.example.com","health_path":"","health_port":0}],
		"volumes":["data:/data"],"networks":[{"name":"boks-bot","aliases":["bot"]}],"env_path":".boks/bot/bot-v1-1.env"}`
	cfg := parse(t, noPorts+"tls: true\nports: [{name: web, port: 80, host: bot.example.com}]\n")
	if _, err := CheckRollback(context.Background(), f, cfg, ""); err == nil || !strings.Contains(err.Error(), "needs a cert") {
		t.Errorf("the check must refuse, got %v", err)
	}
	if err := Rollback(context.Background(), f, io.Discard, cfg, "", quick()); err == nil || !strings.Contains(err.Error(), "needs a cert") {
		t.Fatalf("want a refusal naming the certificate, got %v", err)
	}
	if f.has("docker stop") || f.has("docker run") || f.has("docker create") {
		t.Errorf("nothing may be stopped or started: %v", f.calls)
	}
}

// A rollback mounts the files its release ran with, from that release's own directory, and refuses
// before anything changes when they are gone.
func TestRollbackMountsTheFilesOfTheRelease(t *testing.T) {
	v1 := `{"version":6,"id":"bot-v1-1","app":"bot","image":"ghcr.io/x/bot","tag":"v1","digest":"sha256:old","ports":[],
		"networks":[{"name":"boks-bot","aliases":["bot"]}],"env_path":".boks/bot/bot-v1-1.env",
		"files":[{"name":"0-site.conf","target":"/etc/site.conf"},{"name":"1-mime.types","target":"/etc/mime.types"}]}`
	f := botReleases("healthy")
	f.out["cat .boks/bot/releases/bot-v1-1.json"] = v1
	f.out["sh -c for f in '.boks/bot/files/bot-v1-1/0-site.conf' '.boks/bot/files/bot-v1-1/1-mime.types';"] = "present"
	f.out["sh -c cd '.boks/bot/files/bot-v1-1' && pwd -P"] = "/home/u/.boks/bot/files/bot-v1-1"
	if err := Rollback(context.Background(), f, io.Discard, parse(t, noPorts), "", quick()); err != nil {
		t.Fatal(err)
	}
	if run := f.calls[f.callAt("docker run")]; !strings.Contains(run, " -v /home/u/.boks/bot/files/bot-v1-1/0-site.conf:/etc/site.conf:ro ") ||
		!strings.Contains(run, " -v /home/u/.boks/bot/files/bot-v1-1/1-mime.types:/etc/mime.types:ro ") {
		t.Errorf("the restored copy must mount the release's own files: %s", run)
	}

	g := botReleases("healthy")
	g.out["cat .boks/bot/releases/bot-v1-1.json"] = v1
	g.out["sh -c for f in"] = ".boks/bot/files/bot-v1-1/1-mime.types"
	err := Rollback(context.Background(), g, io.Discard, parse(t, noPorts), "", quick())
	if err == nil || !strings.Contains(err.Error(), "cannot be reproduced") {
		t.Fatalf("want a refusal naming the missing file, got %v", err)
	}
	if g.has("docker stop") || g.has("docker run") {
		t.Errorf("a release that cannot be reproduced must leave the running copy alone: %v", g.calls)
	}
	// A fleet rollback asks every server first, by the same check.
	h := botReleases("healthy")
	h.out["cat .boks/bot/releases/bot-v1-1.json"] = v1
	h.out["sh -c for f in"] = ".boks/bot/files/bot-v1-1/0-site.conf"
	if _, err := CheckRollback(context.Background(), h, parse(t, noPorts), ""); err == nil || !strings.Contains(err.Error(), "cannot be reproduced") {
		t.Fatalf("the check must refuse a release whose files are gone, got %v", err)
	}
}

// sh runs the commands for real, in a directory of its own: the check of a release's files is a
// shell script, and only the shell tells what it decides.
type sh struct{ dir string }

func (l sh) Run(ctx context.Context, args ...string) (string, error) {
	return l.Pipe(ctx, nil, args...)
}

func (l sh) Pipe(ctx context.Context, content []byte, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Dir, cmd.Stdin = l.dir, bytes.NewReader(content)
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

// The check finds a missing file wherever it is in the list, and passes when every one is there.
func TestMissingFileAsksTheShell(t *testing.T) {
	l := sh{t.TempDir()}
	const dir = ".boks/bot/files/bot-v1-1"
	if err := os.MkdirAll(filepath.Join(l.dir, dir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(l.dir, dir, "0-site.conf"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	files := []release.File{{Name: "0-site.conf", Target: "/etc/a"}, {Name: "1-mime.types", Target: "/etc/b"}}
	if gone, err := missingFile(context.Background(), l, dir, files); err != nil || gone != dir+"/1-mime.types" {
		t.Errorf("want the second file reported missing, got %q (%v)", gone, err)
	}
	if err := os.WriteFile(filepath.Join(l.dir, dir, "1-mime.types"), []byte("y"), 0o644); err != nil {
		t.Fatal(err)
	}
	if gone, err := missingFile(context.Background(), l, dir, files); err != nil || gone != "" {
		t.Errorf("all files are there, got %q (%v)", gone, err)
	}
	// A directory in a file's place is not the file the container would mount.
	if gone, _ := missingFile(context.Background(), l, ".boks/bot/files", []release.File{{Name: "bot-v1-1"}}); gone == "" {
		t.Errorf("a directory must not pass for a file")
	}
}

// The command and the stop signal belong to the release: a rollback runs the recorded ones, and the
// image's own when the release recorded none, whatever the config says today.
func TestRollbackRestoresTheCommandOfTheRelease(t *testing.T) {
	f := botReleases("healthy")
	f.out["cat .boks/bot/releases/bot-v1-1.json"] = `{"version":7,"id":"bot-v1-1","app":"bot","image":"ghcr.io/x/bot","tag":"v1",
		"digest":"sha256:old","ports":[],"networks":[{"name":"boks-bot","aliases":["bot"]}],"env_path":".boks/bot/bot-v1-1.env",
		"command":["redis-server","--save",""],"stop_signal":"SIGQUIT"}`
	if err := Rollback(context.Background(), f, io.Discard, parse(t, noPorts), "", quick()); err != nil {
		t.Fatal(err)
	}
	if run := f.calls[f.callAt("docker run")]; !strings.HasSuffix(run, "ghcr.io/x/bot@sha256:old redis-server --save ") || !strings.Contains(run, " --stop-signal SIGQUIT ") {
		t.Errorf("the restored copy must run the recorded command and signal: %s", run)
	}

	g := botReleases("healthy")
	if err := Rollback(context.Background(), g, io.Discard, parse(t, noPorts+"command: [x]\nstop_signal: SIGINT\n"), "", quick()); err != nil {
		t.Fatal(err)
	}
	if run := g.calls[g.callAt("docker run")]; !strings.HasSuffix(run, "ghcr.io/x/bot@sha256:old") || strings.Contains(run, "--stop-signal") {
		t.Errorf("a release recorded without them runs the image's own, not today's: %s", run)
	}
}

// A rollback runs the CPU and pids limits its release recorded.
func TestRollbackRestoresTheLimitsOfTheRelease(t *testing.T) {
	f := botReleases("healthy")
	f.out["cat .boks/bot/releases/bot-v1-1.json"] = `{"version":12,"id":"bot-v1-1","app":"bot","image":"ghcr.io/x/bot","tag":"v1",
		"digest":"sha256:old","ports":[],"networks":[{"name":"boks-bot","aliases":["bot"]}],"env_path":".boks/bot/bot-v1-1.env",
		"cpus":"0.5","pids_limit":64}`
	f.out[ncpu] = "1"
	if err := Rollback(context.Background(), f, io.Discard, parse(t, noPorts), "", quick()); err != nil {
		t.Fatal(err)
	}
	if run := f.calls[f.callAt("docker run")]; !strings.Contains(run, " --cpus 0.5 ") || !strings.Contains(run, " --pids-limit 64 ") {
		t.Errorf("the restored copy must run the recorded limits: %s", run)
	}

	// A release recorded before the limits (format 11) ran with no CPU cap and with no pids limit boks
	// set: it comes back without the cap, and with today's pids limit, which an app that needs more has
	// already lifted.
	g := botReleases("healthy")
	g.out[ncpu] = "4"
	var log strings.Builder
	if err := Rollback(context.Background(), g, &log, parse(t, noPorts+"cpus: 2\npids_limit: 4096\n"), "", quick()); err != nil {
		t.Fatal(err)
	}
	if run := g.calls[g.callAt("docker run")]; strings.Contains(run, "--cpus") || !strings.Contains(run, " --pids-limit 4096 ") {
		t.Errorf("a release recorded before the limits runs without a CPU cap and with today's pids limit: %s", run)
	}
	if !strings.Contains(log.String(), "without a cpus limit") || strings.Contains(log.String(), "pids limit") {
		t.Errorf("the rollback must say it drops today's CPU cap, and nothing of pids: %s", log.String())
	}

	// A format 12 release recorded without a pids limit ran with the default, and comes back with it.
	k := botReleases("healthy")
	k.out["cat .boks/bot/releases/bot-v1-1.json"] = `{"version":12,"id":"bot-v1-1","app":"bot","image":"ghcr.io/x/bot","tag":"v1",
		"digest":"sha256:old","ports":[],"networks":[{"name":"boks-bot","aliases":["bot"]}],"env_path":".boks/bot/bot-v1-1.env"}`
	log.Reset()
	if err := Rollback(context.Background(), k, &log, parse(t, noPorts+"pids_limit: 4096\n"), "", quick()); err != nil {
		t.Fatal(err)
	}
	if run := k.calls[k.callAt("docker run")]; !strings.Contains(run, " --pids-limit 512 ") {
		t.Errorf("a release recorded with the default comes back with it: %s", run)
	}
	if !strings.Contains(log.String(), "pids limit 512 it was recorded with, not the 4096") {
		t.Errorf("the rollback must say it drops today's pids limit: %s", log.String())
	}

	h := botReleases("healthy")
	h.out["cat .boks/bot/releases/bot-v1-1.json"] = `{"version":12,"id":"bot-v1-1","app":"bot","image":"ghcr.io/x/bot","tag":"v1",
		"digest":"sha256:old","ports":[],"networks":[{"name":"boks-bot","aliases":["bot"]}],"env_path":".boks/bot/bot-v1-1.env",
		"pids_limit":0}`
	if err := Rollback(context.Background(), h, io.Discard, parse(t, noPorts), "", quick()); err == nil || !strings.Contains(err.Error(), "pids_limit") {
		t.Errorf("a damaged snapshot must be refused before anything changes: %v", err)
	}
	if h.callAt("docker stop") >= 0 || h.callAt("docker run") >= 0 {
		t.Errorf("nothing may change for a release that cannot be reproduced: %v", h.calls)
	}
}

// A rollback brings back the schedules its release had, records the restored copy — a new container
// under the release's old id — as the serving one, and refuses before anything changes when the
// release's job commands are gone.
func TestRollbackRestoresTheSchedulesOfTheRelease(t *testing.T) {
	v1 := `{"version":8,"id":"bot-v1-1","app":"bot","image":"ghcr.io/x/bot","tag":"v1","digest":"sha256:old","ports":[],
		"networks":[{"name":"boks-bot","aliases":["bot"]}],"env_path":".boks/bot/bot-v1-1.env",
		"schedules":[{"name":"nightly","cron":"0 3 * * *","command":"./nightly"}]}`
	f := botReleases("healthy")
	f.out["cat .boks/bot/releases/bot-v1-1.json"] = v1
	f.out["sh -c command -v crontab"] = "yes"
	f.out["sh -c for f in '.boks/bot/jobs/bot-v1-1/nightly.sh'"] = "present"
	if err := Rollback(context.Background(), f, io.Discard, parse(t, withSchedule), "", quick()); err != nil {
		t.Fatal(err)
	}
	if got := f.uploads[".boks/bot/serving"]; got != "bot-v1-1 bot-v1-1700000000\n" {
		t.Errorf("the serving line must pair the release's id with the restored container: %q", got)
	}
	if !strings.Contains(f.uploads[".boks/bot/crontab"], "0 3 * * * sh $HOME/.boks/bot/boks-job bot nightly") || strings.Contains(f.uploads[".boks/bot/crontab"], "warm") {
		t.Errorf("cron must carry the release's schedules, not today's: %q", f.uploads[".boks/bot/crontab"])
	}

	g := botReleases("healthy")
	g.out["cat .boks/bot/releases/bot-v1-1.json"] = v1
	g.out["sh -c command -v crontab"] = "yes"
	g.out["sh -c for f in"] = ".boks/bot/jobs/bot-v1-1/nightly.sh"
	err := Rollback(context.Background(), g, io.Discard, parse(t, noPorts), "", quick())
	if err == nil || !strings.Contains(err.Error(), "cannot be reproduced") {
		t.Fatalf("want a refusal naming the missing job, got %v", err)
	}
	if g.has("docker stop") || g.has("docker run") {
		t.Errorf("the running copy must be left alone: %v", g.calls)
	}
}

// The stop timeout is the release's: a deploy passes it to docker and records it, a rollback runs the
// recorded one, and a release recorded without it stops after docker's own 10s.
func TestStopTimeoutIsPassedRecordedAndRestored(t *testing.T) {
	f := routelessFake("healthy")
	if err := Run(context.Background(), f, io.Discard, parse(t, noPorts+"stop_timeout: 30s\n"), "v2", quick()); err != nil {
		t.Fatal(err)
	}
	if run := f.calls[f.callAt("docker run")]; !strings.Contains(run, " --stop-timeout 30 ") {
		t.Errorf("want the timeout among the options: %s", run)
	}
	if snap := f.uploads[".boks/bot/releases/bot-v2-1700000000.json"]; !strings.Contains(snap, `"stop_timeout": "30s"`) {
		t.Errorf("the release must record the timeout: %s", snap)
	}

	g := botReleases("healthy")
	g.out["cat .boks/bot/releases/bot-v1-1.json"] = `{"version":13,"id":"bot-v1-1","app":"bot","image":"ghcr.io/x/bot","tag":"v1",
		"digest":"sha256:old","ports":[],"networks":[{"name":"boks-bot","aliases":["bot"]}],"env_path":".boks/bot/bot-v1-1.env",
		"stop_timeout":"25s"}`
	if err := Rollback(context.Background(), g, io.Discard, parse(t, noPorts), "", quick()); err != nil {
		t.Fatal(err)
	}
	if run := g.calls[g.callAt("docker run")]; !strings.Contains(run, " --stop-timeout 25 ") {
		t.Errorf("the restored copy must stop with the recorded timeout: %s", run)
	}

	h := botReleases("healthy")
	var log strings.Builder
	if err := Rollback(context.Background(), h, &log, parse(t, noPorts+"stop_timeout: 30s\n"), "", quick()); err != nil {
		t.Fatal(err)
	}
	if run := h.calls[h.callAt("docker run")]; strings.Contains(run, "--stop-timeout") {
		t.Errorf("a release recorded without it runs with docker's own: %s", run)
	}
	if !strings.Contains(log.String(), "recorded without a stop_timeout") {
		t.Errorf("want the warning: %s", log.String())
	}
}

// Every stop of a copy leaves the wait to the copy's own --stop-timeout: a -t would override it. The
// failed copy of a worker counts too: it takes jobs as soon as it starts, whatever its health (boks#91).
func TestEveryStopLeavesTheWaitToTheCopy(t *testing.T) {
	const timeout = "stop_timeout: 45s\n"
	deploy := func(f *fake, yml string) error {
		return Run(context.Background(), f, io.Discard, parse(t, yml+timeout), "v2", quick())
	}
	unhealthy := routedFake(t)
	unhealthy.out[probe] = "\nboks-probe 503 0"
	back := botReleases("healthy")
	for _, c := range []struct {
		name   string
		f      *fake
		run    func(f *fake) error
		fails  bool
		copies []string
	}{
		{"overlap", routedFake(t), func(f *fake) error { return deploy(f, onePort) }, false, []string{"demo-v1-1"}},
		{"overlap, new copy unhealthy", unhealthy, func(f *fake) error { return deploy(f, onePort+"deploy_timeout: 1ms\n") }, true, []string{newCopy}},
		{"stop-first", routelessFake("healthy"), func(f *fake) error { return deploy(f, noPorts) }, false, []string{"bot-v1-1"}},
		{"stop-first, new copy unhealthy", routelessFake("unhealthy"), func(f *fake) error { return deploy(f, noPorts) }, true, []string{"bot-v1-1", "bot-v2-1700000000"}},
		{"rollback", back, func(f *fake) error {
			return Rollback(context.Background(), f, io.Discard, parse(t, noPorts), "", quick())
		}, false, nil},
	} {
		if err := c.run(c.f); (err != nil) != c.fails {
			t.Fatalf("%s: %v", c.name, err)
		}
		stops := 0
		for _, cmd := range c.f.calls {
			if strings.HasPrefix(cmd, "docker stop ") {
				stops++
				if len(strings.Fields(cmd)) != 3 {
					t.Errorf("%s: the wait is overridden: %s", c.name, cmd)
				}
			}
		}
		if stops == 0 {
			t.Errorf("%s: nothing was stopped: %v", c.name, c.f.calls)
		}
		for _, n := range c.copies {
			if !c.f.has("docker stop " + n) {
				t.Errorf("%s: want %s stopped: %v", c.name, n, c.f.calls)
			}
		}
	}
}

// The longest stop_timeout keeps a failed stop-first deploy, which stops the old copy and then the new
// one under the admission lock, well inside the wait of a neighbour's deploy.
func TestTheLongestStopFitsANeighboursWait(t *testing.T) {
	longest := 0
	for s := 1; s <= int(defaultAdmitWait/time.Second); s++ {
		if _, err := config.Parse([]byte(noPorts + "stop_timeout: " + strconv.Itoa(s) + "s\n")); err != nil {
			break
		}
		longest = s
	}
	health, err := time.ParseDuration(config.DefaultDeployTimeout)
	if err != nil {
		t.Fatal(err)
	}
	held := 2*time.Duration(longest)*time.Second + health
	if longest < 45 || held > defaultAdmitWait/2 {
		t.Errorf("longest stop %ds: the lock is held %s, a neighbour waits %s", longest, held, defaultAdmitWait)
	}
}

// A damaged stop timeout in a snapshot is refused before anything stops, as a deploy refuses it.
func TestRollbackRefusesADamagedStopTimeout(t *testing.T) {
	for _, v := range []string{"-1s", "30", "10m"} {
		g := botReleases("healthy")
		g.out["cat .boks/bot/releases/bot-v1-1.json"] = `{"version":13,"id":"bot-v1-1","app":"bot","image":"ghcr.io/x/bot","tag":"v1",
		"digest":"sha256:old","ports":[],"networks":[{"name":"boks-bot","aliases":["bot"]}],"env_path":".boks/bot/bot-v1-1.env",
		"stop_timeout":"` + v + `"}`
		err := Rollback(context.Background(), g, io.Discard, parse(t, noPorts), "", quick())
		if err == nil || !strings.Contains(err.Error(), "stop_timeout") {
			t.Errorf("stop_timeout %s: want a refusal, got %v", v, err)
		}
		if g.callAt("docker stop") >= 0 || g.callAt("docker run") >= 0 {
			t.Errorf("stop_timeout %s: nothing may change before the refusal: %v", v, g.calls)
		}
	}
}

// routedReleases is a server where demo-v2-2 serves and demo-v1-1, the release before it, was recorded
// with the given fields after its port.
func routedReleases(t *testing.T, host, fields string) *fake {
	f := routedFake(t)
	f.out["sh -c ls -1"] = "demo-v1-1.json\ndemo-v2-2.json\n"
	f.out["sh -c cat '.boks/demo/current'"] = "demo-v2-2\n"
	f.out["cat .boks/demo/releases/demo-v2-2.json"] = `{"id":"demo-v2-2","previous":"demo-v1-1"}`
	f.out["cat .boks/demo/releases/demo-v1-1.json"] = `{"version":12,"id":"demo-v1-1","app":"demo","image":"ghcr.io/x/y","tag":"v1",
		"digest":"sha256:old","ports":[{"name":"web","port":3000,"host":"` + host + `"}],"networks":[{"name":"boks-demo","aliases":["demo"]}]` + fields + `}`
	return f
}

// certPEM is a self-signed certificate for names that ends at notAfter.
func certPEM(t *testing.T, notAfter time.Time, names ...string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: notAfter.Add(-48 * time.Hour), NotAfter: notAfter, DNSNames: names}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Today's `tls: true` decides, with today's certificate. A config that has lost `ports` or `tls` does not
// bring a release that ran with TLS back over plain HTTP and call it done (boks#223): its hosts go to
// automatic HTTPS, a wildcard to the release's own certificate, and one that cannot serve it is a refusal.
func TestRollbackServesTheRoutesOfTheRelease(t *testing.T) {
	const (
		app    = "app: demo\nimage: ghcr.io/x/y\nservers: [lab]\n"
		ports  = "ports: [{name: web, port: 3000, host: demo.example.com}]\n"
		tls    = "tls: true\n"
		exact  = "demo.example.com"
		wild   = "*.example.com"
		own    = `,"tls":true,"cert_domains":["*.example.com"]`
		listed = `,"tls":true,"cert_domains":["a.example.com","demo.example.com"]` // the file is named by the first
		second = `,"tls":true,"cert_domains":["example.com","*.example.com"]`
		file   = "/certs/boks/_.example.com.crt"
		apex   = "/certs/boks/example.com.crt"
	)
	narrowed := app + ports + tls + "cert: {domains: [a.example.com], dns: cloudflare, email: a@example.com}\n"
	covering := app + ports + tls + "cert: {domains: [demo.example.com], dns: cloudflare, email: a@example.com}\n"
	later, past := time.Now().Add(24*time.Hour), time.Now().Add(-time.Hour)
	valid, expired := certPEM(t, later, "example.com", wild), certPEM(t, past, "example.com", wild)
	for _, c := range []struct {
		name, config, host, fields string
		held                       string // the release's certificate on the server; "" is no file, or no key
		down                       bool   // the proxy is stopped
		tls                        bool
		certFile                   string // the certificate the host is routed at; "" is automatic HTTPS
		refused                    string
		pair                       string // what Caddy says of the certificate with its key; "" is that it takes them
		notCert                    bool   // the refusal is not for the certificate, so a new one is not advised
	}{
		// Today's tls: true is what main does: the release's certificate is not looked for.
		{name: "tls today, own cert expired", config: app + ports + tls, host: exact, fields: own, held: expired, tls: true},
		{name: "tls today, own cert gone", config: app + ports + tls, host: exact, fields: own, tls: true},
		{name: "tls today, own cert expired, proxy down", config: app + ports + tls, host: exact, fields: own, held: expired, down: true, tls: true},
		{name: "tls today, cert narrowed", config: narrowed, host: exact, fields: listed, held: certPEM(t, later, "a.example.com"), tls: true},
		{name: "tls today, own cert valid", config: app + ports + tls, host: exact, fields: own, held: valid, tls: true},
		{name: "tls and cert today", config: covering, host: exact, fields: own, tls: true, certFile: "/certs/boks/demo.example.com.crt"},
		{name: "tls today, ran without", config: app + ports + tls, host: exact, fields: `,"tls":false`, tls: true},
		{name: "tls today, not recorded", config: app + ports + tls, host: exact, tls: true},
		// Lost today: a host automatic HTTPS can serve goes there.
		{name: "ports removed", config: app, host: exact, fields: `,"tls":true`, tls: true},
		{name: "tls removed", config: app + ports, host: exact, fields: `,"tls":true`, tls: true},
		{name: "ports removed, own cert expired", config: app, host: exact, fields: own, held: expired, tls: true},
		{name: "ports removed, own cert gone, proxy down", config: app, host: exact, fields: own, down: true, tls: true},
		// And a wildcard needs the release's own certificate, fit to serve it.
		{name: "wildcard", config: app, host: wild, fields: own, held: valid, tls: true, certFile: file},
		{name: "wildcard, proxy down", config: app, host: wild, fields: own, held: valid, down: true, tls: true, certFile: file},
		{name: "wildcard, not the first domain", config: app, host: wild, fields: second, held: valid, tls: true, certFile: apex},
		{name: "wildcard, cert gone", config: app, host: wild, fields: own, refused: "cannot be used"},
		{name: "wildcard, cert expired", config: app, host: wild, fields: own, held: expired, refused: "expired on"},
		{name: "wildcard, cert expired, proxy down", config: app, host: wild, fields: own, held: expired, down: true, refused: "expired on"},
		{name: "wildcard, cert narrowed", config: app, host: wild, fields: second, held: certPEM(t, later, "example.com"), refused: "not for *.example.com"},
		{name: "wildcard, cert not valid yet", config: app, host: wild, fields: own, held: certPEM(t, later.Add(240*time.Hour), wild), refused: "valid only from"},
		{name: "wildcard, another key", config: app, host: wild, fields: own, held: valid, refused: "private key does not match public key",
			pair: `docker: exit status 1: {"level":"error","msg":"loading tls app module: provision tls: loading certificates: tls: private key does not match public key"}`},
		{name: "wildcard, another key, proxy down", config: app, host: wild, fields: own, held: valid, down: true, refused: "private key does not match public key",
			pair: `docker: exit status 1: {"level":"error","msg":"loading tls app module: provision tls: loading certificates: tls: private key does not match public key"}`},
		{name: "wildcard, docker fails at the key", config: app, host: wild, fields: own, held: valid, refused: "Cannot connect", notCert: true,
			pair: "docker: exit status 125: Cannot connect to the Docker daemon"},
		{name: "wildcard, none recorded", config: app, host: wild, fields: `,"tls":true`, refused: "needs a cert: block"},
		// No TLS then and none now.
		{name: "ran without tls", config: app, host: exact, fields: `,"tls":false`},
		{name: "ran without tls, cert recorded", config: app, host: wild, fields: `,"tls":false,"cert_domains":["*.example.com"]`},
		{name: "not recorded, none today", config: app + ports, host: exact, refused: "does not say whether"},
		{name: "not recorded, no ports today", config: app, host: exact, refused: "does not say whether"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := routedReleases(t, c.host, c.fields)
			const cp = "sh -c crt=$(docker cp"
			if c.held == "" {
				f.fail[cp] = errors.New("Could not find the file in container boks-proxy")
			}
			if c.pair != "" {
				f.fail["docker run --rm -i --pull never --network none -v boks-certs:/certs:ro --entrypoint caddy"] = errors.New(c.pair)
			}
			if c.held != "" {
				f.out[cp] = c.held
				for _, p := range []string{file, apex} {
					f.out["docker exec boks-proxy cat "+p] = c.held
				}
			}
			f.out["docker exec boks-proxy cat /certs/boks/demo.example.com.crt"] = certPEM(t, later, exact)
			if c.down {
				f.out[proxyState] = "exited\tcaddy"
				f.onRun = func(cmd string) {
					if cmd == "docker start boks-proxy" {
						f.out[proxyState] = "running\tcaddy"
					}
				}
			}
			cfg := parse(t, c.config)
			_, checked := CheckRollback(context.Background(), f, cfg, "")
			var log strings.Builder
			err := Rollback(context.Background(), f, &log, cfg, "", quick())
			if c.refused != "" {
				for _, err := range []error{checked, err} {
					if err == nil || !strings.Contains(err.Error(), c.refused) {
						t.Errorf("want a refusal with %q, got %v", c.refused, err)
					} else if c.notCert && strings.Contains(err.Error(), "cert issue") {
						t.Errorf("a new certificate would not mend this: %v", err)
					}
				}
				if f.has("docker run -d") || f.has("docker start") || f.has("docker stop") || f.has("docker pull") || f.has("docker network create") || len(f.uploads) > 0 || len(f.appends) > 0 {
					t.Errorf("a refusal must leave the server as it was: %v", f.calls)
				}
				return
			}
			if checked != nil || err != nil {
				t.Fatalf("want the rollback done: %v, %v", checked, err)
			}
			// The first line is the fragment's format.
			_, body, _ := strings.Cut(f.fragmentWrite("demo"), "\n")
			var got proxy.Fragment
			if err := json.Unmarshal([]byte(body), &got); err != nil || len(got.Routes) != 1 {
				t.Fatalf("want one route written: %v %q", err, f.fragmentWrite("demo"))
			}
			rt, certFile := got.Routes[0], ""
			if rt.Cert != nil {
				certFile = rt.Cert.Certificate
			}
			if rt.Host != c.host || rt.TLS != c.tls || rt.TLS && certFile != c.certFile {
				t.Errorf("want %s tls=%v cert=%q, got %+v cert=%q", c.host, c.tls, c.certFile, rt, certFile)
			}
			// Automatic HTTPS: Caddy listens on 443, and on 80 for HTTP-01, with the host left to ACME.
			next := f.uploads[".boks/_proxy/caddy.next.json"]
			if c.tls && (!strings.Contains(next, `":443"`) || !strings.Contains(next, `":80"`) || strings.Contains(next, "skip_certificates") != (c.certFile != "")) {
				t.Errorf("want the host on 443, out of ACME only with a certificate file: %s", next)
			}
			// A certificate of the release is asked for only when it is the one served.
			if used := c.certFile == file || c.certFile == apex; f.has(cp) != used || strings.Contains(log.String(), "nothing renews it") != used {
				t.Errorf("the release's certificate used: want %v: %s\n%v", used, log.String(), f.calls)
			}
		})
	}
}

// An exact host beside a wildcard keeps automatic HTTPS unless the wildcard's certificate serves it.
func TestWildcardCertLeavesOtherHostsToAutomaticHTTPS(t *testing.T) {
	s := &release.Snapshot{CertDomains: []string{"*.a.com", "b.com"}, Ports: []config.Port{{Host: "*.a.com"}, {Host: "b.com"}}}
	if c := wildcardCert(s); !c.Covers("*.a.com") || c.Covers("b.com") || c.Slug() != "_.a.com" {
		t.Errorf("want the wildcard alone: %+v", c)
	}
}

// Another app that serves the release's host the other way — over HTTP where the release had TLS, or the
// reverse — refuses the rollback in the check every server is asked first: found at the switch, it would
// leave the servers before this one rolled back (boks#236).
func TestCheckRollbackAsksTheNeighbourOnTheHost(t *testing.T) {
	const app = "app: demo\nimage: ghcr.io/x/y\nservers: [lab]\n"
	for _, c := range []struct {
		fields string
		theirs bool
	}{{`,"tls":true`, false}, {`,"tls":false`, true}} {
		f := routedReleases(t, "demo.example.com", c.fields)
		b, _ := json.Marshal(proxy.Fragment{App: "docs", Routes: []proxy.Route{{Host: "demo.example.com", Path: "/docs", Dial: "docs:80", TLS: c.theirs}}})
		f.out[frags] = string(b)
		_, err := CheckRollback(context.Background(), f, parse(t, app), "")
		if err == nil || !strings.Contains(err.Error(), "one host is one or the other") {
			t.Errorf("release %s beside TLS %v: want the check to refuse, got %v", c.fields, c.theirs, err)
		}
	}
}

// A rollback that hands a host back to automatic HTTPS under a config without TLS says how the certificate
// comes and what it needs; one that does not has nothing to say.
func TestRollbackSaysHowHTTPSComesBack(t *testing.T) {
	const app = "app: demo\nimage: ghcr.io/x/y\nservers: [lab]\n"
	for _, c := range []struct {
		config, host, fields string
		said                 bool
	}{
		{app, "demo.example.com", `,"tls":true`, true},
		{app, "demo.example.com", `,"tls":false`, false},
		{app + "ports: [{name: web, port: 3000, host: demo.example.com}]\ntls: true\n", "demo.example.com", `,"tls":true`, false},
		{app, "*.example.com", `,"tls":true,"cert_domains":["*.example.com"]`, false},
	} {
		f := routedReleases(t, c.host, c.fields)
		held := certPEM(t, time.Now().Add(30*time.Minute), "*.example.com")
		f.out["sh -c crt=$(docker cp"], f.out["docker exec boks-proxy cat /certs/boks/_.example.com.crt"] = held, held
		var log strings.Builder
		if err := Rollback(context.Background(), f, &log, parse(t, c.config), "", quick()); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(log.String(), "HTTPS of demo.example.com") && strings.Contains(log.String(), "HTTP-01") && strings.Contains(log.String(), "port 80"); got != c.said {
			t.Errorf("%s %s under %q: said %v\n%s", c.host, c.fields, c.config, got, log.String())
		}
	}
}

// A proxy that is gone is not mended by a new certificate: the refusal says to start it again.
func TestRollbackWithoutAProxyDoesNotAdviseACertificate(t *testing.T) {
	f := routedReleases(t, "*.example.com", `,"tls":true,"cert_domains":["*.example.com"]`)
	f.fail["sh -c crt=$(docker cp"] = errors.New("sh: exit status 1: Error response from daemon: No such container: boks-proxy")
	_, err := CheckRollback(context.Background(), f, parse(t, "app: demo\nimage: ghcr.io/x/y\nservers: [lab]\n"), "")
	if err == nil || strings.Contains(err.Error(), "cert issue") || !strings.Contains(err.Error(), "boks proxy boot") {
		t.Errorf("got %v", err)
	}
}

// The pair is asked of the image the proxy runs, by its id and never fetched: its tag may have moved, or be
// gone from the server with the registry down.
func TestTheCertificateIsAskedOfTheProxysOwnImage(t *testing.T) {
	f := newFake()
	f.out[proxyImage], f.out[proxyImageID] = "ghcr.io/x/caddy:tag", "sha256:running"
	if err := cert.CheckPair(context.Background(), f, &config.Cert{Domains: []string{"*.example.com"}}); err != nil {
		t.Fatal(err)
	}
	if at := f.callAt("docker run --rm"); at < 0 || !strings.Contains(f.calls[at], " --pull never ") || !strings.Contains(f.calls[at], " caddy sha256:running validate ") {
		t.Errorf("got %v", f.calls)
	}
}
