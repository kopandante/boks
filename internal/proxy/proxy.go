// Package proxy drives Caddy running as the container boks-proxy on a server.
//
// A deploy moves traffic by reloading Caddy with a config whose routes dial the new copy by its
// container name, as kamal-proxy's targets did. A reload is graceful once the kernel hands the
// pending connections of the closing listener to the new one: measured on boks-lab (10 reloads under
// 40 connections, docs/plans/20261006-caddy.md), resets fell from 93 to 0 with
// net.ipv4.tcp_migrate_req=1, and clients with keep-alive saw no error at all. The proxy is started
// with that sysctl, and a boot refuses a proxy that does not have it.
package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kopandante/boks/internal/config"
	"github.com/kopandante/boks/internal/remote"
)

const (
	Container   = "boks-proxy"
	CertsVolume = "boks-certs"
	// Network is the proxy's own network, the one it is started on. Apps are not on it: each has its
	// own, and the proxy joins those of the apps it routes to (Connect).
	Network = "boks"
	// adminURL is Caddy's admin endpoint, inside the container only. By address, not as localhost:
	// busybox resolves localhost to ::1, and Caddy listens on 127.0.0.1 (measured, 2.11.7-alpine).
	adminURL = "http://127.0.0.1:2019"
	// ConfigURL answers, inside the container, with the config Caddy runs.
	ConfigURL = adminURL + "/config/"
	// migrateReq is the sysctl that makes a reload lose no connection: without it, connections waiting
	// in the accept queue of the listener a reload closes are reset.
	migrateReq = "net.ipv4.tcp_migrate_req"
)

// State is the proxy container's Docker state — `running`, `exited`, … or "" when there is none —
// and its boks.proxy label, Kind for the Caddy boks runs.
func State(ctx context.Context, r remote.Runner) (state, kind string, err error) {
	out, err := r.Run(ctx, "docker", "ps", "-a", "--filter", "name=^"+Container+"$", "--format", "{{.State}}\t{{.Label \"boks.proxy\"}}")
	if err != nil {
		return "", "", err
	}
	state, kind, _ = strings.Cut(strings.TrimSpace(out), "\t")
	return strings.TrimSpace(state), strings.TrimSpace(kind), nil
}

// NotCaddy is the refusal on a server whose boks-proxy is the kamal-proxy an earlier boks ran.
func NotCaddy() error {
	return fmt.Errorf("%s on this server is not the Caddy this boks runs (an earlier boks ran kamal-proxy there): "+
		"run `boks proxy migrate` once to move its routes to Caddy", Container)
}

// Boot makes sure the proxy's network exists, the proxy container is running with the sysctl a
// lossless reload needs, and it is on the networks its routes dial into. Idempotent. It changes state
// every app on the server shares, so the caller holds the server's admission lock. image is what a
// server without a proxy gets; one that has a proxy keeps the image it has unless the config named
// another itself (named) and that is no older (imageFor).
//
// It also ends a swap that was cut while the stand-in served (swapProxy): every deploy boots first, and
// one that reloaded the proxy alone would leave the visitors with the stand-in's older routes.
func Boot(ctx context.Context, r remote.Runner, log io.Writer, image string, named bool) error {
	if err := bootProxy(ctx, r, log, image, named); err != nil {
		return err
	}
	left, err := exists(ctx, r, standInName)
	if err != nil || !left {
		return err
	}
	// The boot leaves a running proxy without asking it for an answer, and here the traffic is not its yet.
	if err := awaitAnswer(ctx, r, Container); err != nil {
		return fmt.Errorf("%w; %s, left by a swap that was cut short, still serves in its place", err, standInName)
	}
	fmt.Fprintf(log, "proxy: %s is left from a swap that was cut short; %s takes the traffic back\n", standInName, Container)
	return standDown(ctx, r)
}

// bootProxy is Boot of the proxy itself, whatever stands in for it.
func bootProxy(ctx context.Context, r remote.Runner, log io.Writer, image string, named bool) error {
	if err := ensureNetwork(ctx, r, log); err != nil {
		return err
	}
	state, kind, err := State(ctx, r)
	if err != nil {
		return err
	}
	if state != "" && kind != Kind {
		return NotCaddy()
	}
	fs, err := Fragments(ctx, r)
	if err != nil {
		return err
	}
	if state == "running" {
		if err := checkMigrateReq(ctx, r, Container); err != nil {
			return err
		}
		// A running proxy is left alone, whatever image the config names: replacing it is an outage,
		// and that is `boks proxy upgrade`, asked for — but not in silence.
		if current, err := Image(ctx, r); err != nil {
			return err
		} else if current != image {
			if Older(image, current) {
				fmt.Fprintf(log, "warning: the proxy runs %s, and the config names the older %s; `boks proxy upgrade` refuses to take it back without --force\n", current, image)
			} else {
				fmt.Fprintf(log, "warning: the proxy runs %s, and the config names %s; `boks proxy upgrade` replaces it once proxy_image names it\n", current, image)
			}
		}
		if err := reattach(ctx, r, log, Container, fs); err != nil {
			return err
		}
		// A run cut after writing its fragment left the applied config behind the fragments: the proxy
		// catches up here, so `boks proxy boot` repairs it and a later restart loads the right config.
		// Not a condition of the boot: the proxy runs, and what Caddy refuses here — a certificate file a
		// cut `boks cert` left broken — `boks cert`, which boots first, is what repairs.
		if lagging, err := Lags(ctx, r, fs); err != nil || !lagging {
			return err
		}
		if _, err := converge(ctx, r, log, fs, false, "the routes on the server"); err != nil {
			fmt.Fprintf(log, "warning: the proxy may run an older config than the routes on the server say: %v\n", err)
		}
		return nil
	}
	// Caddy loads the applied config when it starts: the one the fragments make — on a server that
	// never had a proxy, one with no routes — and not one a cut run left behind.
	if _, err := converge(ctx, r, log, fs, false, "the routes on the server"); err != nil {
		return err
	}
	// A proxy set aside by a run that was cut is the only one that knows the image this server ran: with
	// nothing under the proxy's name it is put back, never replaced by one from the config.
	aside, err := exists(ctx, r, asideName)
	if err != nil {
		return err
	}
	if aside && state == "" {
		fmt.Fprintf(log, "proxy: putting back %s, set aside by a run that was cut short\n", asideName)
		if _, err := r.Run(ctx, "docker", "rename", asideName, Container); err != nil {
			return fmt.Errorf("putting the proxy back: %w", err)
		}
		state, aside = "exited", false
	}
	if state != "" {
		// A stopped proxy in another shape than the policy needs is made again: it serves nothing now,
		// and started as it is it would drop the egress port.
		want, err := appliedShape(ctx, r)
		if err != nil {
			return err
		}
		if have, err := currentShape(ctx, r); err != nil {
			return err
		} else if have != want {
			fmt.Fprintf(log, "proxy: container is %s and lacks what the server's policy needs; creating it again\n", state)
			if err := recreate(ctx, r, log, state, image, named); err != nil {
				return err
			}
		} else {
			fmt.Fprintf(log, "proxy: container is %s, starting it\n", state)
		}
	} else {
		fmt.Fprintf(log, "proxy: starting %s (%s)\n", Container, image)
		if err := create(ctx, r, image); err != nil {
			return err
		}
	}
	// On its networks before it starts, so its first requests reach the copies its routes dial.
	if err := reattach(ctx, r, log, Container, fs); err != nil {
		return err
	}
	if _, err := r.Run(ctx, "docker", "start", Container); err != nil {
		// A kernel older than 5.14 has no such sysctl, and docker refuses to start the container.
		return fmt.Errorf("starting the proxy (it needs %s, Linux 5.14 or newer): %w", migrateReq, err)
	}
	if err := awaitAnswer(ctx, r, Container); err != nil {
		return err
	}
	if err := checkMigrateReq(ctx, r, Container); err != nil {
		return err
	}
	if aside {
		// A run cut between making this proxy and removing the one before it: this one serves.
		dropAside(ctx, r, log)
	}
	return nil
}

// recreate makes the proxy, which is in state and not running, again, not started, in the shape the server's
// policy needs. The old container is set aside until the new one exists: a run cut in between leaves the
// image on the server, and the next boot puts the old one back.
func recreate(ctx context.Context, r remote.Runner, log io.Writer, state, image string, named bool) error {
	if err := checkAside(ctx, r); err != nil {
		return err
	}
	current, err := Image(ctx, r)
	if err != nil {
		return err
	}
	if current == "" {
		return fmt.Errorf("the image of the stopped %s could not be read, so it was not made again", Container)
	}
	use := imageFor(image, named, current)
	if use != image {
		why := "the config names the older " + image
		if !named {
			why = "the config names no proxy_image"
		}
		fmt.Fprintf(log, "warning: the proxy keeps its image %s: %s; `boks proxy upgrade` replaces it once proxy_image names one no older\n", current, why)
	}
	fmt.Fprintf(log, "proxy: creating %s (%s)\n", Container, use)
	// Not running is not stopped: set aside while docker restarts it, or paused, it could not be removed, and
	// after a restart of the daemon it would take 80 and 443 from the new one.
	if _, err := r.Run(ctx, "docker", "stop", Container); err != nil {
		return leaveAsFound(ctx, r, state, fmt.Errorf("stopping the proxy: %w", err))
	}
	if _, err := r.Run(ctx, "docker", "rename", Container, asideName); err != nil {
		return leaveAsFound(ctx, r, state, fmt.Errorf("setting the proxy aside: %w", err))
	}
	if err := create(ctx, r, use); err != nil {
		return leaveAsFound(ctx, r, state, fmt.Errorf("creating the proxy again: %w", err))
	}
	dropAside(ctx, r, log)
	return nil
}

// leaveAsFound gives the proxy recreate set aside its name back after cause, and starts it unless state says
// it was stopped before: docker was still trying to run one that kept crashing, and no longer does once told
// to stop it, though the config it crashed on may be good by now (boks#242).
func leaveAsFound(ctx context.Context, r remote.Runner, state string, cause error) error {
	ctx = context.WithoutCancel(ctx)
	// Refused when it never was set aside, or when the create went through and only its reply was lost. In the
	// second the old one is still aside, and the next boot takes it from there.
	_, _ = r.Run(ctx, "docker", "rename", asideName, Container)
	if state == "exited" || state == "created" {
		return cause
	}
	if aside, err := exists(ctx, r, asideName); err != nil || aside {
		return cause
	}
	if _, err := r.Run(ctx, "docker", "start", Container); err != nil {
		return fmt.Errorf("%w\n%s may be left stopped, for starting it again failed: %w", cause, Container, err)
	}
	return cause
}

// checkMigrateReq refuses a proxy whose network namespace does not have the sysctl: every deploy
// reloads it, and without the sysctl each reload resets connections.
func checkMigrateReq(ctx context.Context, r remote.Runner, name string) error {
	out, err := r.Run(ctx, "docker", "exec", name, "cat", "/proc/sys/"+strings.ReplaceAll(migrateReq, ".", "/"))
	if err != nil {
		return fmt.Errorf("reading %s in the proxy: %w", migrateReq, err)
	}
	if strings.TrimSpace(out) != "1" {
		return fmt.Errorf("the proxy runs with %s=%s, not 1, so every deploy's reload would reset connections; "+
			"remove the container (`docker rm -f %s`) and boot the proxy again", migrateReq, strings.TrimSpace(out), name)
	}
	return nil
}

// create makes the proxy container without starting it; the applied config it loads is in place.
func create(ctx context.Context, r remote.Runner, image string) error {
	abs, err := stateDir(ctx, r)
	if err != nil {
		return err
	}
	s, err := appliedShape(ctx, r)
	if err != nil {
		return err
	}
	_, err = r.Run(ctx, CreateArgs(image, abs, s)...)
	return err
}

// stateDir is Dir as an absolute path: docker takes nothing else as a bind source, and Dir lives
// under the SSH user's home.
func stateDir(ctx context.Context, r remote.Runner) (string, error) {
	abs, err := r.Run(ctx, "sh", "-c", "cd "+remote.Quote(Dir)+" && pwd -P")
	if err != nil {
		return "", fmt.Errorf("resolving %s on the server: %w", Dir, err)
	}
	if !strings.HasPrefix(abs, "/") || strings.Contains(abs, ":") {
		return "", fmt.Errorf("%s resolves to %q, which docker cannot mount", Dir, abs)
	}
	return abs, nil
}

// reattach puts the proxy on the networks of the containers its routes dial that it is not on. The
// routes outlive a removed proxy in Dir, its networks do not: a new container is on Network alone, and
// every route would answer 502 until its app is deployed again. It runs on every boot, so a boot cut
// short between creating the proxy and joining is finished by the next. A route whose container is
// gone has no network to join and costs a warning; any other failure is the boot's, because a route to
// a container that runs and cannot be reached is an outage the boot would otherwise report as a success.
//
// It is two calls over SSH however many routes: a deploy and an upgrade wait for it, and a
// call per container and per network cost about 40 s on a server of twenty apps (hb-sites, 22.11).
// Which networks to join depends on what docker says of the proxy and of each container, never on the
// answer of a join: readScript reads it all, this decides, joinScript joins the list.
func reattach(ctx context.Context, r remote.Runner, log io.Writer, name string, fs []Fragment) error {
	type route struct{ host, app string }
	of := map[string]route{}
	read := []string{"sh", "-c", readScript, readName, name}
	for _, f := range fs {
		for _, rt := range f.Routes {
			c, _, _ := strings.Cut(rt.Dial, ":")
			if _, seen := of[c]; seen {
				continue
			}
			of[c] = route{rt.Host, f.App}
			read = append(read, c, said(rt.Host))
		}
	}
	out, err := r.Run(ctx, read...)
	if err != nil {
		return err
	}
	joined, told := map[string]bool{}, 0
	known := func(c string) bool { _, ok := of[c]; return ok }
	join := []string{"sh", "-c", joinScript, joinName, name}
	for _, line := range strings.Split(out, "\n") {
		// The runner trims the output, and with it the tab before an empty last field: a field may be missing.
		f := append(strings.Split(strings.TrimSpace(line), "\t"), "", "")
		switch {
		case f[0] == "proxy":
			for _, n := range strings.Split(f[1], ",") {
				joined[n] = true
			}
		case f[0] == "gone" && known(f[1]):
			told++
			rt := of[f[1]]
			fmt.Fprintf(log, "warning: the route of %s dials %s, which is gone; deploying %s again repairs it\n", rt.host, f[1], rt.app)
		case f[0] == "on" && known(f[1]):
			told++
			for _, n := range targetNetworks(f[2]) {
				if !joined[n] {
					joined[n] = true
					join = append(join, n, said(of[f[1]].host), f[1])
				}
			}
		}
	}
	if told != len(of) {
		return fmt.Errorf("reading the networks of the routes' containers: %d of %d came back:\n%s", told, len(of), out)
	}
	if len(join) == 5 {
		return nil
	}
	out, err = r.Run(ctx, join...)
	if err != nil {
		return err
	}
	for _, line := range strings.Split(out, "\n") {
		if n, ok := strings.CutPrefix(strings.TrimSpace(line), "joined\t"); ok {
			fmt.Fprintf(log, "proxy: joined network %s\n", n)
		}
	}
	return nil
}

// said is host as the scripts' messages name it: without control characters, which an argument of
// a process cannot all carry (NUL) and a message should not.
func said(host string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, host)
}

// targetNetworks are the networks through which the proxy reaches a container docker inspect described
// as "app|networks": its app's own network when it is on one, since the others are the networks of apps
// it uses, and the proxy joins only the networks of what it routes to; otherwise — a copy started by an
// earlier boks on the network apps shared — all of them.
func targetNetworks(described string) []string {
	app, list, _ := strings.Cut(strings.TrimSpace(described), "|")
	nets := strings.Fields(list)
	if own := config.AppNetwork(app); app != "" && slices.Contains(nets, own) {
		return []string{own}
	}
	return nets
}

// readName and joinName are $0 of the scripts, which a test runner knows them by.
const (
	readName = "boks-read-networks"
	joinName = "boks-join-networks"
)

// readScript prints the networks of proxy $1 as a line "proxy<TAB>a,b", then a line per container of
// the pairs that follow — a container and the host of a route that dials it — in their order:
// "on<TAB>container<TAB>app|networks", or "gone<TAB>container" when docker's own answer is that there
// is no such container. Any other failure stops it: exit 1 and one line on stderr naming the route.
const readScript = `p=$1; shift
if ! on=$(docker container ls -a --filter "name=^$p\$" --format '{{.Networks}}' 2>&1); then
	printf 'checking the proxy networks: %s' "$on" | tr '\n' ' ' >&2; exit 1
fi
printf 'proxy\t%s\n' "$(printf '%s' "$on" | tr '\n' ' ')"
while [ $# -ge 2 ]; do
	c=$1; h=$2; shift 2
	if out=$(docker container inspect --format '{{index .Config.Labels "boks.app"}}|{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$c" 2>&1); then
		printf 'on\t%s\t%s\n' "$c" "$(printf '%s' "$out" | tr '\n' ' ')"
		continue
	fi
	case $out in *'No such container'*|*'No such object'*) printf 'gone\t%s\n' "$c"; continue;; esac
	printf 'the route of %s dials %s, whose networks could not be read: %s' "$h" "$c" "$out" | tr '\n' ' ' >&2; exit 1
done`

// joinScript joins proxy $1 to the networks that follow, each given with the host and the container of
// the route that needs it, in their order, and prints "joined<TAB>network" for each. The first that fails
// stops it with exit 1; stderr has the networks joined by then, which stay — the runner keeps no stdout
// of a failed call — and last a line naming the route, the container and the network.
const joinScript = `p=$1; shift
j=
while [ $# -ge 3 ]; do
	n=$1; h=$2; c=$3; shift 3
	if ! e=$(docker network connect "$n" "$p" 2>&1); then
		printf '%s' "$j" >&2
		printf 'the route of %s cannot reach %s: joining network %s: %s' "$h" "$c" "$n" "$e" | tr '\n' ' ' >&2; exit 1
	fi
	printf 'joined\t%s\n' "$n"
	j="${j}joined	$n
"
done`

// awaitAnswer waits for a proxy that was just started to answer on its admin endpoint, which it does
// once it has loaded its config: a container that is up is not yet a proxy that routes.
func awaitAnswer(ctx context.Context, r remote.Runner, name string) error {
	// The bound covers the calls themselves, not only the pauses between them: a call that hangs past
	// it is cancelled.
	ctx, cancel := context.WithTimeout(ctx, answerWait)
	defer cancel()
	for {
		_, err := r.Run(ctx, "docker", "exec", name, "wget", "-q", "-O", "/dev/null", adminURL+"/config/")
		if err == nil && ctx.Err() == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("the proxy was started but did not answer within %s (`docker logs %s` says why — "+
				"a certificate file its routes name and the server lacks stops it): %w", answerWait, name, errors.Join(err, ctx.Err()))
		case <-time.After(answerPoll):
		}
	}
}

// Answers asks the running Caddy once, on its admin endpoint, whether it answers. wget has its own bound:
// a cancelled docker exec leaves it running in the container.
func Answers(ctx context.Context, r remote.Runner) error {
	ctx, cancel := context.WithTimeout(ctx, answerWait)
	defer cancel()
	if _, err := r.Run(ctx, "docker", "exec", Container, "wget", "-q", "-T", "5", "-O", "/dev/null", adminURL+"/config/"); err != nil {
		return fmt.Errorf("the proxy does not answer: %w", err)
	}
	return nil
}

var answerWait, answerPoll = 10 * time.Second, 250 * time.Millisecond

// Probe asks, from inside the proxy, whether a container answers on port at path: over the network
// and by the name the route will dial. Any answer in 2xx or 3xx passes, and a redirect is not
// followed: the image is not boks's, and a Location it names would be fetched from inside the proxy,
// where 127.0.0.1:2019 is Caddy's admin API. kamal-proxy followed redirects and judged the last
// answer; a 3xx passing keeps the apps that redirect their health path (to a trailing slash, to a
// login) deploying as before. curl, not busybox wget, which cannot be told not to follow: it ships in
// the proxy image (caddy:2.11.7-alpine), its 5s bound is the whole request, as kamal-proxy's was,
// and it refuses headers past its own limit, so what comes back is one short line whatever the
// container sends. A proxy image without curl fails every probe, with sh saying so.
func Probe(ctx context.Context, r remote.Runner, target string, port int, healthPath string) error {
	url := "http://" + target + ":" + strconv.Itoa(port) + healthPath
	out, err := r.Run(ctx, "docker", "exec", Container, "sh", "-c", probeScript(url))
	if err != nil {
		return err
	}
	status, code := -1, -1
	if i := strings.LastIndex(out, probeMark); i >= 0 {
		fmt.Sscanf(out[i+len(probeMark):], "%d %d", &status, &code)
	}
	if code != 0 || status < 200 || status > 399 {
		return fmt.Errorf("%s answered %s", url, strings.TrimSpace(out))
	}
	return nil
}

// probeMark starts the line curl writes last: the status and its own exit code. The exit code is
// needed because a status line followed by headers past curl's limit, or by a body cut off at the
// bound, still leaves its status.
const probeMark = "boks-probe "

func probeScript(url string) string {
	// -q first: no curlrc. No -L: a redirect is the answer. -g: the path is sent as written, brackets
	// and braces included, not expanded as curl's URL globs. The body is read to /dev/null within the
	// bound; only the -w line and curl's own error come back.
	return "curl -q -g -sS -o /dev/null --max-time 5 -w " + remote.Quote(`\n`+probeMark+`%{http_code} %{exitcode}\n`) +
		" " + remote.Quote(url) + " 2>&1; true"
}

// Busy says how many requests the proxy has in flight to these containers, on any port. After a
// reload the previous config's server finishes the requests it holds, and they count here until it
// does: a container that is not listed, or lists none, has nothing left to drain.
func Busy(ctx context.Context, r remote.Runner, containers []string) (int, error) {
	out, err := r.Run(ctx, "docker", "exec", Container, "wget", "-q", "-O", "-", adminURL+"/reverse_proxy/upstreams")
	if err != nil {
		return 0, fmt.Errorf("asking the proxy for its requests in flight: %w", err)
	}
	var ups []struct {
		Address     string `json:"address"`
		NumRequests int    `json:"num_requests"`
	}
	if err := json.Unmarshal([]byte(out), &ups); err != nil {
		return 0, fmt.Errorf("reading the proxy's requests in flight: %w", err)
	}
	n := 0
	for _, u := range ups {
		if c, _, _ := strings.Cut(u.Address, ":"); slices.Contains(containers, c) {
			n += u.NumRequests
		}
	}
	return n, nil
}

// ensureNetwork creates the proxy's network unless it already exists. Idempotent.
func ensureNetwork(ctx context.Context, r remote.Runner, log io.Writer) error {
	if _, err := r.Run(ctx, "docker", "network", "inspect", Network); err == nil {
		return nil
	}
	fmt.Fprintf(log, "creating network %s\n", Network)
	_, err := r.Run(ctx, "docker", "network", "create", Network)
	return err
}

// On reports whether the proxy is attached to network; no proxy is attached to none.
func On(ctx context.Context, r remote.Runner, network string) (bool, error) {
	on, err := networks(ctx, r)
	return slices.Contains(on, network), err
}

// networks are the networks the proxy is attached to.
func networks(ctx context.Context, r remote.Runner) ([]string, error) {
	out, err := r.Run(ctx, "docker", "container", "ls", "-a", "--filter", "name=^"+Container+"$", "--format", "{{.Networks}}")
	if err != nil {
		return nil, fmt.Errorf("checking the proxy's networks: %w", err)
	}
	return strings.Split(strings.TrimSpace(out), ","), nil
}

// Connect attaches the proxy to an app's network, so that it can reach the containers it routes
// to by name. The proxy joins only the networks of apps whose routes it holds: an app is reached
// through the proxy, not the proxy through every app.
func Connect(ctx context.Context, r remote.Runner, log io.Writer, network string) error {
	fmt.Fprintf(log, "proxy: joining network %s\n", network)
	_, err := r.Run(ctx, "docker", "network", "connect", network, Container)
	return err
}

// Disconnect detaches the proxy from the network of an app it no longer routes to.
func Disconnect(ctx context.Context, r remote.Runner, log io.Writer, network string) error {
	fmt.Fprintf(log, "proxy: leaving network %s\n", network)
	_, err := r.Run(ctx, "docker", "network", "disconnect", network, Container)
	return err
}
