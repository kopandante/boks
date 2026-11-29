package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/kopandante/boks/internal/remote"
)

// asideName is the proxy container an upgrade set aside, kept until the new one answers.
const asideName = Container + ".old"

// nextName is the new proxy an upgrade makes while the old one serves: created and put on the routes'
// networks under this name, renamed to the proxy's only once the old one has stopped.
const nextName = Container + ".new"

// Image is the image the proxy container was created from; "" when there is no proxy.
func Image(ctx context.Context, r remote.Runner) (string, error) {
	out, err := r.Run(ctx, "sh", "-c", "docker inspect -f '{{.Config.Image}}' "+Container+" 2>/dev/null || true")
	return strings.TrimSpace(out), err
}

// Upgrade replaces the running proxy with one created from image — what `boks proxy upgrade` does,
// since a boot leaves a running proxy alone. It is a short outage on 80 and 443, open WebSockets
// included: the new container is made and joined to the routes' networks while the old one serves,
// then the old one stops and the new one starts under its name. Everything that can refuse does so before the stop: a swap an earlier
// run left cut, a deploy of some app in progress (its reload would meet no proxy), an image that does
// not pull, a config the new Caddy refuses, an image older than the one running (unless force). Then
// begin is called with the image the proxy runs, and an error from it stops the upgrade with nothing
// touched. After the stop, any failure puts the old container back and starts it. The caller holds
// the server's admission lock.
func Upgrade(ctx context.Context, r remote.Runner, log io.Writer, image string, force bool, begin func(from string) error) error {
	// First: a cut swap leaves the old proxy aside and, under the proxy's name, nothing, or a new one
	// that may never have started — whose image is the one asked for.
	if err := checkAside(ctx, r); err != nil {
		return err
	}
	// A new container left by a run cut before its stop never served: removed before anything else.
	if err := dropNext(ctx, r); err != nil {
		return fmt.Errorf("%w; the proxy was not touched", err)
	}
	state, kind, err := State(ctx, r)
	if err != nil {
		return err
	}
	switch {
	case state == "":
		return fmt.Errorf("there is no proxy on this server to upgrade; `boks proxy boot` starts one from %s", image)
	case kind != Kind:
		return NotCaddy()
	}
	current, err := Image(ctx, r)
	if err != nil {
		return err
	}
	if Older(image, current) && !force {
		return fmt.Errorf("%s is older than the running %s (ban and gate in the tag); upgrade does not take the proxy back, "+
			"so name in proxy_image an image no older, or pass --force to go back on purpose; the proxy was not touched", image, current)
	}
	// The container the server's policy needs: an upgrade also creates again a proxy whose egress
	// port or hosts file another path left out.
	want, err := appliedShape(ctx, r)
	if err != nil {
		return err
	}
	have, err := currentShape(ctx, r)
	if err != nil {
		return err
	}
	if current == image && have == want {
		if state != "running" {
			return fmt.Errorf("the proxy is made from %s already, but is %s; `boks proxy boot` starts it", image, state)
		}
		fmt.Fprintf(log, "proxy: already runs %s\n", image)
		return nil
	}
	if err := checkIdle(ctx, r); err != nil {
		return err
	}
	fmt.Fprintf(log, "pull %s\n", image)
	if _, err := r.Run(ctx, "docker", "pull", image); err != nil {
		return fmt.Errorf("%w; the proxy was not touched", err)
	}
	fs, err := Fragments(ctx, r)
	if err != nil {
		return err
	}
	// The new proxy loads the applied config when it starts: the one the fragments make, as a boot
	// would bring it, and one the new Caddy takes — asked of the new image before anything stops.
	if lagging, err := Lags(ctx, r, fs); err != nil {
		return err
	} else if lagging {
		if _, err := converge(ctx, r, log, fs, false, "the routes on the server"); err != nil {
			return fmt.Errorf("%w; the proxy was not touched", err)
		}
	}
	abs, err := stateDir(ctx, r)
	if err != nil {
		return err
	}
	if out, err := r.Run(ctx, "docker", "run", "--rm", "-v", DataVolume+":/data", "-v", CertsVolume+":/certs", "-v", abs+":"+mountDir+":ro",
		image, "caddy", "validate", "--config", inProxy(appliedPath())); err != nil {
		return fmt.Errorf("%s refuses the proxy's config, so the proxy was not touched: %w %s", image, err, strings.TrimSpace(out))
	}
	if err := begin(current); err != nil {
		return fmt.Errorf("%w; the proxy was not touched", err)
	}
	if err := swapProxy(ctx, r, log, current, image, abs, fs, want, upgradeStopWait); err != nil {
		return err
	}
	fmt.Fprintf(log, "proxy: runs %s\n", image)
	return nil
}

// checkAside refuses to touch the proxy while a swap an earlier run left cut has the old one aside.
func checkAside(ctx context.Context, r remote.Runner) error {
	aside, err := exists(ctx, r, asideName)
	if err != nil || !aside {
		return err
	}
	return fmt.Errorf("%s is left from an upgrade that was cut short: if %s serves, remove it (`docker rm %s`); "+
		"otherwise put it back (`docker rm -f %s %s; docker rename %s %s; docker start %s`)",
		asideName, Container, asideName, Container, nextName, asideName, Container, Container)
}

// checkIdle refuses while a deploy is in progress: a deploy holds its app's lock from start to end,
// and the admission lock only in part — its reload, between two admissions, would find no proxy.
func checkIdle(ctx context.Context, r remote.Runner) error {
	busy, err := r.Run(ctx, "sh", "-c", "for d in /tmp/boks-*.lock; do [ -d \"$d\" ] && echo \"$d\"; done; true")
	if err != nil {
		return err
	}
	if b := strings.Fields(busy); len(b) > 0 {
		return fmt.Errorf("a deploy is in progress (%s); change the proxy once it is done", strings.Join(b, ", "))
	}
	return nil
}

// upgradeStopWait is how long, in seconds, an upgrade gives the old proxy to stop before docker kills it.
// Caddy closes its listeners at once and then waits for the requests in flight with no limit of its own
// (no grace_period in the config), so each second of the wait refuses every new request for the sake of a
// few unfinished ones. 3 lets an ordinary request finish; a websocket is cut either way. Docker's own
// default is 10, what the hb-sites upgrade of 22.11 waited.
const upgradeStopWait = "3"

// swapStep is one step of a proxy swap. Its way back is told by whether the old proxy has been stopped
// by then: before, removing the new one leaves the old one serving; after, restoreOld brings it back.
// Both work from what the server holds, not from the step that failed — an error over SSH does not
// prove docker did not act — and both can run again with no harm.
type swapStep struct {
	what       string
	do         func() error
	oldStopped bool
}

// swapProxy replaces the proxy running current with one created from image in shape s, in the steps
// below, run in order until one fails.
//
//	step                                   way back when it fails
//	remove a .new left by a cut run        none needed: nothing was changed
//	create .new from image                 remove .new — the old proxy serves on
//	join .new to the routes' networks      remove .new — the old proxy serves on
//	stop the old proxy                     restore the old proxy
//	rename it to .old                      restore the old proxy
//	rename .new to the proxy's name        restore the old proxy
//	start it                               restore the old proxy
//	wait for its answer and sysctl         restore the old proxy
//	remove .old                            none: the new proxy serves; a warning names .old
//
// The new proxy takes 80 and 443 only when it starts, so it is made and joined to the networks — the
// slow part on a server of many apps — while the old one serves; the outage is the stop to the answer.
// stopWait, when set, is docker stop's -t for the old one; empty leaves docker's own.
func swapProxy(ctx context.Context, r remote.Runner, log io.Writer, current, image, abs string, fs []Fragment, s Shape, stopWait string) error {
	run := func(args ...string) func() error {
		return func() error { _, err := r.Run(ctx, args...); return err }
	}
	stop := []string{"docker", "stop", Container}
	if stopWait != "" {
		stop = []string{"docker", "stop", "-t", stopWait, Container}
	}
	steps := []swapStep{
		{"removing a new proxy left by a cut run", func() error { return dropNext(ctx, r) }, false},
		{"creating the new proxy", run(createArgs(nextName, image, abs, s)...), false},
		{"joining the new proxy to the routes' networks", func() error { return reattachAs(ctx, r, log, fs, nextName) }, false},
		{"stopping the proxy", func() error {
			fmt.Fprintf(log, "proxy: replacing %s with %s — 80 and 443 are down until it answers\n", current, image)
			return run(stop...)()
		}, true},
		{"setting the proxy aside", run("docker", "rename", Container, asideName), true},
		{"naming the new proxy", run("docker", "rename", nextName, Container), true},
		{"starting the new proxy", run("docker", "start", Container), true},
		{"waiting for the new proxy's answer", func() error {
			if err := awaitAnswer(ctx, r); err != nil {
				return err
			}
			return checkMigrateReq(ctx, r)
		}, true},
	}
	for _, st := range steps {
		err := st.do()
		if err == nil {
			continue
		}
		cause := fmt.Errorf("%s: %w", st.what, err)
		if !st.oldStopped {
			if err := dropNext(ctx, r); err != nil {
				return fmt.Errorf("%w; the old proxy serves as before; %v — remove it with `docker rm -f %s`", cause, err, nextName)
			}
			return fmt.Errorf("%w; the old proxy serves as before", cause)
		}
		leftNew, err := restoreOld(ctx, r)
		switch {
		case err != nil:
			return fmt.Errorf("%w; putting the old proxy back failed too: %v — see `docker ps -a --filter name=%s`, "+
				"then `docker rm -f %s %s; docker rename %s %s; docker start %s` if %s is there", cause, err, Container,
				nextName, Container, asideName, Container, Container, asideName)
		case leftNew != nil:
			return fmt.Errorf("%w; %s serves again; %v — remove it with `docker rm -f %s`", cause, current, leftNew, nextName)
		default:
			return fmt.Errorf("%w; %s serves again", cause, current)
		}
	}
	if _, err := r.Run(ctx, "docker", "rm", "-v", asideName); err != nil {
		fmt.Fprintf(log, "warning: the old proxy %s could not be removed: %v\n", asideName, err)
	}
	return nil
}

// restoreOld brings the old proxy back to serve under its name, from any point after its stop, and is
// safe to run again: each docker call in it either does its part or finds it done.
//   - .new is removed by its own name first. A rename of it still under way after a lost reply is then
//     either done — the new proxy is under the proxy's name, found below — or refused: it can no longer
//     take the name the old one goes back to. Its failure is kept and does not stop the restore.
//   - With .old there, whatever is under the proxy's name is the new one: removed; .old renamed back.
//   - Without .old, the old proxy is still under its name, and a stop whose reply was lost may still be
//     under way — a start meanwhile would do nothing — so it is stopped to the end first.
//   - Then it is started and must answer.
//
// err says the old proxy is not back; leftNew, with err nil, that it serves but .new could not be removed.
func restoreOld(ctx context.Context, r remote.Runner) (leftNew, err error) {
	ctx = context.WithoutCancel(ctx)
	leftNew = dropNext(ctx, r)
	aside, err := exists(ctx, r, asideName)
	if err != nil {
		return leftNew, err
	}
	var stopErr error
	if aside {
		if made, err := exists(ctx, r, Container); err != nil {
			return leftNew, err
		} else if made {
			if _, err := r.Run(ctx, "docker", "rm", "-f", Container); err != nil {
				return leftNew, err
			}
		}
		if _, err := r.Run(ctx, "docker", "rename", asideName, Container); err != nil {
			return leftNew, err
		}
	} else {
		// Whether this stop fails too is told by whether the proxy answers once started.
		_, stopErr = r.Run(ctx, "docker", "stop", Container)
	}
	if _, err := r.Run(ctx, "docker", "start", Container); err != nil {
		return leftNew, errors.Join(stopErr, err)
	}
	if err := awaitAnswer(ctx, r); err != nil {
		return leftNew, errors.Join(stopErr, err)
	}
	return leftNew, nil
}

// dropNext removes the new proxy an upgrade made and did not start under the proxy's name. It never
// served: before the rename it holds no port.
func dropNext(ctx context.Context, r remote.Runner) error {
	if _, err := r.Run(context.WithoutCancel(ctx), "docker", "rm", "-f", nextName); err != nil {
		return fmt.Errorf("removing %s: %w", nextName, err)
	}
	return nil
}

// exists says whether a container is named exactly name.
func exists(ctx context.Context, r remote.Runner, name string) (bool, error) {
	out, err := r.Run(ctx, "docker", "ps", "-a", "--filter", "name=^"+regexp.QuoteMeta(name)+"$", "--format", "{{.Names}}")
	if err != nil {
		return false, fmt.Errorf("looking for %s: %w", name, err)
	}
	return strings.TrimSpace(out) != "", nil
}

// levelRe finds the ban and the gate in a boks-caddy tag (proxy/TAG plus, off main, -<sha7>).
var levelRe = regexp.MustCompile(`-ban(\d+)(?:-gate(\d+))?(?:-|$)`)

// imageLevel reads the ban and gate of a boks-caddy tag (…-ban10-gate9-…): gate 0 for a ban without one,
// as images before the gate were; ok is false for a tag without a ban — an image boks does not number.
func imageLevel(image string) (ban, gate int, ok bool) {
	ref, _, _ := strings.Cut(image, "@")
	if i := strings.LastIndex(ref, "/"); i >= 0 {
		ref = ref[i+1:]
	}
	_, tag, _ := strings.Cut(ref, ":")
	m := levelRe.FindStringSubmatch(tag)
	if m == nil {
		return 0, 0, false
	}
	ban, _ = strconv.Atoi(m[1])
	if m[2] != "" {
		gate, _ = strconv.Atoi(m[2])
	}
	return ban, gate, true
}

// Older says whether image is older than current by the ban or the gate its tag carries: a handler
// the policy writes for would be gone. Either tag without the numbers compares as not older.
func Older(image, current string) bool {
	b, g, ok := imageLevel(image)
	cb, cg, cok := imageLevel(current)
	return ok && cok && (b < cb || g < cg)
}
