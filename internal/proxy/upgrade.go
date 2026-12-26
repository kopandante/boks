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

// Image is the image the proxy container was created from; "" when there is no proxy.
func Image(ctx context.Context, r remote.Runner) (string, error) {
	out, err := r.Run(ctx, "sh", "-c", "docker inspect -f '{{.Config.Image}}' "+Container+" 2>/dev/null || true")
	return strings.TrimSpace(out), err
}

// Upgrade replaces the running proxy with one created from image — what `boks proxy upgrade` does,
// since a boot leaves a running proxy alone. Open WebSockets are cut, and connect again to the stand-in
// and then to the new proxy (swapProxy); new requests are served throughout. Everything that can refuse does so before the stop: a swap an earlier
// run left cut, a deploy of some app in progress (its reload would meet no proxy), an image that does
// not pull, a config the new Caddy refuses, an image older than the one running (unless force). Then
// begin is called with the image the proxy runs, and an error from it stops the upgrade with nothing
// touched. After the stop, any failure puts the old container back and starts it. The caller holds
// the server's admission lock.
func Upgrade(ctx context.Context, r remote.Runner, log io.Writer, image string, force bool, begin func(from string) error) error {
	// First: a cut swap leaves the old proxy aside and, under the proxy's name, nothing, or a new one
	// that may never have started — whose image is the one asked for.
	if err := Settle(ctx, r, log); err != nil {
		return err
	}
	if err := checkAside(ctx, r); err != nil {
		return err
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
	if _, err := r.Run(remote.Cuttable(ctx), "docker", "pull", image); err != nil {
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
	fmt.Fprintf(log, "proxy: replacing %s with %s\n", current, image)
	if err := swapProxy(ctx, r, log, state == "running", current, image, abs, fs, have, want, upgradeStopWait); err != nil {
		return err
	}
	// Past the swap an interrupt has nothing to stop.
	if err := Settle(context.WithoutCancel(ctx), r, log); err != nil {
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
		"otherwise put it back (`docker rm -f %s; docker rename %s %s; docker start %s`)",
		asideName, Container, asideName, Container, asideName, Container, Container)
}

// checkIdle refuses while a deploy is in progress: a deploy holds its app's lock from the pull of its image to its
// end, and the admission lock only in part — its reload, between two admissions, would find no proxy.
func checkIdle(ctx context.Context, r remote.Runner) error {
	busy, err := r.Run(ctx, "sh", "-c", "for d in /tmp/boks-*.lock; do [ -e \"$d\" ] && echo \"$d\"; done; true")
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
// (no grace_period in the config). New requests go to the stand-in by then, so the wait is for the few
// unfinished ones: 3 lets an ordinary request finish; a websocket is cut either way. Docker's own default
// is 10, what the hb-sites upgrade of 22.11 waited.
const upgradeStopWait = "3"

// swapProxy replaces the proxy running current, of shape have, with one created from image in shape s. A
// stand-in made from the same image takes the traffic first, so the old proxy's stop and the new one's
// start, which last longer the more networks the proxy is on, refuse no one (standIn). Any failure before
// the old proxy stops leaves it serving; any after puts it back, the stand-in serving meanwhile, and one
// that cannot be put back either leaves the stand-in at it. A stand-in that does not go once the new proxy
// serves is a warning here, for the policy the new one was made for is yet to be applied: the caller asks
// Settle after that. A proxy that is not running has no traffic to hand over, and its ports may be another
// container's by now: it is replaced without a stand-in. stopWait, when set, is docker stop's -t for the
// old one; empty leaves docker's own.
func swapProxy(ctx context.Context, r remote.Runner, log io.Writer, running bool, current, image, abs string, fs []Fragment, have, s Shape, stopWait string) error {
	if !running {
		if ctx.Err() != nil {
			return fmt.Errorf("%w; the proxy was not touched", context.Cause(ctx))
		}
		return replace(context.WithoutCancel(ctx), r, log, current, image, abs, fs, s, stopWait)
	}
	// Asked first: without the rules there is no stand-in, and without root none could be taken down.
	if _, err := r.Run(ctx, "sh", "-c", firewallScript, firewallCall); err != nil {
		return fmt.Errorf("the server's iptables, which hand the traffic over, cannot be used (root or `sudo -n` is needed, and docker's "+
			"own rules in iptables); the proxy was not touched: %w", err)
	}
	err := standIn(ctx, r, image, abs, fs, have, s)
	if err == nil && ctx.Err() != nil {
		err = context.Cause(ctx)
	}
	// From here an interrupt does not turn it back: the new proxy is seconds away, and turning back takes
	// the same steps.
	ctx = context.WithoutCancel(ctx)
	if err != nil {
		if down := standDown(ctx, r); down != nil {
			return fmt.Errorf("%w; %w", err, down)
		}
		return fmt.Errorf("%w; the proxy was not touched", err)
	}
	fmt.Fprintf(log, "proxy: %s serves while %s is replaced\n", StandIn, Container)
	err = replace(ctx, r, log, current, image, abs, fs, s, stopWait)
	if errors.Is(err, errNotBack) {
		return fmt.Errorf("%w; %s serves in its place until `boks proxy boot` brings %s up", err, StandIn, Container)
	}
	if down := standDown(ctx, r); down != nil {
		fmt.Fprintf(log, "warning: %v\n", down)
	}
	return err
}

// replace is the swap itself: stop, set aside, create and start the new one, and on any failure put the
// old one back.
func replace(ctx context.Context, r remote.Runner, log io.Writer, current, image, abs string, fs []Fragment, s Shape, stopWait string) error {
	stop := []string{"docker", "stop", Container}
	if stopWait != "" {
		stop = []string{"docker", "stop", "-t", stopWait, Container}
	}
	if _, err := r.Run(ctx, stop...); err != nil {
		return putBack(ctx, r, current, fmt.Errorf("stopping the proxy: %w", err))
	}
	if _, err := r.Run(ctx, "docker", "rename", Container, asideName); err != nil {
		return putBack(ctx, r, current, fmt.Errorf("setting the proxy aside: %w", err))
	}
	if err := startNew(ctx, r, log, Container, CreateArgs(image, abs, s), fs); err != nil {
		return putBack(ctx, r, current, fmt.Errorf("the new proxy failed: %w", err))
	}
	dropAside(ctx, r, log)
	return nil
}

// dropAside removes the old proxy once the new one has taken its place.
func dropAside(ctx context.Context, r remote.Runner, log io.Writer) {
	if _, err := r.Run(ctx, "docker", "rm", "-v", asideName); err != nil {
		fmt.Fprintf(log, "warning: the old proxy %s could not be removed: %v\n", asideName, err)
	}
}

// startNew creates the container name with create, on the networks the proxy's routes dial, and waits for
// it to answer with the sysctl a lossless reload needs.
func startNew(ctx context.Context, r remote.Runner, log io.Writer, name string, create []string, fs []Fragment) error {
	if _, err := r.Run(ctx, create...); err != nil {
		return err
	}
	if err := reattach(ctx, r, log, name, fs); err != nil {
		return err
	}
	if _, err := r.Run(ctx, "docker", "start", name); err != nil {
		return err
	}
	if err := awaitAnswer(ctx, r, name); err != nil {
		return err
	}
	return checkMigrateReq(ctx, r, name)
}

// errNotBack is a swap that failed and could not put the old proxy back.
var errNotBack = errors.New("putting the old proxy back failed too")

// putBack returns the old proxy to service after cause stopped the swap, from what the server holds
// rather than from the step that failed: an error over SSH does not prove docker did not act, so a
// stop or a rename may have gone through all the same. The old proxy aside means whatever stands
// under the proxy's name is the new one: removed, and the old one renamed back. Otherwise the old
// one is still under its name, and a stop whose reply was lost may still be under way — docker goes
// on with it, and a start meanwhile does nothing — so it is stopped to the end first. Then it is
// started and asked to answer.
func putBack(ctx context.Context, r remote.Runner, current string, cause error) error {
	ctx = context.WithoutCancel(ctx)
	restore := func() error {
		var stopErr error
		aside, err := exists(ctx, r, asideName)
		if err != nil {
			return err
		}
		if aside {
			if made, err := exists(ctx, r, Container); err != nil {
				return err
			} else if made {
				if _, err := r.Run(ctx, "docker", "rm", "-f", Container); err != nil {
					return err
				}
			}
			if _, err := r.Run(ctx, "docker", "rename", asideName, Container); err != nil {
				return err
			}
		} else {
			// Whether this stop fails too is told by whether the proxy answers once started.
			_, stopErr = r.Run(ctx, "docker", "stop", Container)
		}
		if _, err := r.Run(ctx, "docker", "start", Container); err != nil {
			return errors.Join(stopErr, err)
		}
		if err := awaitAnswer(ctx, r, Container); err != nil {
			return errors.Join(stopErr, err)
		}
		return nil
	}
	if err := restore(); err != nil {
		return fmt.Errorf("%w; %w: %v — see `docker ps -a --filter name=%s`, "+
			"then `docker rm -f %s; docker rename %s %s; docker start %s` if %s is there", cause, errNotBack, err, Container,
			Container, asideName, Container, Container, asideName)
	}
	return fmt.Errorf("%w; %s serves again", cause, current)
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

// imageFor is the image a proxy made from current is made again from when nobody asked for an upgrade:
// the config's only where `boks proxy upgrade` would take it without --force — named in the config, not
// the one built into boks, and no older — and otherwise its own, as Reshape makes it.
func imageFor(image string, named bool, current string) string {
	if named && !Older(image, current) {
		return image
	}
	return current
}
