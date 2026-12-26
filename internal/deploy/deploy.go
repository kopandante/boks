// Package deploy implements the boks deploy flow: pull → run → health check → switch proxy → drain → retire → prune.
package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kopandante/boks/internal/cert"
	"github.com/kopandante/boks/internal/config"
	"github.com/kopandante/boks/internal/proxy"
	"github.com/kopandante/boks/internal/release"
	"github.com/kopandante/boks/internal/remote"
)

type Options struct {
	Env []byte
	// Files are the files the release mounts, read from the app's repository before any server is reached.
	Files []config.FileContent
	// Login is the registry login every pull of the app's image goes through; nil for a public image.
	Login *Login
	Now   func() time.Time
	// Stamp names this run's containers and releases; zero means Now. A command that goes over
	// several servers passes one, so a release has the same id on each of them and `boks rollback
	// <id>` means one release everywhere, not one that exists on a single server.
	Stamp time.Time
	// Poll is how often a new copy's health is checked, the proxy asked whether the old copy has
	// drained, and the server's admission lock tried again; zero means once a second.
	Poll time.Duration
	// AdmitWait is how long to wait for another deploy on the server to finish admitting its
	// container, beside the time its lock says it may take; zero means five minutes.
	AdmitWait time.Duration
	// Force lifts, for `boks server apply` and `rollback`, the refusal to leave a site whose own token
	// check is gone without the proxy's (CheckGateTransition) — an emergency's override; and, for
	// `boks proxy upgrade`, the refusal to take an image older than the running one (proxy.Older).
	Force bool
	// appLock is the app's lock as this run took it (lock).
	appLock string
}

func (o Options) stamp() time.Time {
	if o.Stamp.IsZero() {
		return o.Now()
	}
	return o.Stamp
}

var unsafe = regexp.MustCompile(`[^A-Za-z0-9_.-]`)

// ContainerName is unique per deploy so that redeploying the same tag is still a
// start-new-then-retire-old switch with no downtime. It is also the host name the proxy dials and
// the health check probes, so it fits one DNS label: Docker's resolver answers nothing for a longer
// name, and a 40-character commit tag made every probe fail. The tag is cut to fit — the time keeps
// the name unique, and the full tag is in the container's boks.version label.
func ContainerName(app, tag string, now time.Time) string {
	stamp := strconv.FormatInt(now.Unix(), 10)
	tag = unsafe.ReplaceAllString(tag, "-")
	if room := maxNameLen - len(app) - len(stamp) - 2; len(tag) > room {
		tag = strings.TrimRight(tag[:max(room, 0)], "-.")
	}
	return app + "-" + tag + "-" + stamp
}

// maxNameLen is the longest DNS label.
const maxNameLen = 63

// startsPath is the file the cleanups of an app start its earlier copies under (bringBackRule). No app's lock is
// at a path like it.
func startsPath(app string) string {
	return "/tmp/boks.starts." + app
}

func lockPath(app string) string {
	return "/tmp/boks-" + app + ".lock"
}

// PinnedTag is the tag a deploy runs when boks.yml pins its image by digest: the tag given, with that
// digest after it, so docker pulls those bytes and no others. A tag naming another digest is refused.
func PinnedTag(cfg *config.Config, tag string) (string, error) {
	if cfg.ImageDigest == "" {
		return tag, nil
	}
	if _, digest, ok := strings.Cut(tag, "@"); ok {
		if digest != cfg.ImageDigest {
			return "", fmt.Errorf("tag %s names %s, and boks.yml pins %s@%s: deploy that image, or change the pin in boks.yml first",
				tag, digest, cfg.Image, cfg.ImageDigest)
		}
		return tag, nil
	}
	return tag + "@" + cfg.ImageDigest, nil
}

func Run(ctx context.Context, r remote.Runner, log io.Writer, cfg *config.Config, tag string, o Options) error {
	tag, err := PinnedTag(cfg, tag)
	if err != nil {
		return err
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	seen, copies, err := idle(ctx, r, cfg.App)
	if err != nil {
		return err
	}
	return put(ctx, r, log, cfg, launch{
		action: "deploy", again: "boks deploy " + tag, tag: tag, ref: cfg.Image + ":" + tag, pull: true, seen: seen, copies: copies,
		start: func(ctx context.Context, name, image string, named bool, g *guard) error {
			return start(ctx, r, log, cfg, name, tag, image, named, g, o.Env, o.Files)
		},
		record: func(ctx context.Context, name, image string, op operation) error {
			return record(ctx, r, log, cfg, name, tag, digestOf(image), op, o.Env, fileRecords(o.Files), o.Now())
		},
	}, o)
}

// launch is the version an operation puts on the server: a tag being deployed, or a release being
// rolled back to. The two differ in what they run and how they write it down, and in nothing else:
// stopping an app without routes before its new copy starts, switching routes and putting them back,
// the certificate and old-volume checks are one machinery, so a fix to it reaches both.
type launch struct {
	action string // how the journal names the operation
	// again is the command that repeats exactly this operation, for the advice after a failure:
	// a plain `boks rollback` run again after `current` moved would go one release further back.
	again string
	tag   string // the version label, and part of the container's name
	ref   string // the image asked for; what runs is what it meant once it was on the server (pinned)
	pull  bool
	seen  string // what served when the operation began (idle)
	// copies are the app's containers, by name, when the operation began (idle).
	copies []string
	// stopFirst is a vote for stop-first from outside the release being put in place: today's
	// config, for a rollback to a release that recorded overlap.
	stopFirst bool
	// start runs the container from image, named with the app's aliases from its start or without them, under the guard
	// of a stop-first run. record writes down that it is now the release serving and closes
	// the journal entry; the previous containers are retired only once it succeeds.
	start  func(ctx context.Context, name, image string, named bool, g *guard) error
	record func(ctx context.Context, name, image string, op operation) error
	// id is the release that serves once recorded, whose rollback chain keep counts back from: the
	// release being restored for a rollback; empty for a deploy, whose release is the new copy's name.
	id string
}

// put runs l on a server, under the app's lock once l's image is there. cfg is what l runs with: the current config
// for a deploy, the recorded release over the current server side for a rollback.
//
// There is one flow for every shape of app, and the replace mode is the one fork in it. Overlap
// starts the new copy beside the old, waits until it answers every port's health check, and moves
// the routes to it with one reload of the proxy; the old copy finishes what it holds and goes.
// Stop-first stops the copies that are running before the new one starts, and brings them back if
// it never comes up — the only shape an app without routes can take (two copies of a worker would
// drain one queue twice), and the one storage with a single writer needs (two copies on one SQLite
// volume can corrupt it).
func put(ctx context.Context, r remote.Runner, log io.Writer, cfg *config.Config, l launch, o Options) error {
	ctx, watched := noteInterrupt(ctx)
	defer watched()
	// Before anything on the server changes, the proxy included: a deploy that has to be refused
	// for its data must leave the server as it found it.
	routed := len(cfg.Ports) > 0
	name := ContainerName(cfg.App, l.tag, o.stamp())
	if err := checkFirst(ctx, r, cfg, name); err != nil {
		return err
	}
	// The pull comes before the proxy is booted: a registry that refuses the login, or an image that
	// is not there, is a refusal that leaves the server as it found it.
	//
	// It comes before the app's lock too. Whoever holds the lock may change the app's copies, and the cleanup
	// of a run cut before this one waits for it to bring the old copy back (bringBackRule): held over a pull,
	// which changes none, it would keep the app down for as long as the image takes (boks#243).
	//
	// Without the lock the image is this run's in two other ways: no deploy prunes the images of a repository
	// while one is claimed, and past this line the run knows its image by an identity no one can move.
	claim, err := release.ClaimImage(ctx, r, cfg.Image, name)
	if err != nil {
		return fmt.Errorf("%w\nnothing of the app was changed", err)
	}
	unclaim := sync.OnceFunc(func() {
		if err := claim(); err != nil {
			fmt.Fprintf(log, "warning: the images of %s are not pruned for the next %s minutes: %v\n", cfg.Image, release.ClaimLasts, err)
		}
	})
	defer unclaim()
	image, failed := pinned(ctx, r, log, l, o.Login)
	if image == "" {
		return failed
	}
	mine, locked := lock(ctx, r, log, cfg.App)
	if locked == nil {
		defer unlock(context.WithoutCancel(ctx), r, log, cfg.App, mine)
	}
	o.appLock = mine
	// A deploy brings its image to the server, and the image is this app's to remove once no release
	// names it — also when the deploy goes no further than the pull, or its copy never comes up. The
	// lock is for the list too: a prune under it rewrites the list, and would lose a line added meanwhile.
	// With its digest: a moving tag pulled again leaves the image untagged, and only the digest still
	// names it then.
	if l.pull {
		img := release.Image{Image: cfg.Image, Tag: l.tag, Digest: digestOf(image)}
		if err := release.AddImage(context.WithoutCancel(ctx), r, cfg.App, img); err != nil {
			fmt.Fprintf(log, "warning: could not write down the image pulled: %v\n", err)
		}
	}
	if failed != nil {
		return failed
	}
	if locked != nil {
		return locked
	}
	// Whether the container will have a health check is known before anything is touched: from the
	// config, or else from the image. A deploy that is bound to be refused must not first take the
	// running copy down.
	if !routed && cfg.Healthcheck == nil && declaresNoHealthcheck(ctx, r, image) {
		return noHealthcheck(cfg)
	}
	// One admission from here to the end of a stop-first run, and to the start of the new copy of an overlap: what
	// the server is found to be, what is decided by it and what is done are one piece to every other run and guard.
	// The lock says the term of a stop-first run in either mode: which it is, only the look under it tells.
	adm, err := admitFor(ctx, r, log, cfg.App, stopFirstHold(cfg, len(l.copies)), o)
	if err != nil {
		return fmt.Errorf("%w\nnothing of the app was changed", err)
	}
	defer adm.release(ctx)
	if routed {
		if err := proxy.Boot(ctx, r, log, cfg.ProxyImage, cfg.ProxyImageNamed); err != nil {
			return err
		}
		// Caddy refuses a config that names a certificate file the server lacks — the switch would
		// fail after the new copy started — and a proxy that starts with one exits. The file is read
		// through the proxy, so only once it is booted.
		if covered(cfg) && !cert.Installed(ctx, r, cfg) {
			crt, _ := cert.ServerPaths(cfg.Cert)
			return fmt.Errorf("%s is missing on this server: run `boks cert issue` before deploying an app with a cert block", crt)
		}
	}
	now, err := adm.look(ctx, cfg, l, name)
	if err != nil {
		return err
	}
	// Asked again now that no other deploy is admitting a container: the first answer may be minutes old.
	fresh, err := checkNetworks(ctx, r, cfg, name)
	if err != nil {
		return err
	}
	if err := checkMemory(ctx, r, log, cfg, now.live); err != nil {
		return fmt.Errorf("%w\nnothing of the app was changed", err)
	}
	if fresh {
		if err := makeNetwork(ctx, r, log, cfg); err != nil {
			return err
		}
	}
	// Stop-first stops the old copies before the reload that moves the routes: a reload the proxy would
	// refuse is found now, while they still run.
	if now.stopFirst && routed {
		if err := proxy.Validate(ctx, r, cfg.App, routesTo(cfg, name)); err != nil {
			return fmt.Errorf("%w\nnothing of the app was changed", err)
		}
	}
	op, err := beginOperation(ctx, r, log, cfg, l.action, name, o.Now())
	if err != nil {
		return err
	}
	if now.stopFirst {
		err = replaceStopFirst(ctx, r, log, cfg, l, o, op, now, name, image)
	} else {
		err = replaceOverlap(ctx, r, log, cfg, l, o, op, now, name, image)
	}
	if err != nil {
		return err
	}
	// The new copy serves: an interrupt from here on no longer undoes the run, it only leaves out what
	// can wait. Left unrecorded, the serving copy would be one the server's memory does not know.
	commit := context.WithoutCancel(ctx)
	if now.dropRoutes {
		err := underAdmission(commit, r, log, cfg.App, 0, o, adm, func() error {
			_, err := proxy.SetRoutes(commit, r, log, cfg.App, nil)
			return err
		})
		if err != nil {
			return keptOld(err, l.again, now.old)
		}
	}
	if err := l.record(commit, name, image, op); err != nil {
		return unrecorded(err, l.again, name, now.old)
	}
	// The snapshot names the image from here on, and keeps it.
	unclaim()
	// Cron follows the release that now serves, the one just recorded. A failure is the deploy's in the end,
	// once the copies that no longer serve are gone: the release is there without its jobs, or with those of
	// the one before.
	unscheduled := applySchedules(commit, r, log, cfg)
	if unscheduled != nil {
		fmt.Fprintf(log, "warning: the release serves, but its schedules were not applied: %v\nrun `%s` again to apply them\n", unscheduled, l.again)
		unscheduled = fmt.Errorf("%s serves, but its schedules were not applied: %w", name, unscheduled)
	}
	// The old copies may still hold requests an interrupt stopped draining, so they are not stopped here.
	if ctx.Err() != nil {
		return fmt.Errorf("%w once %s served: it is recorded as the current release; the previous containers %v were not removed, "+
			"and the next deploy retires them", context.Cause(ctx), name, names(now.old))
	}
	// Once the release is recorded: a run cut here leaves the new version known to the server.
	if !routed {
		leaveProxy(ctx, r, log, cfg, o, adm)
	}
	// Only now, with the release recorded: a guard that got the lock before the record would find a copy that
	// nothing says serves, and start the earlier one beside it.
	adm.release(ctx)
	retire(ctx, r, log, names(now.old))
	// keep applies once the previous copies are gone: a release it drops may be the one they ran,
	// and its image is not removable while they exist.
	id := l.id
	if id == "" {
		id = name
	}
	pruneReleases(ctx, r, log, cfg, id, name)
	prune(ctx, r, log, cfg, l.tag)
	return unscheduled
}

// standing is the state of the server a run decides by: which copies run and are to be stopped, how they are
// replaced, and what comes back if the new one fails. Only look makes one, under the admission lock, and the
// replacements take nothing else: read before the lock, it could be as old as the wait for it, in which the
// guard of a dead run may have started a copy (boks#53). What Run and CheckDeploy read before is for refusing
// early and for telling what has changed since; nothing is done by it.
type standing struct {
	adm *admission
	// was is what the proxy serves for the app: where a failed switch sends the routes back, and what an app
	// that no longer publishes a port still has — routes that would keep answering, with a 502, from the
	// container retire is about to delete.
	was []proxy.Route
	// old are all the copies there are; live, those that run and are stopped before the new one starts.
	old       []container
	stopFirst bool
	live      []string
	// dropRoutes: the app's fragment, or a removal a cut run wrote to the fragments but never got into the
	// config the proxy runs, is to go.
	dropRoutes bool
}

// look reads what l, whose new copy is to be name, finds on the server, and refuses, changing nothing, what
// cannot go on from there.
func (a *admission) look(ctx context.Context, cfg *config.Config, l launch, name string) (*standing, error) {
	if !a.held {
		return nil, errors.New("the server was to be read under the admission lock, which is not held")
	}
	r, routed := a.r, len(cfg.Ports) > 0
	if err := awaitStart(ctx, r, cfg.App); err != nil {
		return nil, err
	}
	// Two runs may pull at once, and the one whose image came last must not undo the other: it was started
	// over the version that served then.
	if now, err := servingNow(ctx, r, cfg.App); err != nil {
		return nil, err
	} else if now != l.seen {
		return nil, fmt.Errorf("another run changed the serving release of %s while this one was getting its image (%q before, %q now); "+
			"nothing of the app was changed: run `%s` if this version is still the one wanted", cfg.App, l.seen, now, l.again)
	}
	fs, err := proxy.Fragments(ctx, r)
	if err != nil {
		return nil, err
	}
	s := &standing{adm: a, was: proxy.Of(fs, cfg.App)}
	// A host another app routes would make the config the switch reloads with invalid: refused now,
	// while nothing of the app has changed.
	pol, err := proxy.ReadPolicy(ctx, r)
	if err != nil {
		return nil, err
	}
	if err := proxy.CheckHosts(pol, fs, cfg.App, routesTo(cfg, name)); err != nil {
		return nil, err
	}
	if s.old, err = containers(ctx, r, cfg.App); err != nil {
		return nil, err
	}
	// A run may put its copy up and fail to record it: the record of what serves is then as it was, and only
	// the copy tells (boks#243). One docker keeps restarting is among them: it would be stopped with those that run,
	// and the term in the lock does not count it. One that does not run was left by a run that failed, and is
	// retired as ever.
	if i := slices.IndexFunc(s.old, func(c container) bool {
		return (c.up() || c.state == "restarting") && !slices.Contains(l.copies, c.name)
	}); i >= 0 {
		return nil, fmt.Errorf("another run started %s, a copy of %s, while this one was getting its image, and did not record it as serving; "+
			"nothing of the app was changed: run `%s` if this version is still the one wanted", s.old[i].name, cfg.App, l.again)
	}
	// An app that drops its routes on a server still on kamal-proxy: its routes there are kamal-proxy's,
	// which this boks does not touch, and retiring the copies they dial would leave them answering 502
	// — and leave hosts the migration could not place. Refused like a deploy with routes, before
	// anything of the app changes.
	if !routed && !allRouteless(s.old) {
		state, kind, err := proxy.State(ctx, r)
		if err != nil {
			return nil, err
		}
		if state != "" && kind != proxy.Kind {
			return nil, proxy.NotCaddy()
		}
	}
	if !routed {
		if s.dropRoutes = len(s.was) > 0; !s.dropRoutes {
			if s.dropRoutes, err = proxy.Lags(ctx, r, fs); err != nil {
				return nil, err
			}
		}
	}
	// The copies on the server have a say in how they are replaced, and it is read from them, not
	// from what the journal believes is serving: a release that started and failed to be recorded
	// still writes its volume. Either side asking for stop-first is enough.
	if s.stopFirst, s.live, err = replacing(ctx, r, cfg, l.stopFirst, s.old); err != nil {
		return nil, err
	}
	// The failure path of stop-first force-removes the new container by name, so that name must not
	// already belong to an earlier copy: two deploys of one tag within a second would otherwise remove
	// the very copy that was meant to come back.
	if slices.Contains(names(s.old), name) {
		return nil, fmt.Errorf("a container named %s already exists (the same tag was deployed less than a second ago); retry in a second", name)
	}
	return s, nil
}

// awaitStart waits for a cleanup that is starting an earlier copy of app (bringBackRule), with whatever lock or none.
func awaitStart(ctx context.Context, r remote.Runner, app string) error {
	p := startsPath(app)
	if _, err := r.Run(ctx, "sh", "-c", "[ ! -e "+p+" ] || ! command -v flock >/dev/null || flock -w 60 "+p+" true"); err != nil {
		return fmt.Errorf("the cleanup of an earlier run of %s is still starting a copy of it, or the server did not say; nothing of the app was changed: %w", app, err)
	}
	return nil
}

// checkFirst is what a server is asked before anything on it changes, the pull included.
func checkFirst(ctx context.Context, r remote.Runner, cfg *config.Config, name string) error {
	if err := checkLegacyVolumes(ctx, r, cfg); err != nil {
		return err
	}
	if err := checkCron(ctx, r, cfg); err != nil {
		return err
	}
	if err := checkCPUs(ctx, r, cfg); err != nil {
		return fmt.Errorf("%w\nnothing of the app was changed", err)
	}
	_, err := checkNetworks(ctx, r, cfg, name)
	return err
}

// replacing says whether the copies on the server are stopped before cfg starts, and which run now.
// voted is a vote for stop-first from outside cfg (launch.stopFirst).
func replacing(ctx context.Context, r remote.Runner, cfg *config.Config, voted bool, old []container) (stopFirst bool, live []string, err error) {
	if cfg.ReplaceMode() != config.ReplaceStopFirst && !voted && !anyStopFirst(old) {
		return false, nil, nil
	}
	live, err = running(ctx, r, cfg.App)
	return true, live, err
}

// CheckDeploy says, changing nothing, why this server would refuse a deploy of tag. A command over
// several servers asks every one of them first: refused halfway through the list, the deploy would
// leave the app on two versions. Each server asks again when its turn comes.
func CheckDeploy(ctx context.Context, r remote.Runner, cfg *config.Config, tag string, o Options) error {
	tag, err := PinnedTag(cfg, tag)
	if err != nil {
		return err
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return preflight(ctx, r, cfg, ContainerName(cfg.App, tag, o.stamp()), false)
}

// preflight asks, changing nothing, the refusals of put that can be known before the pull: checkFirst,
// a server still on kamal-proxy, a host another app routes, and the preliminary memory check with the
// copies that would be stopped. put asks them itself, the memory under the server's admission lock.
func preflight(ctx context.Context, r remote.Runner, cfg *config.Config, name string, voted bool) error {
	if err := checkFirst(ctx, r, cfg, name); err != nil {
		return err
	}
	// A server still on kamal-proxy refuses whenever routes are involved — those of cfg, or of the
	// copies it would replace.
	old, err := containers(ctx, r, cfg.App)
	if err != nil {
		return err
	}
	if len(cfg.Ports) > 0 || !allRouteless(old) {
		state, kind, err := proxy.State(ctx, r)
		if err != nil {
			return err
		}
		if state != "" && kind != proxy.Kind {
			return proxy.NotCaddy()
		}
	}
	if len(cfg.Ports) > 0 {
		fs, err := proxy.Fragments(ctx, r)
		if err != nil {
			return err
		}
		pol, err := proxy.ReadPolicy(ctx, r)
		if err != nil {
			return err
		}
		if err := proxy.CheckHosts(pol, fs, cfg.App, routesTo(cfg, name)); err != nil {
			return err
		}
	}
	if cfg.Memory == "" {
		return nil
	}
	_, live, err := replacing(ctx, r, cfg, voted, old)
	if err != nil {
		return err
	}
	return checkMemory(ctx, r, io.Discard, cfg, live)
}

// replaceOverlap starts the new copy beside the old one, waits for it to answer every port's health
// check, gives it the app's name, and moves the routes to it with one reload; then the old copies
// finish the requests they hold. The server's admission ends once the container exists and the proxy is on its network (or
// the copy is gone again): from then on the memory check of the next deploy counts its limit, and
// the proxy's networks are settled. The switch takes it again, since the config is every app's.
func replaceOverlap(ctx context.Context, r remote.Runner, log io.Writer, cfg *config.Config, l launch, o Options,
	op operation, now *standing, name, image string) error {
	adm, was, previous := now.adm, now.was, now.old
	// Beside a running copy the new one starts without the app's name. With none, as on the first deploy or
	// over one that crashed, it has the name at once: there is no other for the name to lead to, and its
	// health check may ask it by that name.
	alone := !slices.ContainsFunc(previous, container.up)
	err := l.start(ctx, name, image, alone, nil)
	if err == nil {
		// The proxy joins before it is asked to probe the new copy, under the admission lock, like
		// every change to the proxy's networks.
		err = joinProxy(ctx, r, log, cfg)
	}
	adm.release(ctx)
	// A copy is waited for here, with the lock free for other apps; switchRoutes asks it once more.
	if err == nil {
		err = awaitReady(ctx, r, log, cfg, name, o.Poll)
	}
	// Before the routes: the copy is off its network for a moment, and nothing is sent to it yet.
	if err == nil && !alone {
		err = takeName(ctx, r, log, cfg, name, o.Poll)
	}
	touched := false
	if err == nil {
		if touched, err = switchRoutes(ctx, r, log, cfg, name, o, nil, nil); err == nil {
			drain(ctx, r, log, cfg, names(previous), o.Poll)
			return nil
		}
	}
	// A copy that never got the routes simply goes: requests that came to it by name, if it got that far,
	// it finishes as it stops. One whose switch failed may have them after all — the answer of a reload can
	// be lost after Caddy acted — so they are put back first; until that is known, the copy stays, since it
	// may be what serves.
	if touched {
		if rerr := restoreRoutes(context.WithoutCancel(ctx), r, log, cfg, o, nil, was); rerr != nil {
			return fmt.Errorf("%w\nputting the routes back failed too (%v), so %s may be serving and is left running; "+
				"run `%s` again (until then the proxy may run other routes than `boks proxy list` shows) — the operation stays open in the journal", err, rerr, name, l.again)
		}
	}
	if !discard(context.WithoutCancel(ctx), r, log, cfg.App, name) {
		err = fmt.Errorf("%w\n%s could not be confirmed removed: it routes nothing, and the next deploy retires it", err, name)
	}
	finish(ctx, r, log, cfg.App, op.id, "failed", o.Now())
	return err
}

// replaceStopFirst stops the copies that are running, starts the new one and waits for it to come
// up: by its own health check without routes, by every port's health check through the proxy with
// them, so no route moves before the new copy answers. When it never comes up, it is removed and the
// stopped copies are brought back — and only those: a container left stopped by an earlier deploy
// must stay stopped, or a failed deploy would end with two copies where there was one. The routes
// still dial the stopped copies (or are put back on them), so they serve again as they come back.
// The server's admission is held until the app is settled one way or the other, the record of the release
// included (put), because until then its memory is in flux: the old copies' share is free, the new copy's is
// not yet taken; and because the guard of an earlier run looks for a second copy under it.
func replaceStopFirst(ctx context.Context, r remote.Runner, log io.Writer, cfg *config.Config, l launch, o Options,
	op operation, now *standing, name, image string) error {
	adm, live, was := now.adm, now.live, now.was
	// Cleanup runs to the end even when the run is cancelled: a half-done revival is how two copies,
	// or none, end up running.
	cleanup := context.WithoutCancel(ctx)
	var g *guard
	if len(live) > 0 {
		var err error
		if g, err = armGuard(ctx, r, cfg.App, name, live, adm.token); err != nil {
			finish(ctx, r, log, cfg.App, op.id, "failed", o.Now())
			return fmt.Errorf("%w\nnothing of the app was changed", err)
		}
		// Not before the end of a cleanup, which a boks killed in the middle of it leaves to the guard. One that
		// cannot be disarmed has acted, or will: this run is over either way.
		defer func() { _ = g.disarm(cleanup); g.stop() }()
	}
	// The last moment at which a refusal costs nothing.
	if err := adm.confirm(ctx, o); err != nil {
		finish(ctx, r, log, cfg.App, op.id, "failed", o.Now())
		return fmt.Errorf("%w\nnothing of the app was changed", err)
	}
	stopped, err := stopAll(ctx, r, log, live)
	if err == nil && len(stopped) > 0 {
		// Measured again, now that the old copies are down: what they gave back is a fact, not the
		// estimate the first check went by.
		if err = checkMemory(ctx, r, log, cfg, nil); err != nil {
			err = fmt.Errorf("%w\nthis was measured after the old copies stopped, so they are being started again", err)
		}
	}
	if err != nil {
		err = errors.Join(err, bringBack(cleanup, r, log, cfg.App, "", stopped, live, adm.token))
		finish(ctx, r, log, cfg.App, op.id, "failed", o.Now())
		return err
	}
	routed := len(cfg.Ports) > 0
	touched := false
	// With the app's name at once: no other copy has it, and taking the copy off its network later would
	// cut the clients of its published ports and keep the name away for longer (boks#89).
	err = l.start(ctx, name, image, true, g)
	if err == nil && routed {
		// Before the probe: the proxy reaches the new copy only over the app's network.
		err = joinProxy(ctx, r, log, cfg)
	}
	if err == nil {
		if routed {
			touched, err = switchRoutes(ctx, r, log, cfg, name, o, adm, g)
		} else if err = waitHealthy(ctx, r, log, cfg, name, o.Poll); err == nil {
			err = g.disarm(ctx)
		}
	}
	if err == nil {
		return nil
	}
	// Routes that may have reached the new copy go back to the stopped ones before anything else: the
	// new copy is not removed while it may be what they dial, and the old ones are not started beside
	// a copy that may still serve — two copies at once is what this mode exists to prevent.
	if touched {
		if rerr := restoreRoutes(cleanup, r, log, cfg, o, adm, was); rerr != nil {
			return fmt.Errorf("%w\nputting the routes back failed too (%v), so %s is left running and %v stopped rather than risk two copies at once; "+
				"run `%s` again (until then the proxy may run other routes than `boks proxy list` shows) — the operation stays open in the journal", err, rerr, name, stopped, l.again)
		}
	}
	// A failed `docker run` may still have created the container, and a failed stop may have left it
	// running. The old copy comes back only once the new one is verifiably gone; otherwise both would
	// run at once. The entry closes only after the cleanup, so a run cut during it stays visibly
	// unfinished.
	gone, down := swapBack(cleanup, r, log, cfg.App, name, stopped, live, adm.token)
	if !gone {
		finish(ctx, r, log, cfg.App, op.id, "failed", o.Now())
		return fmt.Errorf("%w\n%s could not be confirmed removed (%w), so %v were left stopped rather than risk two copies running at once: remove it, then `docker start` them",
			err, name, down, stopped)
	}
	err = errors.Join(err, down)
	finish(ctx, r, log, cfg.App, op.id, "failed", o.Now())
	return err
}

// unrecorded reports a deploy whose new version is up but could not be written down. Retiring the
// previous containers would then delete the last trace of what ran before, while the server's
// memory still names that release as current; they stay until a deploy is recorded.
func unrecorded(err error, again, name string, old []container) error {
	return fmt.Errorf("the new version %s is up, but boks could not record it: %w\n"+
		"the previous containers %v were not removed; run `%s` again to record a release", name, err, names(old), again)
}

// keptOld reports a deploy whose new version is up but whose old routes could not be removed. The
// previous containers are not retired: a route left over then reaches a container that still exists,
// rather than one this deploy deleted.
func keptOld(err error, again string, old []container) error {
	return fmt.Errorf("the new version is up, but removing the app's routes from the proxy failed: %w\n"+
		"the previous containers %v were not removed, so no route points at a deleted container; "+
		"run `%s` again (until then the proxy may serve other routes than `boks proxy list` shows)",
		err, names(old), again)
}

// discard stops and removes a container and reports whether it is verifiably gone. The stop comes
// first so the copy shuts down gracefully; `rm -f` makes sure it goes even if the stop did not.
//
// The name is this run's, but container names are not unique across apps (`a` with tag `b-v1` and
// `a-b` with tag `v1` share one), so a container under it that another app labelled is that app's:
// this run's `docker run` lost the name to it and created nothing, and it is left alone.
func discard(ctx context.Context, r remote.Runner, log io.Writer, app, name string) bool {
	owner, there, err := nameOwner(ctx, r, name)
	if err != nil {
		return false
	}
	// This run's container always carries this app's label from the moment it exists, so one that
	// does not was never this run's.
	if there && owner != app {
		fmt.Fprintf(log, "%s belongs to %q, not to this deploy, and is left alone\n", name, owner)
		return true
	}
	fmt.Fprintf(log, "remove %s\n", name)
	// No -t: the copy stops with its own stop_timeout even when no route reached it. A worker takes jobs
	// from its queue as soon as it starts, and one killed mid-send sends the mail twice (boks#91).
	if err := stopCopy(ctx, r, name); err != nil {
		fmt.Fprintf(log, "warning: %v\n", err)
	}
	// -v takes the copy's anonymous volumes (an image's VOLUME with no named volume over it) along:
	// nothing reuses them — a rollback starts a new container from the snapshot — and left behind
	// they pile up with every deploy. Named volumes stay.
	best(ctx, r, log, "docker", "rm", "-f", "-v", name)
	_, there, err = nameOwner(ctx, r, name)
	return err == nil && !there
}

// swapBack removes the new copy of a stop-first run that failed and starts the stopped ones again, and
// reports whether the new one is verifiably gone, and why it is not or which of the others are not back.
// A name another app holds is as in discard. token is this run's admission lock.
func swapBack(ctx context.Context, r remote.Runner, log io.Writer, app, name string, stopped, live []string, token string) (gone bool, why error) {
	owner, there, err := nameOwner(ctx, r, name)
	if err != nil {
		return false, err
	}
	if there && owner != app {
		fmt.Fprintf(log, "%s belongs to %q, not to this deploy, and is left alone\n", name, owner)
		return true, bringBack(ctx, r, log, app, "", stopped, live, token)
	}
	if err = bringBack(ctx, r, log, app, name, stopped, live, token); err != nil {
		if _, there, asked := nameOwner(ctx, r, name); asked != nil || there {
			return false, err
		}
	}
	return true, err
}

// bringBack starts again the copies a stop-first run stopped, once it has removed the run's own copy, if
// name gives one, and says which of them are not running afterwards: a `docker start` that returned is
// not a copy that is back. live are the copies that ran before this run, stopped by it or not. It is the only
// way a boks starts an earlier copy, by the rule of bringBackRule; without a boks the guard does, by the same rule.
func bringBack(ctx context.Context, r remote.Runner, log io.Writer, app, name string, stopped, live []string, token string) (err error) {
	if name != "" {
		fmt.Fprintf(log, "remove %s\n", name)
	} else if len(stopped) == 0 {
		return nil
	}
	if len(stopped) > 0 {
		fmt.Fprintf(log, "restart %s\n", strings.Join(stopped, ", "))
	}
	script := bringBackScript(app, name, stopped, live, token)
	// A failed call may be a lost connection, with the script going on: run again, it waits for the same
	// stop and ends in the same place.
	for range 2 {
		var out string
		if out, err = r.Run(ctx, "sh", "-c", script); out != "" {
			fmt.Fprintf(log, "warning: %s\n", strings.ReplaceAll(out, "\n", "; "))
		}
		if err == nil {
			if _, other, ok := strings.Cut(out, otherServes); ok {
				return fmt.Errorf("%s, deployed by another run, serves the app now, so %v were left stopped", other, stopped)
			}
			return notRunning(ctx, r, stopped)
		}
	}
	fmt.Fprintf(log, "warning: %v\n", err)
	if len(stopped) > 0 {
		err = fmt.Errorf("%w\n%v may be stopped: look at `docker ps -a --filter label=boks.app=%s`, then `docker start %s`", err, stopped, app, strings.Join(stopped, " "))
	}
	return err
}

// otherServes is what bringBackRule says when it leaves the old copies stopped.
const otherServes = "boks: serving already: "

// bringBackScript is bringBack's command: what it is about, then bringBackRule.
func bringBackScript(app, name string, stopped, live []string, token string) string {
	return remote.Unstoppable + bringBackSet(app, name, stopped, live, token) + bringBackRule
}

func bringBackSet(app, name string, stopped, live []string, token string) string {
	secs := func(d time.Duration) string { return strconv.Itoa(int(d / time.Second)) }
	var set strings.Builder
	for _, v := range [][2]string{
		{"app", app}, {"new", name}, {"exact", "name=^" + regexp.QuoteMeta(name) + "$"},
		{"known", " " + strings.Join(append(slices.Clone(live), stopped...), " ") + " "},
		{"admit", admitLock}, {"starts", startsPath(app)}, {"token", token}, {"lock", lockPath(app)}, {"wait", secs(bringBackWaits.app)},
		{"turn", secs(bringBackWaits.server)}, {"each", secs(bringBackWaits.holder)},
		{"routes", proxy.RoutesPath(app)}, {"serving", release.ServingPath(app)}, {"proxy", proxy.Container}, {"config", proxy.ConfigURL},
	} {
		set.WriteString(v[0] + "=" + remote.Quote(v[1]) + "\n")
	}
	set.WriteString("set --")
	if len(stopped) > 0 {
		set.WriteString(" " + remote.Shell(stopped...))
	}
	return set.String() + "\n"
}

// bringBackRule decides, on the server and in one command, whether the copies a stop-first run stopped ($@)
// start again. The new copy and the old ones cannot overlap, so between them the app has none, and a boks
// gone in the middle must not leave it so (boks#222).
//
// The old copies start, unless it is proved that a copy of another run serves the app: one that runs, that
// did not run before this run, and that Caddy sends the app's requests to — or, for an app without routes,
// that is recorded as the serving one. Nothing less is a proof: not a held lock, whose run may fail with
// nothing started; not a copy that merely runs, which may be a leftover or a run cut before its switch; not
// a docker or a proxy that does not answer. Each of those left an app down with nobody to bring it back
// (the reviews of boks#238), while a start too many is a second copy, which is said.
//
// Two things come before. The new copy is gone, by docker's list or, if it does not answer, by the removal's
// own success; one still there is not joined by an old one.
//
// And a lock is held from the look at what runs to the start, so that no run decides by the state in between:
// this run's own admission lock, if it is still there; or the app's, which no run changes a copy without; or,
// once that was not given back in $wait seconds, the server's admission lock, under which alone a run reads
// what runs and acts by it (admission.look). A lock lost before the start, to a person's `boks unlock`, is
// taken again and the look with it. Only when neither is given back do the copies start without one: the
// admission is not to be had for $turn seconds, and not while a run of this app may hold it by what its token
// says and $each more. A run that waits for it then still looks after it has it. A holder that is no run of this
// app has the wait for the app's lock counted to it: past what its token says and $each more it is not waited
// for again, or two abandoned locks would keep the app down for both waits in turn (boks#255). Its lock stays.
//
// Two of these scripts may be about one app, each with copies of its own, and hold different locks, or one of them
// none. So from the look to the end of the start each has a flock of the app's as well ($starts): whatever becomes
// of the other locks, one script at a time looks and starts, and a start under way keeps the next one off for as
// long as it takes. A flock ends with its process, so it is never abandoned, and needs no term (boks#255). A run
// that has just got the admission lock waits for that start too, before it looks (awaitStart); and a script without
// a lock looks, once it has the flock, whether the admission changed hands, so one of the two sees the other.
//
// The one that comes second finds the copy of the first by its name in that file. If its own copy is the one that
// serves, it stops the other and starts that; if it is known that its own does not serve, it starts nothing. Where
// the server has no flock, and beside the script of an earlier boks, two copies are still possible.
//
// Which copy serves has three answers (serves): it does, it does not, and not known. The old copies stay stopped by
// a known answer alone: a copy of another run serves, or one of another cleanup runs and none of these serves. Not
// known is a start, with a second copy said, for the copy left stopped may be the one the requests go to. And once
// the loop is left there is no way back to a wait, and none out but through the start: a copy of another cleanup is
// stopped only there. A lock lost from then on changes nothing, as a run that takes it waits for the flock.
//
// The app's lock taken here is a file that names its taker, where a run's is a directory: cleared by hand and
// taken by another meanwhile, it is not this script's to remove, and rm removes no directory, however close the
// two come. The admission lock taken here is guardHolder's.
//
// What needs a person goes to the server's log too, since boks may be gone.
const bringBackRule = `say() { echo "boks: $1"; logger -t boks "$app: $1" 2>/dev/null; }
try() { i=1; until "$@"; do [ "$i" -lt 5 ] || return 1; i=$((i+1)); sleep 1; done; }
look="look at 'docker ps -a --filter label=boks.app=$app'"

removed() {
	why=$(docker rm -f -v "$new" 2>&1 >/dev/null) && forced=1 || forced=
	left=$(docker ps -a --filter "$exact" --format '{{.Names}}' 2>&1) || { [ -n "$forced" ]; return; }
	! printf '%s\n' "$left" | grep -qxF -e "$new"
}
if [ -n "$new" ]; then
	note=$(docker stop "$new" 2>&1 >/dev/null)
	try removed || { say "$new could not be removed ($note $why $left), so $* stay stopped and the app may be down: $look; 'docker rm -f $new', then 'docker start $*'" >&2; exit 1; }
	[ -z "$note$why" ] || echo "$note $why"
fi
[ $# -gt 0 ] || exit 0

took= n=0 since=0 holder= doubt= back= me="$token $$" ticket="` + guardHolder + `.$token.$$"
mine() {
	case $took in
	run) [ "$(readlink "$admit")" = "$token" ];;
	app) by=; read -r by < "$lock"; [ -f "$lock" ] && [ "${by:-$me}" = "$me" ];;
	server) [ "$(readlink "$admit")" = "$ticket" ];;
	*) return 1;;
	esac
} 2>/dev/null
take() {
	took=run; ! mine || return 0
	took=app; ! (set -C; : > "$lock") 2>/dev/null || { { echo "$me" > "$lock"; :; } 2>/dev/null; return 0; }
	took=server; [ "$n" -lt "$wait" ] || ! ln -sn "$ticket" "$admit" 2>/dev/null || return 0
	took=; return 1
}
over() {
	now=$(readlink "$admit"); [ "$now" = "$holder" ] || { holder=$now; since=$n; }
	[ "$n" -ge "$wait" ] || return 1
	case $holder in "` + guardHolder + `".*) s=0;; *.*.*) s=${holder##*.};; *) s=0;; esac
	case $s in ''|*[!0-9]*) s=0;; esac
	last=; [ "$n" -lt $((wait+turn)) ] || last=1
	case $holder in
	"$app".*) [ -n "$last" ] || return 1; [ "$since" -ge "$wait" ] || since=$wait;;
	?*) [ -z "$last" ] || return 0;;
	*) [ -n "$last" ]; return;;
	esac
	[ $((n-since)) -ge $((s+each)) ]
}
giveBack() { mine || return 0; case $took in app) rm -f "$lock";; server) rm -f "$admit";; esac; took=; }
trap 'giveBack 2>/dev/null' EXIT
alone() { command exec 9>>"$starts" || return 0; flock -n 9; [ $? -ne 1 ]; } 2>/dev/null

running() { up=$(docker ps --filter "label=boks.app=$app" --format '{{.Names}}'); }
dialled() { dials=$(docker exec "$proxy" wget -q -T 5 -O - "$config") && [ -n "$dials" ]; }
serves() {
	[ -z "$mute" ] || return 2
	if [ -e "$routes" ]; then
		[ -n "$dials" ] || try dialled || { mute=1; doubt="${doubt}the proxy did not say where it sends requests; "; return 2; }
		case "$(printf %s "$dials" | tr -d '[:space:]')" in *"\"dial\":\"$1:"*) return 0;; esac
		return 1
	fi
	[ -e "$serving" ] || return 1
	by=; read -r _ by 2>/dev/null < "$serving"
	[ -n "$by" ] || { mute=1; doubt="${doubt}$serving does not say which copy serves; "; return 2; }
	[ "$by" = "$1" ]
}
while :; do
	doubt= bare= swap=
	until take; do
		! over || { bare=1; break; }
		n=$((n+1)); sleep 1
	done
	alone && { [ -z "$bare" ] || [ "$(readlink "$admit")" = "$holder" ]; } || { giveBack; exec 9>&-; n=$((n+1)); sleep 1; continue; }
	[ "$took" != server ] || doubt="$lock was not given back in $n s; "
	[ -z "$bare" ] || doubt="neither $lock nor $admit was given back in $n s; "
	dials= mute=
	try running || { up=; doubt="${doubt}docker did not say what runs; "; }
	for c in $up; do
		case "$known" in *" $c "*) continue;; esac
		if serves "$c"; then echo "` + otherServes + `$c"; exit 0; fi
		if grep -qxF -e "$c" "$starts" 2>/dev/null; then swap="$swap $c"; continue; fi
		doubt="$doubt$c of another run may run beside; "
	done
	if [ -n "$swap" ]; then
		ours=no
		for c; do
			serves "$c"
			case $? in 0) ours=yes; break;; 2) ours=unknown;; esac
		done
		case $ours in
		no) say "$swap, started again by another cleanup, runs, so $* stay stopped: $look"; exit 0;;
		unknown) doubt="$doubt$swap, started again by another cleanup, may run beside; "; swap=;;
		esac
	fi
	[ -z "$bare" ] || break
	! mine || break
	exec 9>&-
	n=$((n+1))
done
for c in $swap; do
	try docker stop "$c" >/dev/null 2>&1 || doubt="$doubt$c, started again by another cleanup, could not be stopped; "
done
{ printf '%s\n' "$@" > "$starts"; } 2>/dev/null

start() { why=$(docker start "$1" 2>&1 >/dev/null); }
down=
[ -z "$guard" ] || logger -t boks "$app: the boks deploying ${guard##*/boks.guard.} is gone; starting $* again; 'boks unlock' before the next deploy"
for c; do if try start "$c"; then back=1; else down="$down $c ($why)"; fi; done
[ -n "$back" ] || for c in $swap; do ! try start "$c" || { echo "$c" >> "$starts"; } 2>/dev/null; done
[ -z "$down" ] || say "not started:$down; the app may be down: $look, then 'docker start $*'"
[ -z "$doubt" ] || say "${doubt}so $* were started: $look, and see that one copy runs; 'docker stop' one too many, 'docker start $*' if none does; 'boks unlock' if no deploy is running"
exit 0`

// nameOwner says whether a container is named exactly name and which app labelled it. The name
// filter is a regular expression and tags keep their dots, so it is quoted, and only the line naming
// exactly name is read.
func nameOwner(ctx context.Context, r remote.Runner, name string) (owner string, there bool, err error) {
	out, err := r.Run(ctx, "docker", "ps", "-a", "--filter", "name=^"+regexp.QuoteMeta(name)+"$", "--format", "{{.Names}}\t{{.Label \"boks.app\"}}")
	if err != nil {
		return "", false, err
	}
	for _, line := range strings.Split(out, "\n") {
		if n, o, _ := strings.Cut(strings.TrimSpace(line), "\t"); n == name {
			return strings.TrimSpace(o), true, nil
		}
	}
	return "", false, nil
}

// declaresNoHealthcheck reports whether the image is known to declare no HEALTHCHECK (none at all,
// or `HEALTHCHECK NONE`). An image that cannot be inspected — a rollback to a release whose image
// is no longer on the server, which `docker run` will fetch — is not known to lack one; the running
// container is asked instead.
func declaresNoHealthcheck(ctx context.Context, r remote.Runner, ref string) bool {
	out, err := r.Run(ctx, "docker", "image", "inspect", "--format",
		"{{if .Config.Healthcheck}}{{json .Config.Healthcheck.Test}}{{end}}", ref)
	if err != nil {
		return false
	}
	out = strings.TrimSpace(out)
	return out == "" || out == "null" || out == "[]" || out == `["NONE"]`
}

func noHealthcheck(cfg *config.Config) error {
	return fmt.Errorf("%s has no HEALTHCHECK: an app without routes is judged by its own "+
		"health check, so add a healthcheck block to boks.yml (or a HEALTHCHECK to the image), or publish a port", cfg.Image)
}

// running lists the containers of this app that are up right now.
func running(ctx context.Context, r remote.Runner, app string) ([]string, error) {
	out, err := r.Run(ctx, "docker", "ps", "--filter", "label=boks.app="+app, "--format", "{{.Names}}")
	if err != nil {
		return nil, err
	}
	var live []string
	for _, line := range strings.Split(out, "\n") {
		if name := strings.TrimSpace(line); name != "" {
			live = append(live, name)
		}
	}
	return live, nil
}

// stopAll stops the running copies before a new one starts, and returns the ones it touched. The
// stop is the guarantee that two copies never run at once, not cleanup: a copy that did not stop,
// or did not confirm it stopped, keeps the new one from starting. `docker stop` returns once the
// container is down, and its state says so; an answer other than "not running" is not taken as one.
// The copy that failed is among those returned: `docker start` of a container that is still running
// is a no-op, so it is safe to bring back with the rest. One that is gone is as stopped as can be, and there
// is nothing of it to bring back: a cleanup that outlived its run removes the copy that run started, and
// this one found it still stopping (bringBackRule).
func stopAll(ctx context.Context, r remote.Runner, log io.Writer, live []string) ([]string, error) {
	var stopped []string
	for _, c := range live {
		fmt.Fprintf(log, "stop %s\n", c)
		stopped = append(stopped, c)
		if err := stopCopy(ctx, r, c); err != nil {
			return stopped, fmt.Errorf("could not stop %s, so the new version was not started: %w", c, err)
		}
		if up, err := isRunning(ctx, r, c); noContainer(err) {
			fmt.Fprintf(log, "%s is gone: another run removed it\n", c)
			stopped = stopped[:len(stopped)-1]
		} else if err != nil || up {
			return stopped, fmt.Errorf("%s was not confirmed stopped (%v), so the new version was not started", c, stateOf(up, err))
		}
	}
	return stopped, nil
}

// stopCopy stops container c; one that is gone is stopped. A failed call does not say the stop failed: the
// connection can drop after docker took it, and the container goes on shutting down. Brought back then, it
// would get a `docker start` that does nothing while it still runs, and die right after; removed by force, it
// would be killed in the middle of its last work. Asked again, `docker stop` waits for that shutdown to end —
// and if it says so, the stop happened after all.
func stopCopy(ctx context.Context, r remote.Runner, c string) error {
	_, err := r.Run(ctx, "docker", "stop", c)
	if err == nil || noContainer(err) {
		return nil
	}
	if _, again := r.Run(ctx, "docker", "stop", c); again == nil || noContainer(again) {
		return nil
	}
	return err
}

// noContainer says whether err is docker's answer that there is no such container.
func noContainer(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "No such container") || strings.Contains(err.Error(), "No such object"))
}

// isRunning asks docker whether container c is running; an answer other than true or false is an error.
func isRunning(ctx context.Context, r remote.Runner, c string) (bool, error) {
	out, err := r.Run(ctx, "docker", "container", "inspect", "--format", "{{.State.Running}}", c)
	if err != nil {
		return false, err
	}
	switch strings.TrimSpace(out) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, fmt.Errorf("unexpected state %q", out)
}

func stateOf(up bool, err error) string {
	if err != nil {
		return err.Error()
	}
	if up {
		return "still running"
	}
	return "not running"
}

// notRunning is an error naming those of the restarted containers that are not up.
func notRunning(ctx context.Context, r remote.Runner, stopped []string) error {
	var down []string
	for _, c := range stopped {
		if up, err := isRunning(ctx, r, c); err != nil || !up {
			down = append(down, c)
		}
	}
	if len(down) > 0 {
		return fmt.Errorf("%v did not come back up: check them with `docker ps -a` and `docker start` them", down)
	}
	return nil
}

// healthFormat asks for the health of a container and says `none` when the image declares no
// HEALTHCHECK — the two cases have to be told apart, because without a route health is the only
// evidence that a deploy worked.
const healthFormat = "{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}"

// crashLoops is how many restarts of a new copy end the wait for it. Docker restarts a copy that exits
// after 0.1s, then twice as long each time, so the fifth comes 3s of pauses after the first exit; fewer
// are left to an app that exits until what it needs is up.
const crashLoops = 5

// crashLoop is an error once docker has restarted the new copy crashLoops times: it will not come up,
// and a stop-first app is down while it is waited for (boks#40). No answer says nothing, and the wait
// goes on to its own bound.
func crashLoop(ctx context.Context, r remote.Runner, name string) error {
	out, err := r.Run(ctx, "docker", "container", "inspect", "--format", "{{.RestartCount}}", name)
	if err != nil {
		return nil
	}
	if n, err := strconv.Atoi(strings.TrimSpace(out)); err == nil && n >= crashLoops {
		return fmt.Errorf("%s keeps crashing: docker has restarted it %d times since it started", name, n)
	}
	return nil
}

func waitHealthy(ctx context.Context, r remote.Runner, log io.Writer, cfg *config.Config, name string, poll time.Duration) error {
	if poll <= 0 {
		poll = time.Second
	}
	timeout, err := time.ParseDuration(cfg.DeployTimeout)
	if err != nil {
		return err
	}
	fmt.Fprintf(log, "waiting for %s to report healthy\n", name)
	deadline := time.Now().Add(timeout)
	for {
		state, err := r.Run(ctx, "docker", "inspect", "--format", healthFormat, name)
		if err != nil {
			return err
		}
		switch state {
		case "healthy":
			return nil
		case "none":
			return noHealthcheck(cfg)
		case "unhealthy":
			return fmt.Errorf("%s reported unhealthy", name)
		}
		if err := crashLoop(ctx, r, name); err != nil {
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s did not become healthy within %s (last state %q)", name, cfg.DeployTimeout, state)
		}
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-time.After(poll):
		}
	}
}

// checkLegacyVolumes refuses a deploy that would start the app on a fresh, empty volume because
// its data may still sit under the previous naming scheme. Ownership is read from the containers,
// not from the name: the old name is the ambiguous one (`a-b` with volume `c` and `a` with volume
// `b-c` both called it `a-b-c`). Mounted by a container of this app, it is this app's data;
// mounted only by another app's, it is theirs; mounted by none — the volume was dropped from the
// config once and its container retired — nobody can tell, so the operator decides. Copying is
// the operator's call, not something boks should do behind their back, so this says what to run
// instead — stopping the app first, or the copy would miss whatever it writes until the deploy
// retires it.
func checkLegacyVolumes(ctx context.Context, r remote.Runner, cfg *config.Config) error {
	for _, v := range cfg.Volumes {
		name, _, _ := strings.Cut(v, ":")
		if err := checkLegacyVolume(ctx, r, cfg.App, cfg.App+"-"+name, volumeName(cfg.App, name)); err != nil {
			return err
		}
	}
	return nil
}

func checkLegacyVolume(ctx context.Context, r remote.Runner, app, legacy, current string) error {
	// The data has been moved, or the new volume was made on purpose.
	if moved, err := volumeExists(ctx, r, current); err != nil || moved {
		return err
	}
	if left, err := volumeExists(ctx, r, legacy); err != nil || !left {
		return err
	}
	out, err := r.Run(ctx, "docker", "ps", "-a", "--filter", "volume="+legacy,
		"--format", "{{.Names}}\t{{.Label \"boks.app\"}}")
	if err != nil {
		return fmt.Errorf("checking which containers use %s: %w", legacy, err)
	}
	// A container without the label is nobody's app — a `docker run -v` left behind by hand — and
	// says nothing about whose data this is.
	var mine, theirs []string
	for _, line := range strings.Fields(strings.ReplaceAll(out, "\t", "|")) {
		switch c, owner, _ := strings.Cut(line, "|"); owner {
		case app:
			mine = append(mine, c)
		case "":
		default:
			theirs = append(theirs, c)
		}
	}
	move := fmt.Sprintf("  docker volume create %s\n"+
		"  docker run --rm -v %s:/from -v %s:/to alpine sh -c 'cp -a /from/. /to/'", current, legacy, current)
	switch {
	case len(mine) > 0:
		return fmt.Errorf("volume %s holds this app's data under the old naming scheme (mounted by %s) and %s does not exist yet; "+
			"deploying now would start on an empty volume. Stop the app, move the data, then deploy again "+
			"(the app is down from the stop until that deploy finishes):\n  docker stop %s\n%s",
			legacy, strings.Join(mine, ", "), current, strings.Join(mine, " "), move)
	case len(theirs) > 0:
		return nil // another app's data under a name that happens to read like this app's
	default:
		return fmt.Errorf("volume %s exists under the old naming scheme, no container of a boks app uses it, and %s does not exist yet; "+
			"whose data it holds cannot be told, so deploying now could start on an empty volume. "+
			"If it is this app's, move it, then deploy again:\n%s\n"+
			"If it is not, create the new volume empty, then deploy again:\n  docker volume create %s",
			legacy, current, move, current)
	}
}

// volumeName joins an app and one of its volumes. A dot rather than a dash because both halves may
// contain dashes: `a-b` with volume `c` and `a` with volume `b-c` used to share one volume. The dot is
// not allowed in either half, so the join is unambiguous.
func volumeName(app, vol string) string { return app + "." + vol }

func volumeExists(ctx context.Context, r remote.Runner, name string) (bool, error) {
	// The filter is a regular expression, so the dot of the current scheme has to be escaped: bare
	// it would match any character and report a volume that is not there.
	out, err := r.Run(ctx, "docker", "volume", "ls", "--quiet", "--filter",
		"name=^"+regexp.QuoteMeta(name)+"$")
	if err != nil {
		return false, fmt.Errorf("checking for volume %s: %w", name, err)
	}
	return strings.TrimSpace(out) != "", nil
}

// beginOperation opens the journal entry and, on the way, says whether the previous one was ever
// closed. A deploy cut between switching routes and recording the release leaves no trace in
// docker — the journal is the only place that knows.
func beginOperation(ctx context.Context, r remote.Runner, log io.Writer, cfg *config.Config, action, to string, now time.Time) (operation, error) {
	// The open entry is closed as abandoned once reported: otherwise every later deploy, however
	// successful, would report the same interruption again.
	if open, err := release.Unfinished(ctx, r, cfg.App); err == nil && open != nil {
		fmt.Fprintf(log, "warning: %s of %s started %s and never finished; this run replaces it\n",
			open.Action, cfg.App, open.StartedAt.Format(time.RFC3339))
		finish(ctx, r, log, cfg.App, open.Op, "abandoned", now)
	}
	from, err := release.Current(ctx, r, cfg.App)
	if err != nil {
		return operation{}, err
	}
	id, err := release.Begin(ctx, r, cfg.App, action, from, to, now)
	return operation{id: id, from: from}, err
}

// operation is an open journal entry, and the release that was serving when it began.
type operation struct{ id, from string }

func finish(ctx context.Context, r remote.Runner, log io.Writer, app, op, result string, now time.Time) {
	if op == "" {
		return
	}
	if err := release.Finish(context.WithoutCancel(ctx), r, app, op, result, now); err != nil {
		fmt.Fprintf(log, "warning: could not close the journal entry: %v\n", err)
	}
}

// record writes what this release actually is, points `current` at it and closes the operation.
// The order is deliberate: the snapshot exists before anything claims to be current, and the
// journal closes last, so an interruption always leaves more evidence rather than less. Any of the
// three failing is an error, because the caller retires the previous containers only after it.
func record(ctx context.Context, r remote.Runner, log io.Writer, cfg *config.Config, name, tag, digest string, op operation, env []byte,
	files []release.File, now time.Time) error {
	snapshot := release.Snapshot{
		ID: name, App: cfg.App, Image: cfg.Image, Tag: tag, Digest: digest,
		Ports: cfg.Ports, Volumes: cfg.Volumes, TLS: &cfg.TLS, Networks: cfg.Networks(), Uses: cfg.Uses,
		EnvPath: envFile(cfg.App, name, env), Memory: cfg.Memory, MemoryReservation: cfg.MemoryReservation, CPUs: cfg.CPUs, PidsLimit: cfg.PidsLimit, Replace: cfg.ReplaceMode(),
		Healthcheck: cfg.Healthcheck, Files: files, Command: cfg.Command, StopSignal: cfg.StopSignal, StopTimeout: cfg.StopTimeout,
		Previous: op.from, CreatedAt: now,
	}
	if cfg.Cert != nil {
		snapshot.CertDomains = cfg.Cert.Domains
	}
	snapshot.Schedules = cfg.Schedules
	snapshot.Listen = cfg.Listen
	if r := cfg.Registry; r != nil {
		snapshot.Registry = &release.Registry{Host: r.Host, User: r.User}
	}
	// The commands exist before the snapshot names them, as everything a snapshot refers to does.
	if err := writeJobs(ctx, r, cfg.App, name, cfg.Schedules); err != nil {
		return err
	}
	if err := release.Save(ctx, r, snapshot); err != nil {
		return err
	}
	return serving(ctx, r, cfg.App, name, name, op.id, now)
}

// pruneReleases applies keep to the recorded releases once current is id, serving from container, then sweeps what deploys
// that were never recorded left. A failure costs disk, not the operation.
func pruneReleases(ctx context.Context, r remote.Runner, log io.Writer, cfg *config.Config, id, container string) {
	if err := release.Prune(ctx, r, cfg.App, id, cfg.Keep); err != nil {
		fmt.Fprintf(log, "warning: could not prune old releases: %v\n", err)
	}
	gone, err := release.Sweep(ctx, r, cfg.App, id, container)
	if err != nil {
		fmt.Fprintf(log, "warning: could not remove the files of deploys that failed: %v\n", err)
	}
	for _, id := range gone {
		fmt.Fprintf(log, "prune the files of %s, which was never recorded\n", id)
	}
}

// serving points `current` at release id and closes the operation that put it there, in that order,
// so an interruption between the two leaves the release named and the operation visibly open.
func serving(ctx context.Context, r remote.Runner, app, id, container, op string, now time.Time) error {
	if err := release.SetCurrent(ctx, r, app, id); err != nil {
		return fmt.Errorf("mark %s as current: %w", id, err)
	}
	// What a scheduled job reads to find the copy to run in: the release and its container together.
	if err := release.SetServing(ctx, r, app, id, container); err != nil {
		return fmt.Errorf("record the serving copy %s: %w", container, err)
	}
	if err := release.Finish(context.WithoutCancel(ctx), r, app, op, "ok", now); err != nil {
		return fmt.Errorf("close the journal entry: %w", err)
	}
	return nil
}

// envFile is the environment file a release is started with, or "" when it has no environment and
// so no file is written: the snapshot must not name a file that never existed.
func envFile(app, name string, env []byte) string {
	if len(env) == 0 {
		return ""
	}
	return release.EnvPath(app, name)
}

// lock takes the app's lock, a directory. A file in its place is the cleanup of a cut run starting the old
// copy again (bringBackRule), which is waited for: it holds the lock for moments, half a minute at most. One
// gone by the time it is asked about is free, and is tried for again.
//
// mine tells this directory from one made after it at the same path, "" when the server does not say. A person's
// `boks unlock` may clear the lock of a live run, and the lock there from then on is another run's (boks#255).
// It is asked of the directory, and nothing is written into it: an earlier boks clears it with rmdir.
func lock(ctx context.Context, r remote.Runner, log io.Writer, app string) (mine string, err error) {
	waited, free := 0, 0
	for {
		_, err := r.Run(ctx, "mkdir", lockPath(app))
		if err == nil {
			id, _ := r.Run(context.WithoutCancel(ctx), "stat", "-c", lockID, lockPath(app))
			return strings.TrimSpace(id), nil
		}
		p := lockPath(app)
		out, asked := r.Run(ctx, "sh", "-c", "if [ -f "+p+" ]; then echo cleanup; elif [ -e "+p+" ]; then echo held; else echo free; fi")
		if ctx.Err() != nil {
			return "", fmt.Errorf("the deploy lock of %s was not taken: %w", app, context.Cause(ctx))
		}
		switch holder := strings.TrimSpace(out); {
		case asked == nil && holder == "cleanup" && waited < cleanupTries:
			if waited++; waited == 1 {
				fmt.Fprintf(log, "waiting for the cleanup of an earlier run of %s to end\n", app)
			}
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
		case asked == nil && holder == "free":
			// Given back between the two calls; or never held, and it is the server that refuses the lock.
			if free++; free == 5 {
				return "", fmt.Errorf("could not take the deploy lock %s: %w", p, err)
			}
		default:
			return "", inProgress(app)
		}
	}
}

// lockID is what stat says of a lock's directory: its inode, and the time it was made, as an inode is used again.
const lockID = "%i %w"

// isLock is the shell's test that the app's lock is still the one lock returned as mine.
func isLock(app, mine string) string {
	return "[ \"$(stat -c " + remote.Quote(lockID) + " " + lockPath(app) + " 2>/dev/null)\" = " + remote.Quote(mine) + " ]"
}

// cleanupTries is how many times, a second apart, lock waits for a cleanup.
const cleanupTries = 60

func inProgress(app string) error {
	return fmt.Errorf("another deploy of %s seems to be in progress (run `boks unlock` to clear %s)", app, lockPath(app))
}

// idle refuses while another run holds the app's lock, before anything is pulled, and says what serves now and
// which containers the app has. Those are listed before the lock is looked at: a copy started since is then
// either not among them or under a lock that is seen.
func idle(ctx context.Context, r remote.Runner, app string) (seen string, copies []string, err error) {
	cs, err := containers(ctx, r, app)
	if err != nil {
		return "", nil, err
	}
	out, err := r.Run(ctx, "sh", "-c", "[ ! -d "+lockPath(app)+" ] || echo held")
	if err != nil {
		return "", nil, fmt.Errorf("looking for another deploy of %s: %w", app, err)
	}
	if strings.TrimSpace(out) == "held" {
		return "", nil, inProgress(app)
	}
	seen, err = servingNow(ctx, r, app)
	return seen, names(cs), err
}

// servingNow is the record of the release and the copy that serve, "" when there is none.
func servingNow(ctx context.Context, r remote.Runner, app string) (string, error) {
	q := remote.Quote(release.ServingPath(app))
	out, err := r.Run(ctx, "sh", "-c", "if [ -e "+q+" ]; then cat "+q+"; fi")
	if err != nil {
		return "", fmt.Errorf("reading what serves %s: %w", app, err)
	}
	return strings.TrimSpace(out), nil
}

// unlock ends a run's hold on the app; mine is what lock returned. The run has already given the admission lock back.
func unlock(ctx context.Context, r remote.Runner, log io.Writer, app, mine string) {
	p := lockPath(app)
	args := []string{"rmdir", p}
	if mine != "" {
		args = []string{"sh", "-c", "if " + isLock(app, mine) + "; then rmdir " + p + "; else echo lost; fi"}
	}
	if out, err := r.Run(ctx, args...); err != nil {
		fmt.Fprintf(log, "warning: could not release %s: %v\n", p, err)
	} else if strings.TrimSpace(out) == "lost" {
		fmt.Fprintf(log, "warning: %s was cleared while this run held it; what is there now is not this run's, and stays\n", p)
	}
}

// Unlock clears the app's deploy lock, and the server's admission lock when this app holds it — a
// deploy that died while admitting its container leaves both behind — or a run outside any deploy
// (proxyHolder) does. Admission held by another app is left alone.
func Unlock(ctx context.Context, r remote.Runner, app string) error {
	return unlockHeld(ctx, r, app, app, guardHolder+"."+app, proxyHolder)
}

// UnlockOwn is Unlock for automation: the admission lock goes only when this app holds it. No deploy
// takes it as proxyHolder, so one held so is someone's work on the server, and a CI job clearing up
// after its own deploy has not checked that the work is over (boks#90).
func UnlockOwn(ctx context.Context, r remote.Runner, app string) error {
	return unlockHeld(ctx, r, app, app, guardHolder+"."+app)
}

func unlockHeld(ctx context.Context, r remote.Runner, app string, holders ...string) error {
	freed, admErr := unlockAdmission(ctx, r, holders...)
	if admErr != nil {
		admErr = fmt.Errorf("could not check the admission lock %s: %w", admitLock, admErr)
	}
	_, err := r.Run(ctx, "rmdir", lockPath(app))
	// A cleanup's lock is a file (lock). No app lock at all is fine when the admission lock was what was
	// stale — but only an answer from the server says the app lock is absent; a failed connection does not.
	if err != nil {
		p := lockPath(app)
		out, e := r.Run(ctx, "sh", "-c", "if [ -f "+p+" ]; then rm -f "+p+" && echo cleared; elif [ -e "+p+" ]; then echo present; else echo absent; fi")
		if was := strings.TrimSpace(out); e == nil && (was == "cleared" || was == "absent" && freed && admErr == nil) {
			err = nil
		}
	}
	return errors.Join(err, admErr)
}

// missing reports an image that is not on the server. A rollback runs an image the server is meant
// to have kept; one that was pruned is fetched before anything is stopped, rather than by `docker
// run` while a stop-first app is down — or not at all, with the app already down, if the registry is.
//
// Only docker's own "No such image" counts: an inspect that failed for another reason (a dropped
// connection, a daemon hiccup) says nothing about the image, and pulling then would fail a rollback
// during a registry outage — the usual time for one — whose image is on the server all along.
func missing(ctx context.Context, r remote.Runner, ref string) bool {
	state, err := imageState(ctx, r, ref)
	return err == nil && state == "absent"
}

// pinned puts l's image on the server, if it is not there, and answers with a name for it that means the same
// image for good: whatever the operation does with its image, it does by this name, and l.ref is not read
// again. Another run may move the tag at any moment, for a pull is made without the app's lock (boks#243).
// With an error it names the image all the same if that is on the server by now, and "" if not.
func pinned(ctx context.Context, r remote.Runner, log io.Writer, l launch, login *Login) (string, error) {
	if l.pull || missing(ctx, r, l.ref) {
		return pull(ctx, r, log, l.ref, login)
	}
	if digestOf(l.ref) != "" {
		return l.ref, nil
	}
	// A release recorded without a digest, whose image is here: only its id says which one the tag means now.
	id, err := r.Run(ctx, "docker", "image", "inspect", "--format", "{{.Id}}", l.ref)
	if err == nil && !strings.HasPrefix(id, "sha256:") {
		err = fmt.Errorf("unexpected answer %q", id)
	}
	if err != nil {
		return "", fmt.Errorf("could not tell which image %s is on this server: %w\nnothing of the app was changed", l.ref, err)
	}
	return id, nil
}

// imageState is docker's answer about an image on the server: present, absent, or anything else when
// it did not say.
func imageState(ctx context.Context, r remote.Runner, ref string) (string, error) {
	q := remote.Quote(ref)
	out, err := r.Run(ctx, "sh", "-c", "out=$(docker image inspect --format '{{.Id}}' "+q+" 2>&1) && echo present || "+
		"case \"$out\" in *'No such image'*) echo absent;; *) echo unknown;; esac")
	return strings.TrimSpace(out), err
}

// pull is the one place an app's image is fetched, for a deploy and for a rollback alike. An image on
// the private registry goes through the login; any other — a public image, or a release recorded
// before the image moved — is pulled as it always was.
//
// A pull that failed on the network (registryDown) is tried again, pullTries in all, pullPause
// apart: Depot's layer store drops out from Russia for a minute or two at a time (todo#437). A refusal
// of the token, an image that is not there, and any other error refuse at once.
//
// It answers with ref by the digest docker says it pulled, said by the pull itself: the tag asked for
// afterwards may be another run's by then. With an error it answers so too, if the image came all the same.
func pull(ctx context.Context, r remote.Runner, log io.Writer, ref string, login *Login) (string, error) {
	image := ""
	for try := 1; ; try++ {
		got, err := pullOnce(ctx, r, log, ref, login)
		if got != "" {
			image = got
		}
		if err == nil || !registryDown(err) {
			return image, err
		}
		if try == pullTries {
			return image, fmt.Errorf("%w\nthe pull failed on the network %d times, %s apart: the registry, this server's link to it, or boks's ssh to this server", err, pullTries, pullPause)
		}
		// The error may come over several lines (the login's ends in what was not changed): one line
		// in the log says it, and the retry after it.
		fmt.Fprintf(log, "pull %s failed on the network (%s); trying again in %s (%d of %d)\n", ref,
			strings.ReplaceAll(err.Error(), "\n", "; "), pullPause, try+1, pullTries)
		select {
		case <-ctx.Done():
			return image, fmt.Errorf("%w; stopped waiting to try again: %w", err, context.Cause(ctx))
		case <-time.After(pullPause):
		}
	}
}

// pullTries and pullPause are how often and how far apart a pull that failed on the network is made:
// three tries over four minutes outlast the outages seen (todo#437).
var (
	pullTries = 3
	pullPause = 2 * time.Minute
)

// pullOnce pulls ref and, when that is a tag, gives the image a name of its own (release.PinTag). The registry
// is asked a second time only when the image is not on the server by the digest the pull said: one that limits
// its pulls may refuse the second after it served the first.
func pullOnce(ctx context.Context, r remote.Runner, log io.Writer, ref string, login *Login) (string, error) {
	image, err := fetch(ctx, r, log, ref, login)
	if err != nil || image == ref {
		return image, err
	}
	if release.PinImage(ctx, r, image) == nil {
		return image, nil
	}
	_, err = fetch(ctx, r, log, image, login)
	return image, err
}

// fetch is one docker pull of ref, and answers as pull does.
func fetch(ctx context.Context, r remote.Runner, log io.Writer, ref string, login *Login) (string, error) {
	// Nothing of the app has changed yet, and a pull told to stop, or whose connection ends, logs itself
	// out (loginPull).
	ctx = remote.Cuttable(ctx)
	if login != nil && login.Logs(ref) {
		if login.missing != nil {
			return "", fmt.Errorf("%s is not on this server and has to be pulled: %w\nnothing was changed on this server", ref, login.missing)
		}
		fmt.Fprintf(log, "pull %s (logged in to %s for the pull)\n", ref, login.Host)
		return pullWithLogin(ctx, r, login, ref)
	}
	fmt.Fprintf(log, "pull %s\n", ref)
	out, err := r.Run(ctx, "docker", "pull", ref)
	if err != nil {
		return "", err
	}
	return pulled(ref, out)
}

var pulledDigest = regexp.MustCompile(`(?m)^Digest: (sha256:\S+)`)

// pulled is ref by the digest in what docker said of its pull, and ref with an error if it said none.
func pulled(ref, said string) (string, error) {
	if digestOf(ref) != "" {
		return ref, nil
	}
	d := pulledDigest.FindStringSubmatch(said)
	if d == nil {
		return ref, fmt.Errorf("docker did not say the digest of the %s it pulled, so what it means now cannot be told from what it will mean later: %q\nnothing of the app was changed", ref, said)
	}
	return ref + "@" + d[1], nil
}

// digestOf is the digest image is named by, "" for one named by a tag or an id.
func digestOf(image string) string {
	_, digest, _ := strings.Cut(image, "@")
	return digest
}

// registryDown reports a pull that failed on the network, in docker's words, and was not refused: the
// token turned down, the image not there and a registry name that does not resolve (no such host: a
// typo, nothing to wait for) are answers, and trying again changes none. A reset or cut connection may
// be boks's own ssh to the server rather than the registry; trying that again is as safe, so the words
// do not tell them apart and the refusal names each. The list is wide on purpose (boks#153): a try
// more is bounded and harmless, a failure not caught is a deploy started again by hand.
func registryDown(err error) bool {
	if refusedToken(err) {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, s := range []string{"manifest unknown", "not found", "no such host"} {
		if strings.Contains(msg, s) {
			return false
		}
	}
	for _, s := range []string{"tls handshake timeout", "i/o timeout", "connection reset by peer",
		"timeout awaiting response headers", "request canceled while waiting for connection", "client.timeout exceeded",
		"connection timed out", "connection refused", "no route to host", "network is unreachable", "server misbehaving",
		"context deadline exceeded",
		// A pull is the same pull made again: a cut ssh to the server and a passing failure of DNS (unlike
		// no such host) are tried again too (boks#153, infra-pm).
		"broken pipe", "temporary failure in name resolution", "closed by remote host"} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return networkWord.MatchString(msg)
}

// networkWord is a bare EOF — a connection that closed — as a word of its own, not inside a digest or
// another word, and a gateway's 502, 503 or 504 with the reason HTTP gives it ("502 Bad Gateway"):
// a number alone may be the user's — an image tagged 503 is in the error, and in the manifest URL
// docker names (boks#156).
var networkWord = regexp.MustCompile(`(^|[^0-9a-z])eof($|[^0-9a-z])|50[234] (bad gateway|service unavailable|gateway time-?out)`)

// container is a previously deployed container of this app: its name, and the two labels that say
// how it must be replaced.
type container struct {
	name string
	// routeless is a copy whose `boks.ports` label records an empty list — one started on the
	// routeless path. A copy without the label (started by an older boks) may have been one, and is
	// not taken for one.
	routeless bool
	// replace is the mode its release asks for, from its `boks.replace` label; empty on a copy
	// started before the label existed.
	replace string
	// state is docker's word for it: running, restarting, exited.
	state string
}

// up is a copy that runs now; one docker keeps restarting is not.
func (c container) up() bool { return c.state == "" || c.state == "running" }

// asksStopFirst reports whether this copy must not run beside the one replacing it. A copy without
// the label was started by a boks that had no stop-first for routed apps, so its shape is what
// decided: one started without routes was stopped first, one with them overlapped.
func (c container) asksStopFirst() bool {
	if c.replace != "" {
		return c.replace == config.ReplaceStopFirst
	}
	return c.routeless
}

// allRouteless reports whether every copy was started without routes; one started by an older boks,
// without the label, may have had them.
func allRouteless(cs []container) bool {
	for _, c := range cs {
		if !c.routeless {
			return false
		}
	}
	return true
}

func anyStopFirst(cs []container) bool {
	for _, c := range cs {
		if c.asksStopFirst() {
			return true
		}
	}
	return false
}

func containers(ctx context.Context, r remote.Runner, app string) ([]container, error) {
	out, err := r.Run(ctx, "docker", "ps", "-a", "--filter", "label=boks.app="+app,
		// `.Label "k"` looks a key up; `.Labels` is the flat comma-joined string and cannot be indexed.
		"--format", "{{.Names}}\t{{.Label \"boks.ports\"}}\t{{.Label \"boks.replace\"}}\t{{.State}}")
	if err != nil {
		return nil, err
	}
	var cs []container
	for _, line := range strings.Split(out, "\n") {
		name, rest, _ := strings.Cut(strings.TrimSpace(line), "\t")
		if name == "" {
			continue
		}
		label, rest, _ := strings.Cut(rest, "\t")
		replace, state, _ := strings.Cut(rest, "\t")
		var ports []config.Port
		routeless := json.Unmarshal([]byte(label), &ports) == nil && ports != nil && len(ports) == 0
		cs = append(cs, container{name: name, routeless: routeless, replace: strings.TrimSpace(replace), state: strings.TrimSpace(state)})
	}
	return cs, nil
}

func names(cs []container) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.name
	}
	return out
}

// portLabel stores the whole port spec. A later deploy reads only whether the list is empty — a copy
// without routes asks for stop-first when it predates the replace label — but the spec costs nothing
// and says on the container itself what it was started to serve.
func portLabel(ports []config.Port) string {
	// An app without routes has no ports at all, and `null` in the label would read as a missing
	// label rather than as an empty list — write the empty list.
	if len(ports) == 0 {
		return "[]"
	}
	b, err := json.Marshal(ports)
	if err != nil {
		return ""
	}
	return string(b)
}

func start(ctx context.Context, r remote.Runner, log io.Writer, cfg *config.Config, name, tag, image string, named bool, g *guard, env []byte, files []config.FileContent) error {
	envPath := envFile(cfg.App, name, env)
	if envPath != "" {
		if err := remote.Upload(ctx, r, env, envPath); err != nil {
			return err
		}
	}
	if err := uploadFiles(ctx, r, cfg.App, name, files); err != nil {
		return err
	}
	binds, err := mounts(ctx, r, cfg.App, name, fileRecords(files))
	if err != nil {
		return err
	}
	return run(ctx, r, log, cfg, name, tag, image, named, g, envPath, binds)
}

// fileRecords is what a release records of the files it mounts.
func fileRecords(files []config.FileContent) []release.File {
	var out []release.File
	for _, f := range files {
		out = append(out, release.File{Name: f.Name, Target: f.Target})
	}
	return out
}

// uploadFiles writes a release's files into a directory of its own, so a later deploy never
// changes what an earlier release reads. The directories keep the owner-only mode every boks write
// has, which keeps the files from other users of the server; the files themselves are readable by
// all, because the container reads them as whatever user its image runs as, and a bind-mounted
// file is checked against its own mode, not against the directories above it on the host.
func uploadFiles(ctx context.Context, r remote.Runner, app, id string, files []config.FileContent) error {
	if len(files) == 0 {
		return nil
	}
	chmod := []string{"chmod", "0644"}
	for _, f := range files {
		p := path.Join(release.FilesDir(app, id), f.Name)
		if err := remote.UploadAtomic(ctx, r, f.Body, p); err != nil {
			return err
		}
		chmod = append(chmod, p)
	}
	if _, err := r.Run(ctx, chmod...); err != nil {
		return fmt.Errorf("making the files of %s readable to the container: %w", id, err)
	}
	return nil
}

// mounts are the `docker run -v` arguments for a release's files. Docker takes a bind source only
// as an absolute path — a relative one reads as a volume name — and the release's directory lives
// under the SSH user's home, so it is resolved on the server.
func mounts(ctx context.Context, r remote.Runner, app, id string, files []release.File) ([]string, error) {
	if len(files) == 0 {
		return nil, nil
	}
	dir := release.FilesDir(app, id)
	abs, err := r.Run(ctx, "sh", "-c", "cd "+remote.Quote(dir)+" && pwd -P")
	if err != nil {
		return nil, fmt.Errorf("resolving %s on the server: %w", dir, err)
	}
	// The colon separates the parts of -v; a home directory with one in it cannot be written there.
	if !strings.HasPrefix(abs, "/") || strings.Contains(abs, ":") {
		return nil, fmt.Errorf("%s resolves to %q, which docker cannot mount", dir, abs)
	}
	var out []string
	for _, f := range files {
		out = append(out, abs+"/"+f.Name+":"+f.Target+":ro")
	}
	return out, nil
}

// run starts container name from image ref, labelled as version tag of the app cfg describes, and named
// with the app's aliases or not.
func run(ctx context.Context, r remote.Runner, log io.Writer, cfg *config.Config, name, tag, ref string, named bool, g *guard, envPath string, binds []string) error {
	fmt.Fprintf(log, "run %s\n", name)
	nets := cfg.Networks()
	if len(nets) == 1 {
		_, err := r.Run(ctx, g.start(runArgs(cfg, name, tag, ref, named, envPath, binds)...)...)
		return err
	}
	// `docker run` attaches one network; the others are joined before the container starts, or the
	// app would start unable to reach the apps it uses, and fail or retry on its own schedule.
	_, err := r.Run(ctx, append([]string{"docker", "create"}, runOptions(cfg, name, tag, ref, named, envPath, binds)...)...)
	if err == nil {
		if err = joinAll(ctx, r, name, nets[1:]); err == nil {
			_, err = r.Run(ctx, g.start("docker", "start", name)...)
		}
	}
	if err != nil {
		// No route reaches the copy yet, so it goes: left behind, it would be one more copy that
		// stop-first must not revive. A failed create may still have created it — the answer can be
		// lost after docker acted — and discard leaves alone a container under the name that another
		// app labelled.
		discard(context.WithoutCancel(ctx), r, log, cfg.App, name)
	}
	return err
}

func joinAll(ctx context.Context, r remote.Runner, name string, nets []config.Network) error {
	for _, n := range nets {
		if _, err := r.Run(ctx, "docker", "network", "connect", n.Name, name); err != nil {
			return fmt.Errorf("joining network %s: %w", n.Name, err)
		}
	}
	return nil
}

func runArgs(cfg *config.Config, name, tag, ref string, named bool, envPath string, binds []string) []string {
	return append([]string{"docker", "run", "-d"}, runOptions(cfg, name, tag, ref, named, envPath, binds)...)
}

// runOptions are what `docker run -d` and `docker create` take after the command: the options, the
// image, then the configured command, if any.
func runOptions(cfg *config.Config, name, tag, ref string, named bool, envPath string, binds []string) []string {
	// The alias is how whoever shares the network reaches the app, under a name that outlives this
	// container. Docker answers it with this copy at once, so beside another copy it starts without, and
	// takes the alias once healthy (takeName).
	n := cfg.Networks()[0]
	a := []string{"--name", name, "--network", n.Name}
	if named {
		for _, alias := range n.Aliases {
			a = append(a, "--network-alias", alias)
		}
	}
	// The log is capped here rather than by the daemon's defaults (B5): a server boks did not install
	// rotates nothing, and a chatty app fills its disk.
	a = append(a, "--log-driver", "json-file", "--log-opt", "max-size=10m", "--log-opt", "max-file=3")
	a = append(a, "--restart", "unless-stopped", "--label", "boks.app="+cfg.App, "--label", "boks.version="+tag,
		"--label", "boks.ports="+portLabel(cfg.Ports), "--label", "boks.replace="+cfg.ReplaceMode())
	if cfg.Memory != "" {
		a = append(a, "--memory", cfg.Memory)
	}
	if cfg.MemoryReservation != "" {
		a = append(a, "--memory-reservation", cfg.MemoryReservation)
	}
	if cfg.CPUs != "" {
		a = append(a, "--cpus", cfg.CPUs)
	}
	// Always said, -1 included: docker's daemon may have a default of its own (default-pids-limit),
	// and the config is what decides.
	a = append(a, "--pids-limit", strconv.Itoa(cfg.Pids()))
	if h := cfg.Healthcheck; h != nil {
		// The start period is the deploy's wait: docker calls a copy unhealthy after three failed checks
		// in a row — 15s at the default interval — and waitHealthy gives up on the first unhealthy, so
		// without it a copy that needs longer to come up than that would be refused well inside
		// deploy_timeout. Failures inside the period do not count; the first success still ends it.
		// Inside the period docker checks at its own start interval, 5s unless told, which would put the
		// first check past a deploy_timeout under 5s; it is the configured interval instead.
		a = append(a, "--health-cmd", h.Cmd, "--health-interval", h.Interval,
			"--health-start-period", cfg.DeployTimeout, "--health-start-interval", h.Interval)
	}
	if cfg.StopSignal != "" {
		a = append(a, "--stop-signal", cfg.StopSignal)
	}
	if s := cfg.StopSeconds(); s != "" {
		a = append(a, "--stop-timeout", s)
	}
	if envPath != "" {
		a = append(a, "--env-file", envPath)
	}
	for _, v := range cfg.Volumes {
		vol, path, _ := strings.Cut(v, ":")
		a = append(a, "-v", volumeName(cfg.App, vol)+":"+path)
	}
	for _, b := range binds {
		a = append(a, "-v", b)
	}
	// Only ever on the private address the config names (config.CheckListen): docker's DNAT goes
	// around the host's INPUT rules, so the address is the whole of the protection.
	for _, l := range cfg.Listen {
		a = append(a, "-p", l.Bind()+":"+strconv.Itoa(l.Port)+"/tcp")
	}
	// An image on the private registry is fetched by pull alone, logged in. Left to itself, docker
	// would fetch one that went missing without the login — refused, or worse, let through by a login
	// some earlier run left behind.
	if cfg.Registry.Logs(ref) {
		a = append(a, "--pull", "never")
	}
	// The command follows the image, as `docker run IMAGE [COMMAND] [ARG...]` takes it.
	return append(append(a, ref), cfg.Command...)
}

// covered reports whether any of the app's hosts is served by the configured certificate.
func covered(cfg *config.Config) bool {
	for _, p := range cfg.Ports {
		if cfg.Cert.Covers(p.Host) {
			return true
		}
	}
	return false
}

// routesTo are the app's routes dialling container target: each port's host to the port the
// container listens on — its own, from the config it was started with, so a port whose number
// changed between releases moves with the switch.
func routesTo(cfg *config.Config, target string) []proxy.Route {
	var routes []proxy.Route
	for _, p := range cfg.Ports {
		routes = append(routes, routeOf(p, fmt.Sprintf("%s:%d", target, p.Port), cfg.TLS, cfg.Cert))
	}
	return routes
}

// routeOf is the proxy's route for port p, dialled at dial: the one place a port becomes a route, for
// a deploy and for a migration alike. Hosts outside the certificate keep the proxy's automatic HTTPS,
// so one app can mix a wildcard with plain HTTP-01 domains.
func routeOf(p config.Port, dial string, tls bool, c *config.Cert) proxy.Route {
	rt := proxy.Route{Host: p.Host, Path: p.Path, StripPath: p.StripPath, PathRewrite: p.PathRewrite, Dial: dial, TLS: tls}
	if c.Covers(p.Host) {
		crt, key := cert.ServerPaths(c)
		rt.Cert = &proxy.CertFiles{Certificate: crt, Key: key}
	}
	if p.Headers != nil {
		rt.Headers = &proxy.Headers{Request: p.Headers.Request, Response: p.Headers.Response}
	}
	return rt
}

// defaultHealthPath is kamal-proxy's, so an app that relied on its default is checked the same way.
const defaultHealthPath = "/up"

// awaitReady waits until the new copy answers the health check of every port from inside the proxy —
// the network and the name its routes will dial. The ports are waited for in turn, each within its own
// deploy_timeout from when the one before it answered, as kamal-proxy waited for each route it
// deployed; a port that answered is not asked again. Nothing has moved while this runs, so a copy that
// never answers simply goes.
func awaitReady(ctx context.Context, r remote.Runner, log io.Writer, cfg *config.Config, name string, poll time.Duration) error {
	if poll <= 0 {
		poll = time.Second
	}
	timeout, err := time.ParseDuration(cfg.DeployTimeout)
	if err != nil {
		return err
	}
	fmt.Fprintf(log, "waiting for %s to pass its health checks\n", name)
	for _, p := range cfg.Ports {
		if err := awaitPort(ctx, r, cfg, name, p, timeout, poll); err != nil {
			return err
		}
	}
	return nil
}

// awaitPort probes one port of the new copy until it answers, within timeout. The bound covers the
// probes themselves: one that hangs, or answers after it, does not count.
func awaitPort(ctx context.Context, r remote.Runner, cfg *config.Config, name string, p config.Port, timeout, poll time.Duration) error {
	port, path := p.Port, p.HealthPath
	if p.HealthPort > 0 {
		port = p.HealthPort
	}
	if path == "" {
		path = defaultHealthPath
	} else if !strings.HasPrefix(path, "/") {
		// kamal-proxy joined the path onto the target's URL, so `up` meant /up.
		path = "/" + path
	}
	deadline := time.Now().Add(timeout)
	pctx, cancel := context.WithDeadline(remote.Cuttable(ctx), deadline)
	defer cancel()
	for {
		err := proxy.Probe(pctx, r, name, port, path)
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s did not pass its health check within %s, so no route moved: port %s (%s:%d%s): %w",
				name, cfg.DeployTimeout, p.Name, name, port, path, err)
		}
		if err := crashLoop(pctx, r, name); err != nil {
			return fmt.Errorf("%w, so no route moved", err)
		}
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-pctx.Done():
		case <-time.After(poll):
		}
	}
}

// switchRoutes waits for container name to pass its health checks and moves every route of the app to it
// with one reload of the proxy, under the server's admission lock — adm when the caller holds it. The
// check is here, the last thing before the routes and under the lock, so that nothing done to the copy
// after an earlier one, nor the wait for the lock, comes between it and the visitors: a copy that lost its
// database while it was taken off its network to be named may have exited since (boks#237). It reports whether the proxy may now run
// the new routes, which a failed reload does not rule out. A reload re-reads every certificate file,
// so it is recorded as a load of this app's certificate.
//
// An interrupt before it stops the run; one during it does not: the new copy has passed its checks, and
// in stop-first it is the only one running, so taking the routes back from it half-way would send them
// to a stopped copy until the rest of the cleanup is done.
func switchRoutes(ctx context.Context, r remote.Runner, log io.Writer, cfg *config.Config, name string, o Options, adm *admission, g *guard) (bool, error) {
	touched := false
	err := underAdmission(ctx, r, log, cfg.App, healthWait(cfg), o, adm, func() error {
		if err := awaitReady(ctx, r, log, cfg, name, o.Poll); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		// Before the routes: the guard would remove the copy they lead to.
		if err := g.disarm(ctx); err != nil {
			return err
		}
		ctx := context.WithoutCancel(ctx)
		fmt.Fprintf(log, "proxy: routes of %s → %s\n", cfg.App, name)
		reloaded, err := proxy.SetRoutes(ctx, r, log, cfg.App, routesTo(cfg, name))
		touched = reloaded
		if err == nil && reloaded && covered(cfg) {
			if merr := cert.MarkReloaded(ctx, r, cfg); merr != nil {
				fmt.Fprintf(log, "warning: could not record the loaded certificate: %v\n", merr)
			}
		}
		return err
	})
	return touched, err
}

// restoreRoutes puts the app's routes back to what the proxy served before this run, with a reload
// even when the files say nothing changed: the failed reload may have gone through.
func restoreRoutes(ctx context.Context, r remote.Runner, log io.Writer, cfg *config.Config, o Options, adm *admission, was []proxy.Route) error {
	fmt.Fprintf(log, "proxy: putting the routes of %s back\n", cfg.App)
	return underAdmission(ctx, r, log, cfg.App, 0, o, adm, func() error {
		return proxy.RestoreRoutes(ctx, r, log, cfg.App, was)
	})
}

// underAdmission runs fn under the server's admission lock: adm when the caller holds it, otherwise
// taken for fn alone, which waits for the app no longer than hold (admitFor).
func underAdmission(ctx context.Context, r remote.Runner, log io.Writer, app string, hold time.Duration, o Options, adm *admission, fn func() error) error {
	if adm != nil && adm.held {
		return fn()
	}
	a, err := admitFor(ctx, r, log, app, hold, o)
	if err != nil {
		return err
	}
	defer a.release(ctx)
	return fn()
}

// drain waits, up to drain_timeout, for the proxy to finish the requests it holds to the previous
// copies: after a reload Caddy's previous server goes on with them, and a copy stopped under them
// would cut them off. kamal-proxy drained the same way. By container, not by the routes the fragment
// names: a run cut after writing its fragment leaves one that names a copy Caddy never sent anything
// to. A proxy that cannot say is waited out to the bound: stopping early is the outcome the wait
// exists to prevent.
func drain(ctx context.Context, r remote.Runner, log io.Writer, cfg *config.Config, previous []string, poll time.Duration) {
	if len(previous) == 0 {
		return
	}
	if poll <= 0 {
		poll = time.Second
	}
	timeout, err := time.ParseDuration(cfg.DrainTimeout)
	if err != nil || timeout <= 0 {
		return
	}
	deadline := time.Now().Add(timeout)
	// The bound covers the questions themselves: one that hangs is cut off at it.
	bctx, cancel := context.WithDeadline(remote.Cuttable(ctx), deadline)
	defer cancel()
	// held is the proxy's last answer: a question the bound cuts off says nothing new, and the warning
	// reports what the proxy did say.
	held := -1
	for {
		n, err := proxy.Busy(bctx, r, previous)
		if err == nil && n == 0 {
			return
		}
		if err == nil {
			held = n
		}
		if time.Now().After(deadline) {
			if held < 0 {
				fmt.Fprintf(log, "warning: the proxy could not say what it still holds for the previous copies (%v); waited %s\n", err, cfg.DrainTimeout)
			} else {
				fmt.Fprintf(log, "warning: %d requests to the previous copies still in flight after %s; they go now\n", held, cfg.DrainTimeout)
			}
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-bctx.Done():
		case <-time.After(poll):
		}
	}
}

// retire stops and removes previous containers, with their anonymous volumes (see discard). Failures
// are reported, not fatal: the new version is already serving, and a leftover container is cleaned
// up by the next deploy.
func retire(ctx context.Context, r remote.Runner, log io.Writer, old []string) {
	for _, c := range old {
		fmt.Fprintf(log, "retire %s\n", c)
		best(ctx, r, log, "docker", "stop", c)
		best(ctx, r, log, "docker", "rm", "-v", c)
	}
}

// prune removes the app's images (see release.ImagesPath) that no release names, and nothing else.
// Many apps can share one image repository and differ only by tag (a Depot project keeps an
// organisation's images in one), so `docker images <repo>` lists other apps' images too, their
// rollback targets among them: what goes is a tag on the app's list, and the untagged copy of a digest
// on it (re-pulling a moving tag leaves it behind), and only while no release still recorded on the
// server, this app's or another's, names that tag or digest. current, the tag just put in place,
// never goes. What is still there afterwards — named by a release, used by a container, a failed
// removal — stays on the list for the next deploy. A failure costs disk, not the operation.
func prune(ctx context.Context, r remote.Runner, log io.Writer, cfg *config.Config, current string) {
	imgs, read, err := release.Images(ctx, r, cfg.App)
	if err != nil {
		fmt.Fprintf(log, "warning: could not read the app's images: %v\n", err)
		return
	}
	if len(imgs) == 0 {
		return
	}
	recorded, err := release.RecordedImages(ctx, r)
	if err != nil {
		fmt.Fprintf(log, "warning: no image pruned: %v\n", err)
		return
	}
	byRepo := map[string][]release.Image{}
	var repos []string
	for _, img := range imgs {
		if byRepo[img.Image] == nil {
			repos = append(repos, img.Image)
		}
		byRepo[img.Image] = append(byRepo[img.Image], img)
	}
	// What each repository still holds afterwards; nil where it could not be listed, which says
	// nothing is gone.
	after := map[string][]imageRow{}
	for _, repo := range repos {
		rows, err := imageRows(ctx, r, repo)
		if err == nil && removeUnnamed(ctx, r, log, repo, rows, byRepo[repo], recorded, cfg.Image, current) {
			rows, err = imageRows(ctx, r, repo)
		}
		if err != nil {
			fmt.Fprintf(log, "warning: could not list images: %v\n", err)
			continue
		}
		after[repo] = rows
	}
	// The list is rewritten in its own order, each image once, so lines a pull and a prune both
	// wrote for one image do not pile up.
	var left []release.Image
	for _, img := range imgs {
		rows, listed := after[img.Image]
		if !listed || slices.ContainsFunc(rows, func(w imageRow) bool { return isImage(img, w) }) {
			left = append(left, img)
		}
	}
	if err := release.SetImages(ctx, r, cfg.App, left, read); err != nil {
		fmt.Fprintf(log, "warning: could not update the app's images: %v\n", err)
	}
}

// imageRow is one line of `docker images --digests`: an image under one tag and one digest of the
// repository, either of which may be <none>.
type imageRow struct{ tag, digest, id string }

// isImage says whether row is img: by its digest when one was recorded, since a tag may since have
// moved to an image a later release runs; by its tag otherwise.
func isImage(img release.Image, w imageRow) bool {
	if img.Digest != "" {
		return w.digest == img.Digest
	}
	return w.tag == img.Tag
}

func imageRows(ctx context.Context, r remote.Runner, repo string) ([]imageRow, error) {
	out, err := r.Run(ctx, "docker", "images", "--digests", repo, "--format", "{{.Tag}} {{.Digest}} {{.ID}}")
	if err != nil {
		return nil, err
	}
	var rows []imageRow
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) == 3 {
			rows = append(rows, imageRow{f[0], f[1], f[2]})
		}
	}
	return rows, nil
}

// removeUnnamed removes from repo what the app's images name and no recorded release does, and says
// whether it removed anything. A tag stays whole when any of its rows carries a digest a release
// names: removing the last tag of an image takes all of its digests with it. An untagged copy goes
// by ID, so only when nothing else listed under that ID stays.
func removeUnnamed(ctx context.Context, r remote.Runner, log io.Writer, repo string, rows []imageRow, imgs []release.Image,
	recorded release.Recorded, image, current string) bool {
	digests, held := map[string]bool{}, map[string]bool{}
	for _, img := range imgs {
		if img.Digest != "" {
			digests[img.Digest] = true
		}
	}
	// A tag is the app's to remove while it still names the image the app brought: a tag that has
	// since moved names an image someone else may have pulled.
	listed := func(w imageRow) bool {
		return slices.ContainsFunc(imgs, func(img release.Image) bool {
			return img.Tag == w.tag && (img.Digest == "" || img.Digest == w.digest)
		})
	}
	for _, w := range rows {
		if recorded.Digests[w.digest] {
			held[w.tag] = true
		}
	}
	goes := func(w imageRow) bool {
		// boks's own name for the image goes with the digest it was made for.
		if w.tag == release.PinTag(w.digest) {
			return digests[w.digest] && !held[w.tag]
		}
		if w.tag == "<none>" {
			return digests[w.digest] && !recorded.Digests[w.digest]
		}
		return listed(w) && !held[w.tag] && !recorded.Refs[repo+":"+w.tag] && !(repo == image && w.tag == current)
	}
	stays := map[string]bool{}
	for _, w := range rows {
		if !goes(w) {
			stays[w.id] = true
		}
	}
	// Tags first, and an image whose tag went is left alone by ID: removing the tag removes the image
	// unless it has another digest, and what is left is still on the list for the next deploy.
	done := map[string]bool{}
	for _, w := range rows {
		if w.tag != "<none>" && goes(w) && !done[w.tag] {
			done[w.tag], done[w.id] = true, true
			fmt.Fprintf(log, "prune %s:%s\n", repo, w.tag)
			removeImage(ctx, r, log, repo, repo+":"+w.tag)
		}
	}
	for _, w := range rows {
		if w.tag == "<none>" && goes(w) && !stays[w.id] && !done[w.id] {
			done[w.id] = true
			fmt.Fprintf(log, "prune %s (untagged %s)\n", w.id, repo)
			removeImage(ctx, r, log, repo, w.id)
		}
	}
	return len(done) > 0
}

// removeImage removes one image of repo unless a run claims the repository (release.ClaimImage).
func removeImage(ctx context.Context, r remote.Runner, log io.Writer, repo, image string) {
	out, err := release.RemoveImage(ctx, r, repo, image)
	if err != nil {
		fmt.Fprintf(log, "warning: %v\n", err)
	} else if out != "" {
		fmt.Fprintln(log, out)
	}
}

// best runs a cleanup command whose failure must not fail the deploy.
func best(ctx context.Context, r remote.Runner, log io.Writer, args ...string) {
	if _, err := r.Run(ctx, args...); err != nil {
		fmt.Fprintf(log, "warning: %v\n", err)
	}
}
