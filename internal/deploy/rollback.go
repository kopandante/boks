package deploy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/kopandante/boks/internal/cert"
	"github.com/kopandante/boks/internal/config"
	"github.com/kopandante/boks/internal/release"
	"github.com/kopandante/boks/internal/remote"
)

// Rollback returns an app to a release the server recorded, not to whatever a tag means today.
// The difference is the point of the release journal: a tag can be overwritten and the current
// config can have changed its ports, volumes or environment since — the snapshot holds what
// actually ran, so this reproduces it instead of approximating it.
//
// id is empty for "the release before the current one", which is what a rollback usually means.
func Rollback(ctx context.Context, r remote.Runner, log io.Writer, cfg *config.Config, id string, o Options) error {
	if o.Now == nil {
		o.Now = time.Now
	}
	seen, copies, err := idle(ctx, r, cfg.App)
	if err != nil {
		return err
	}
	id, snapshot, err := reproducible(ctx, r, cfg, id)
	if err != nil {
		return err
	}
	ref := snapshot.Reference()
	fmt.Fprintf(log, "rolling back to %s (%s)\n", id, ref)

	target := restored(cfg, snapshot)
	o.Login = o.Login.to(target.Registry)
	if o.Login.unused(ref) {
		fmt.Fprintf(log, "warning: --token-env is not used: neither release %s nor today's config names a private registry for %s\n", id, ref)
	}
	if target.TLS && !cfg.TLS && target.Cert != nil {
		crt, _ := cert.ServerPaths(target.Cert)
		fmt.Fprintf(log, "warning: release %s is served with the certificate it was deployed with, %s: "+
			"nothing renews it unless a config has the `cert:` block for it\n", id, crt)
	}
	if snapshot.Version < 3 {
		fmt.Fprintf(log, "warning: release %s was recorded when every app shared one network; it comes back on %s under the alias %s, "+
			"not on %q, the network it ran on\n", id, config.AppNetwork(cfg.App), cfg.App, snapshot.Network)
	}
	if cfg.Memory != "" && target.Memory == "" {
		fmt.Fprintf(log, "warning: release %s was recorded without a memory limit, so it runs without one and without the memory check; "+
			"today's config asks for %s\n", id, cfg.Memory)
	}
	if cfg.MemoryReservation != "" && target.MemoryReservation == "" && target.Memory != "" {
		fmt.Fprintf(log, "warning: release %s was recorded without a memory_reservation, so it runs without that soft limit, "+
			"and the memory check counts its whole limit %s, not the %s today's config reserves\n", id, target.Memory, cfg.MemoryReservation)
	}
	if cfg.CPUs != "" && target.CPUs == "" {
		fmt.Fprintf(log, "warning: release %s was recorded without a cpus limit, so it runs without one; today's config asks for %s\n", id, cfg.CPUs)
	}
	if cfg.Pids() != target.Pids() {
		fmt.Fprintf(log, "warning: release %s runs with the pids limit %d it was recorded with, not the %d of today's config\n", id, target.Pids(), cfg.Pids())
	}
	// The release runs as it was recorded, not with today's command: say so when that falls back to
	// the image's own. The command itself is not printed — it can carry a secret.
	if len(cfg.Command) > 0 && len(target.Command) == 0 {
		fmt.Fprintf(log, "warning: release %s was recorded without a command, so it runs the image's own CMD, not the one in today's config\n", id)
	}
	if cfg.StopSignal != "" && target.StopSignal == "" {
		fmt.Fprintf(log, "warning: release %s was recorded without a stop_signal, so it stops with the image's STOPSIGNAL, not %s\n", id, cfg.StopSignal)
	}
	if cfg.StopTimeout != "" && target.StopTimeout == "" {
		fmt.Fprintf(log, "warning: release %s was recorded without a stop_timeout, so docker kills it 10s after the stop signal, not %s\n", id, cfg.StopTimeout)
	}
	if len(cfg.Listen) > 0 && len(target.Listen) == 0 {
		fmt.Fprintf(log, "warning: release %s was recorded without listen, so it publishes no port on the host, "+
			"and clients on other servers cannot reach it\n", id)
	}
	auto := automaticHTTPS(cfg, target)
	// Everything else — stopping an app without routes before its old copy comes back, the route
	// switch and putting the routes back on failure, the certificate checks — is what a deploy does, by the same code.
	err = put(ctx, r, log, target, launch{
		action: "rollback", again: "boks rollback " + id, tag: snapshot.Tag, ref: ref, seen: seen, copies: copies,
		stopFirst: cfg.ReplaceMode() == config.ReplaceStopFirst,
		start: func(ctx context.Context, name, image string, named bool, g *guard) error {
			// The files are the release's own copies, kept under its id, not this run's container name.
			binds, err := mounts(ctx, r, cfg.App, id, snapshot.Files)
			if err != nil {
				return err
			}
			return run(ctx, r, log, target, name, snapshot.Tag, image, named, g, snapshot.EnvPath, binds)
		},
		// The release being restored keeps its own identity: `current` points back at its snapshot,
		// which still names the release it was deployed over, rather than at a copy under a new id.
		// So a second rollback goes one step further back instead of returning to the release this
		// one just left.
		record: func(ctx context.Context, name, _ string, op operation) error {
			return serving(ctx, r, cfg.App, id, name, op.id, o.Now())
		},
		id: id,
	}, o)
	if err == nil && len(auto) > 0 {
		fmt.Fprintf(log, "HTTPS of %s: today's config has no TLS and release %s had, so Caddy issues the certificate itself, by HTTP-01; "+
			"until it has, HTTPS does not answer, and it needs port 80 of this server reachable from the internet\n", strings.Join(auto, ", "), id)
	}
	return err
}

// automaticHTTPS are the hosts a rollback returns to the proxy's automatic HTTPS although today's config
// asks for no TLS.
func automaticHTTPS(cfg, target *config.Config) []string {
	var hosts []string
	for _, p := range target.Ports {
		if target.TLS && !cfg.TLS && !target.Cert.Covers(p.Host) && !slices.Contains(hosts, p.Host) {
			hosts = append(hosts, p.Host)
		}
	}
	return hosts
}

// restored is what a rollback to snapshot runs with.
func restored(cfg *config.Config, snapshot *release.Snapshot) *config.Config {
	// The snapshot owns what belonged to the release; the current config still owns the server
	// side of things — which proxy image runs, how long a deploy may take, which certificate the
	// hosts are served with.
	target := *cfg
	target.Image = snapshot.Image
	target.Ports = snapshot.Ports
	// TLS is today's, and with it the certificate — unless today's config has lost it, with the ports or
	// alone: the release would then come back over plain HTTP and be called restored (boks#223).
	if !cfg.TLS && snapshot.TLS != nil && *snapshot.TLS {
		target.TLS, target.Cert = true, wildcardCert(snapshot)
	}
	target.Volumes = snapshot.Volumes
	// The networks are the release's: it comes back where it was, not where today's config would put
	// it. A snapshot from before version 3 ran on the network every app shared then; it comes back on
	// the app's own network, under the app's alias, because the alias is the app's name for whoever
	// reaches it, not a property of one release, and the shared network is what the alias replaced.
	target.Attach = snapshot.Networks
	// And so are the apps it used: their checks are the release's, not today's config's.
	target.Uses = snapshot.Uses
	// The limit is the release's too, absence included: a release recorded without one ran without one.
	// So is the reservation under it.
	target.Memory = snapshot.Memory
	target.MemoryReservation = snapshot.MemoryReservation
	// And the CPU and pids limits: a release recorded without a CPU cap ran without one. A snapshot
	// from before version 12 says nothing of pids, and the release ran with no limit boks set: it comes
	// back with today's config's, which an app that needs more has already lifted.
	target.CPUs = snapshot.CPUs
	if snapshot.Version >= 12 {
		target.PidsLimit = snapshot.PidsLimit
	}
	// So is the health check: one the release did not record ran with the image's own.
	target.Healthcheck = snapshot.Healthcheck
	// And the command and stop signal: one the release did not record ran with the image's own.
	target.Command = snapshot.Command
	target.StopSignal = snapshot.StopSignal
	target.StopTimeout = snapshot.StopTimeout
	// And its schedules: cron follows the release that serves.
	target.Schedules = snapshot.Schedules
	// And the ports it published on the host: a release recorded without them published none.
	target.Listen = snapshot.Listen
	// And the registry its image came from, unless today's config logs in to the same one. The snapshot
	// names no variable for the token: that is for a person to say (Login.to).
	if s := snapshot.Registry; s != nil && !cfg.Registry.Logs(snapshot.Reference()) {
		target.Registry = &config.Registry{Host: s.Host, User: s.User}
	}
	// The replace mode is the one field where the release and today's config both have a say, and
	// either asking for stop-first wins: the release may have written its volume with one writer, and
	// the config may say that it does now — overlapping on the word of either side alone could put two
	// writers on one volume. put adds the third voice, the copies running now. A version 1 snapshot
	// says nothing, and its shape decides.
	// The restored copy is labelled with the release's own mode, so the config's vote goes to put
	// separately rather than into the label.
	target.Replace = snapshot.Replace
	return &target
}

// wildcardCert is the release's own certificate, for its wildcard hosts alone; nil when it has none. Any
// other host is left to the proxy's automatic HTTPS, which renews: the file may have expired since, or
// have been issued again without the host. The first domain stays, for it names the file.
func wildcardCert(snapshot *release.Snapshot) *config.Cert {
	own := &config.Cert{Domains: snapshot.CertDomains}
	var wildcards []string
	for _, p := range snapshot.Ports {
		if strings.HasPrefix(p.Host, "*.") && own.Covers(p.Host) {
			wildcards = append(wildcards, p.Host)
		}
	}
	if len(wildcards) == 0 {
		return nil
	}
	return &config.Cert{Domains: append([]string{own.Domains[0]}, wildcards...)}
}

// checkOwnCert refuses a release whose own certificate, which nothing may have renewed since, cannot
// serve the hosts target routes at it. The advice fits the cause: a new certificate mends the certificate
// alone (cert.Unfit).
func checkOwnCert(ctx context.Context, r remote.Runner, target *config.Config) error {
	err := ownCertFits(ctx, r, target)
	switch {
	case err == nil:
		return nil
	case errors.As(err, new(cert.Unfit)):
		return fmt.Errorf("%w\nput its `ports`, `tls: true` and `cert:` back into boks.yml and run `boks cert issue`", err)
	case strings.Contains(err.Error(), "No such container"):
		return fmt.Errorf("%w\nthe proxy is gone from this server: `boks proxy boot` starts it again, then roll back", err)
	}
	return err
}

func ownCertFits(ctx context.Context, r remote.Runner, target *config.Config) error {
	crt, _ := cert.ServerPaths(target.Cert)
	held, err := cert.Stored(ctx, r, target.Cert)
	if err != nil {
		return fmt.Errorf("its certificate %s cannot be used: %w", crt, err)
	}
	now := time.Now()
	if now.After(held.NotAfter) {
		return cert.Unfit{Err: fmt.Errorf("its certificate %s expired on %s", crt, held.NotAfter.Format(time.DateOnly))}
	}
	if now.Before(held.NotBefore) {
		return cert.Unfit{Err: fmt.Errorf("its certificate %s is valid only from %s", crt, held.NotBefore.Format(time.RFC3339))}
	}
	names := &config.Cert{Domains: held.DNSNames}
	for _, p := range target.Ports {
		if target.Cert.Covers(p.Host) && !names.Covers(p.Host) {
			return cert.Unfit{Err: fmt.Errorf("its certificate %s is for %s and not for %s", crt, strings.Join(held.DNSNames, ", "), p.Host)}
		}
	}
	if err := cert.CheckPair(ctx, r, target.Cert); err != nil {
		return fmt.Errorf("its certificate %s cannot be used: %w", crt, err)
	}
	return nil
}

// CheckRollback says, changing nothing, which release a rollback to id (empty: to the previous
// release) would return this server to, or why it cannot. A command over several servers asks
// every one of them first, so that it does not leave the app split across two versions.
//
// The preliminary memory check is asked here too, with the copies that would be stopped: refused on
// a server further down the list, it would otherwise leave the servers before it rolled back. It is
// asked again, under the server's admission lock, when each server's turn comes.
func CheckRollback(ctx context.Context, r remote.Runner, cfg *config.Config, id string) (string, error) {
	id, snapshot, err := reproducible(ctx, r, cfg, id)
	if err != nil {
		return "", err
	}
	// The container's own name is the run's, not known yet.
	if err := preflight(ctx, r, restored(cfg, snapshot), "", cfg.ReplaceMode() == config.ReplaceStopFirst); err != nil {
		return "", err
	}
	return id, nil
}

// reproducible resolves the release a rollback returns to and makes sure it can be run as it was.
// Without its environment file it could only be approximated, so that is a refusal — known
// before anything on the server changes, which leaves the running version alone.
func reproducible(ctx context.Context, r remote.Runner, cfg *config.Config, id string) (string, *release.Snapshot, error) {
	if id == "" {
		previous, err := release.Previous(ctx, r, cfg.App)
		if err != nil {
			return "", nil, err
		}
		if previous == "" {
			return "", nil, fmt.Errorf("no earlier release of %s is recorded on this server; `boks releases` shows what there is", cfg.App)
		}
		id = previous
	}
	snapshot, err := release.Load(ctx, r, cfg.App, id)
	if err != nil {
		return "", nil, fmt.Errorf("%w\n`boks releases` lists the release ids a rollback can return to", err)
	}
	if err := recordedNetworks(cfg.App, snapshot); err != nil {
		return "", nil, fmt.Errorf("release %s cannot be reproduced: %w", id, err)
	}
	// The health check is the release's and the wait is today's config's, and each passed validation
	// on its own: a recorded interval that today's deploy_timeout does not outlast would stop the
	// running copy for one that cannot answer in time.
	if h := snapshot.Healthcheck; h != nil {
		interval, _ := time.ParseDuration(h.Interval)
		if timeout, _ := time.ParseDuration(cfg.DeployTimeout); interval >= timeout {
			return "", nil, fmt.Errorf("release %s checks its health every %s, and deploy_timeout %s ends before the first check; "+
				"raise deploy_timeout to roll back to it", id, h.Interval, cfg.DeployTimeout)
		}
	}
	if snapshot.TLS == nil && len(snapshot.Ports) > 0 && !cfg.TLS {
		return "", nil, fmt.Errorf("release %s cannot be reproduced: its snapshot does not say whether its hosts were served with TLS, "+
			"and today's config has no `tls: true`; put it back with the ports, or deploy the tag again instead", id)
	}
	// A wildcard under TLS needs a certificate, the release's or today's.
	if err := restored(cfg, snapshot).CheckWildcards(); err != nil {
		return "", nil, fmt.Errorf("release %s cannot be served with TLS: %w", id, err)
	}
	if target := restored(cfg, snapshot); target.TLS && !cfg.TLS && target.Cert != nil {
		if err := checkOwnCert(ctx, r, target); err != nil {
			return "", nil, fmt.Errorf("release %s cannot be served with TLS: %w", id, err)
		}
	}
	// The release's publications meet today's servers here: an address belongs to one of them. And
	// they are checked as a deploy would check them, so a snapshot that names a public address —
	// damaged, or edited by hand — is not published past the firewall.
	if err := restored(cfg, snapshot).CheckListen(); err != nil {
		return "", nil, fmt.Errorf("release %s cannot be reproduced: %w", id, err)
	}
	// And the registry it was pulled from, before a token is sent there.
	if reg := restored(cfg, snapshot).Registry; snapshot.Registry != nil && reg != cfg.Registry {
		if err := reg.CheckLogin(snapshot.Reference()); err != nil {
			return "", nil, fmt.Errorf("release %s cannot be reproduced: its snapshot's %w", id, err)
		}
	}
	// So is the stop timeout: a damaged one (-1s, a bare 30) would reach `docker run` unchecked.
	if err := restored(cfg, snapshot).ValidateStopTimeout(); err != nil {
		return "", nil, fmt.Errorf("release %s cannot be reproduced: %w", id, err)
	}
	// The reservation and the limit are checked together as a deploy checks them: docker refuses a
	// reservation above the limit only at `docker run`, after a stop-first rollback stopped the running
	// copy. A snapshot without a reservation is left as it ran.
	if snapshot.MemoryReservation != "" {
		if err := restored(cfg, snapshot).CheckMemory(); err != nil {
			return "", nil, fmt.Errorf("release %s cannot be reproduced: %w", id, err)
		}
	}
	// The CPU and pids limits, likewise: docker refuses a bad one only at `docker run`.
	if err := restored(cfg, snapshot).CheckLimits(); err != nil {
		return "", nil, fmt.Errorf("release %s cannot be reproduced: %w", id, err)
	}
	// A connection that drops is not a missing file: only an answer from the server says it is gone.
	if snapshot.EnvPath != "" {
		out, err := r.Run(ctx, "sh", "-c", "test -f "+remote.Quote(snapshot.EnvPath)+" && echo present || true")
		if err != nil {
			return "", nil, fmt.Errorf("checking the environment file of release %s: %w", id, err)
		}
		if strings.TrimSpace(out) != "present" {
			return "", nil, fmt.Errorf("the environment file of release %s is gone (%s): it was pruned or removed, "+
				"so this release cannot be reproduced; deploy the tag again instead", id, snapshot.EnvPath)
		}
	}
	// The same for the files it mounted: without them the container would start on whatever the image
	// ships at those paths.
	if len(snapshot.Files) > 0 {
		gone, err := missingFile(ctx, r, release.FilesDir(cfg.App, id), snapshot.Files)
		if err != nil {
			return "", nil, fmt.Errorf("checking the files of release %s: %w", id, err)
		}
		if gone != "" {
			return "", nil, fmt.Errorf("a file of release %s is gone (%s): it was pruned or removed, "+
				"so this release cannot be reproduced; deploy the tag again instead", id, gone)
		}
	}
	if err := jobsPresent(ctx, r, cfg.App, id, snapshot.Schedules); err != nil {
		return "", nil, err
	}
	return id, snapshot, nil
}

// missingFile is the first of files absent from dir on the server, or "" when all are there.
func missingFile(ctx context.Context, r remote.Runner, dir string, files []release.File) (string, error) {
	var paths []string
	for _, f := range files {
		paths = append(paths, remote.Quote(path.Join(dir, f.Name)))
	}
	out, err := r.Run(ctx, "sh", "-c", "for f in "+strings.Join(paths, " ")+"; do [ -f \"$f\" ] || { echo \"$f\"; exit 0; }; done; echo present")
	if err != nil {
		return "", err
	}
	if out = strings.TrimSpace(out); out != "present" {
		return out, nil
	}
	return "", nil
}

// recordedNetworks checks that a snapshot's networks can be put back as recorded. From version 3 on
// a release names them: the app's own first, under the app's name, then one for each app it used,
// in that order. A snapshot naming others, fewer or more, or dropping the app's alias, was damaged or
// written by another boks — today's networks would restore what the release never ran with, and
// dropping some would restore less than it had.
func recordedNetworks(app string, s *release.Snapshot) error {
	if s.Version < 3 {
		if len(s.Uses) > 0 {
			return fmt.Errorf("its snapshot names apps it used (%v) but no networks, which no boks writes", s.Uses)
		}
		return nil
	}
	want := []string{config.AppNetwork(app)}
	for _, dep := range s.Uses {
		want = append(want, config.AppNetwork(dep))
	}
	got := make([]string, len(s.Networks))
	for i, n := range s.Networks {
		got[i] = n.Name
	}
	// On the networks of the apps it used the release took no alias: one there would answer to the
	// dependency's name beside the dependency.
	aliased := slices.ContainsFunc(s.Networks[min(1, len(s.Networks)):], func(n config.Network) bool { return len(n.Aliases) > 0 })
	if !slices.Equal(got, want) || !slices.Contains(s.Networks[0].Aliases, app) || aliased {
		return fmt.Errorf("its snapshot names the networks %v, and a release of %s using %v runs on %v, under the alias %s", s.Networks, app, s.Uses, want, app)
	}
	return nil
}
