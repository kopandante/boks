package deploy

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kopandante/boks/internal/config"
	"github.com/kopandante/boks/internal/proxy"
	"github.com/kopandante/boks/internal/release"
	"github.com/kopandante/boks/internal/remote"
)

// admitLock is the one lock every app on a server shares, unlike the deploy lock, which is per app.
// The memory check of a deploy is only as good as what it can see, and two deploys of different apps
// checking at once would each see the memory the other is about to take. A symlink is created
// atomically and carries its owner in its target; an app name cannot contain a dot, so the path
// cannot be some app's deploy lock.
const admitLock = "/tmp/boks.admit.lock"

// defaultAdmitWait is how long a run waits for one holder of the lock beside what the holder's token says
// its own settings let it wait (heldFor): for what no setting bounds, and for a token that says nothing.
const defaultAdmitWait = 5 * time.Minute

// memoryReserve is what the check keeps free for what is not an app container: the proxy, dockerd,
// sshd, the kernel's own growth. It is a starting policy, not a measured sufficient margin.
const memoryReserve = 256 << 20

// admission is a held admission lock. Every deploy takes it, with or without a memory limit: one
// without a limit still starts a container between another deploy's check and its start.
type admission struct {
	r     remote.Runner
	log   io.Writer
	token string
	held  bool
}

// proxyHolder holds the admission lock for a proxy boot outside any deploy (`boks proxy boot`, `boks
// cert`) and for a change of the server's policy (`boks server`). It is no app's name — those cannot
// start with an underscore — so no deploy takes the lock back from it as its own leftover.
const proxyHolder = "_proxy"

// guardHolder holds the admission lock while bringBackRule starts an earlier copy. Not under the app's own name:
// the app's next run would take it back as its leftover. The app follows it in the token, for `boks unlock`.
const guardHolder = "_guard"

// BootProxy starts the proxy if it is not running and puts it on the networks its routes need,
// under the server's admission lock: the proxy and its networks are shared by every app on the
// server, and the deploys that join or leave them take the same lock. then, when given, runs under the
// same lock once the proxy is up — a certificate reload, which must not race a deploy's reload.
func BootProxy(ctx context.Context, r remote.Runner, log io.Writer, image string, named bool, then func() error) error {
	adm, err := admit(ctx, r, log, proxyHolder, Options{Now: time.Now})
	if err != nil {
		return err
	}
	defer adm.release(ctx)
	if err := proxy.Boot(ctx, r, log, image, named); err != nil || then == nil {
		return err
	}
	return then()
}

// UpgradeProxy replaces the running proxy with one from image (proxy.Upgrade; o.Force takes an older
// image), under the server's admission lock and in the server's journal from the moment its checks
// have passed: a run cut in the middle of the swap is the one the next `boks server status` names.
func UpgradeProxy(ctx context.Context, r remote.Runner, log io.Writer, image string, o Options) error {
	if o.Now == nil {
		o.Now = time.Now
	}
	adm, err := admit(ctx, r, log, proxyHolder, o)
	if err != nil {
		return err
	}
	defer adm.release(ctx)
	op := ""
	err = proxy.Upgrade(ctx, r, log, image, o.Force, func(from string) error {
		var err error
		op, err = beginServer(ctx, r, log, o, upgradeAction, from, image)
		return err
	})
	finish(ctx, r, log, serverJournal, op, map[bool]string{true: "ok", false: "failed"}[err == nil], o.Now())
	if err == nil && op == "" {
		// Nothing to swap: the proxy runs image. An upgrade to it that a cut run left open got that far,
		// and is closed; any other open entry is left for its own command to name.
		if open, oerr := release.Unfinished(ctx, r, serverJournal); oerr == nil && open != nil && open.Action == upgradeAction && open.To == image {
			finish(ctx, r, log, serverJournal, open.Op, "ok", o.Now())
		}
	}
	return err
}

const upgradeAction = "proxy upgrade"

// admit takes the server's admission lock for a run that waits for nothing of the app's under it.
func admit(ctx context.Context, r remote.Runner, log io.Writer, app string, o Options) (*admission, error) {
	return admitFor(ctx, r, log, app, 0, o)
}

// admitFor takes the server's admission lock, waiting for others to finish with it, lockWait in all. The token
// is this run's alone, so a run whose lock was cleared by hand and taken by another cannot later
// remove the lock that is no longer its own. hold is how long the app's own settings let this run wait under
// the lock; the token says it, `app.nanos.seconds`, since only the holder knows, and a neighbour that gave up
// earlier would advise to clear the lock of a live deploy (boks#53). A boks that does not know the third part
// reads the app before the first dot, as every boks does.
func admitFor(ctx context.Context, r remote.Runner, log io.Writer, app string, hold time.Duration, o Options) (*admission, error) {
	token := app + "." + strconv.FormatInt(o.Now().UnixNano(), 10)
	if hold > 0 {
		token += "." + strconv.FormatInt(int64((hold+time.Second-1)/time.Second), 10)
	}
	wait := o.AdmitWait
	if wait <= 0 {
		wait = defaultAdmitWait
	}
	poll := o.Poll
	if poll <= 0 {
		poll = time.Second
	}
	// The wait is for one holder: when another takes the lock over, it starts anew, or that one would be
	// said to have held it all along. Over all of them there is lockWait, and less for an interrupted run (cleanupWaits).
	since, seen := time.Now(), ""
	last := since.Add(lockWait)
	deadline := last
	waiting, vanished, tookBack := "", 0, false
	for {
		_, err := r.Run(ctx, "ln", "-sn", token, admitLock)
		if err == nil {
			return &admission{r: r, log: log, token: token, held: true}, nil
		}
		if ctx.Err() != nil {
			// Nothing can be asked any more, and this `ln` may have acted with its answer lost.
			removeAdmitLock(context.WithoutCancel(ctx), r, log, token)
			return nil, context.Cause(ctx)
		}
		held, _ := r.Run(ctx, "sh", "-c", "readlink "+admitLock+" 2>/dev/null || true")
		held = strings.TrimSpace(held)
		// The link may be this run's own: `ln` succeeded and only its answer was lost on the way back.
		if held == token {
			return &admission{r: r, log: log, token: token, held: true}, nil
		}
		if held != "" && held != seen {
			seen, since = held, time.Now()
			if deadline = since.Add(wait + heldFor(held)); deadline.After(last) {
				deadline = last
			}
		}
		owner := ownerApp(held)
		// The caller holds this app's deploy lock, so a lock this app holds under another token is
		// a leftover of an earlier run whose release did not get through: it is taken back.
		// Once: a leftover that cannot be removed is waited for and named like any other lock. A proxy
		// boot outside any deploy holds no such lock — two of them can run at once — so its holder's
		// lock is never taken back, only waited for.
		if owner == app && app != proxyHolder && !tookBack && o.holdsApp(ctx, r, app) {
			fmt.Fprintf(log, "taking back the admission lock an earlier run of %s left behind\n", app)
			removeAdmitLock(ctx, r, log, held)
			tookBack = true
			continue
		}
		// No lock to wait for, and still `ln` fails: what fails is the server, not a wait, and saying
		// so after a few tries beats saying it after five minutes. A lock let go of between the two
		// calls reads the same way once, so once is not enough.
		if owner == "" {
			if vanished++; vanished >= 3 {
				return nil, fmt.Errorf("could not take the admission lock %s: %w", admitLock, err)
			}
		} else {
			vanished = 0
		}
		if owner != "" && owner != waiting {
			fmt.Fprintf(log, "waiting for %s to finish with the admission lock of this server\n", holderName(owner))
			waiting = owner
		}
		if until, bound := cleanupWaits(ctx); bound && owner != "" && time.Now().After(until) {
			return nil, fmt.Errorf("%s holds the admission lock %s, and an interrupted run waits for it no longer: it has %s for its whole cleanup",
				holderName(owner), admitLock, CleanupLimit)
		}
		// Not having let go in this long does not prove the owner died, so the lock is not taken over.
		if owner != "" && time.Now().After(deadline) {
			return nil, fmt.Errorf("%s has held the admission lock %s at least since %s, and %s: "+
				"if it is not running, `boks unlock` %s clears the lock; if it is, run this again once it is done",
				holderName(owner), admitLock, since.UTC().Format("15:04:05 UTC"), termSaid(held), unlockWhere(owner))
		}
		select {
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		case <-time.After(poll):
		}
	}
}

// holderName is the holder of the admission lock as a person knows it.
func holderName(owner string) string {
	if owner == proxyHolder {
		return "a `boks proxy` (boot, upgrade, migrate, unban), `boks cert` or `boks server` run"
	}
	if app, ok := strings.CutPrefix(owner, guardHolder+"."); ok {
		return "the return of an earlier copy of " + app
	}
	return "the deploy of " + owner
}

// termSaid is what a lock token says of how long its holder may need the lock.
func termSaid(token string) string {
	if d := heldFor(token); d > 0 {
		return "may need it for " + d.String() + " by what the lock says"
	}
	return "the lock does not say for how long it may need it"
}

// unlockWhere is the app whose `boks unlock` clears the lock of owner.
func unlockWhere(owner string) string {
	if owner == proxyHolder {
		return "in any app of this server"
	}
	return "in the app " + strings.TrimPrefix(owner, guardHolder+".")
}

// holdsApp says whether the app's lock is still the one this run took. Cleared by hand under a live run, it may be
// another's by now, and so is the admission lock under the app's name: no leftover (boks#255).
func (o Options) holdsApp(ctx context.Context, r remote.Runner, app string) bool {
	if o.appLock == "" {
		return true
	}
	out, err := r.Run(ctx, "sh", "-c", "if "+isLock(app, o.appLock)+"; then echo held; fi")
	return err == nil && strings.TrimSpace(out) == "held"
}

// ownerApp is the app named in a lock token, after guardHolder and a dot in the token of bringBackRule.
func ownerApp(token string) string {
	if rest, ok := strings.CutPrefix(token, guardHolder+"."); ok {
		return guardHolder + "." + ownerApp(rest)
	}
	app, _, _ := strings.Cut(token, ".")
	return app
}

// heldFor is how long the holder of a lock token may wait under it by its own settings; 0 when the token does
// not say, as an earlier boks's or that of a run with nothing to wait for.
func heldFor(token string) time.Duration {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return 0
	}
	n, err := strconv.ParseInt(parts[2], 10, 32)
	if err != nil || n < 0 {
		return 0
	}
	return time.Duration(n) * time.Second
}

// healthWait is the longest a deploy of cfg waits for its new copy: deploy_timeout for each port in turn
// (awaitReady), or once for an app without any (waitHealthy).
func healthWait(cfg *config.Config) time.Duration {
	d, err := time.ParseDuration(cfg.DeployTimeout)
	if err != nil {
		return 0
	}
	return d * time.Duration(max(len(cfg.Ports), 1))
}

// removeHold is the longest `boks rm` of cfg's app waits under the admission lock: for the proxy to finish the
// requests it holds to the copies, and for each of the n copies to stop, counted as in stopFirstHold.
func removeHold(cfg *config.Config, n int) time.Duration {
	d, err := time.ParseDuration(cfg.DrainTimeout)
	if err != nil {
		d = 0
	}
	return d + time.Duration(n)*config.MaxStopTimeout
}

// stopFirstHold is the longest a stop-first deploy of cfg over n running copies waits under the admission
// lock: for each of them to stop, for the new copy, and, when that one fails, for it to stop too. A running
// copy has the stop_timeout it was started with, not cfg's, so the longest one there may be is counted. n is
// known before the lock is taken: a copy that has come to run since is a refusal (look). Copies that did not run
// then are counted too: the guard of a dead run may start one of them during the wait for the lock, and look lets
// that one through. A term too long costs a neighbour some of its wait, one too short a live run's lock.
func stopFirstHold(cfg *config.Config, n int) time.Duration {
	return time.Duration(n+1)*config.MaxStopTimeout + healthWait(cfg)
}

// confirm is an error unless both locks on the server are still this run's: a person's `boks unlock` may have cleared
// them, and whoever has them since decides by what it finds, this run's old copies among it (boks#255). The app's
// lock may be gone alone, cleared while this run waited for the other: the next run would then take the admission
// lock back as a leftover of its own app.
func (a *admission) confirm(ctx context.Context, o Options) error {
	app := ownerApp(a.token)
	if !o.holdsApp(ctx, a.r, app) {
		return fmt.Errorf("the deploy lock %s was cleared while this run held it, or could not be asked about", lockPath(app))
	}
	out, err := a.r.Run(ctx, "sh", "-c", "readlink "+admitLock+" 2>/dev/null || true")
	if err != nil {
		return fmt.Errorf("could not confirm that the admission lock %s is still this run's: %w", admitLock, err)
	}
	if held := strings.TrimSpace(out); held != a.token {
		now := "no one has it"
		if held != "" {
			now = holderName(ownerApp(held)) + " has it"
		}
		return fmt.Errorf("the admission lock %s was cleared while this run held it, and %s now", admitLock, now)
	}
	return nil
}

// release gives the lock back if this run still holds it. It is safe to call more than once.
func (a *admission) release(ctx context.Context) {
	if a == nil || !a.held {
		return
	}
	a.held = false
	removeAdmitLock(context.WithoutCancel(ctx), a.r, a.log, a.token)
}

// removeAdmitLock removes the admission lock if it still holds token, and only then: a lock someone
// cleared by hand and another run took since is not this run's to remove.
func removeAdmitLock(ctx context.Context, r remote.Runner, log io.Writer, token string) {
	best(ctx, r, log, "sh", "-c", "[ \"$(readlink "+admitLock+")\" = "+remote.Quote(token)+" ] && rm -f "+admitLock+" || true")
}

// unlockAdmission removes the admission lock when one of holders has it, and reports whether it did.
func unlockAdmission(ctx context.Context, r remote.Runner, holders ...string) (bool, error) {
	out, err := r.Run(ctx, "sh", "-c", "case \"$(readlink "+admitLock+" 2>/dev/null)\" in "+strings.Join(holders, ".*|")+".*) rm -f "+admitLock+" && echo freed;; esac")
	return strings.TrimSpace(out) == "freed", err
}

// checkMemory is the preliminary memory check: will the new copy fit on this server? It is
// conservative and still not a guarantee against OOM — a container without a limit can grow past
// anything measured here, and so can the host's own processes.
//
// What the copy needs is its reservation when it has one, its limit otherwise: like a Kubernetes
// request and limit, the reservation is what it usually uses, and the limit only caps a spike.
// What is free is MemAvailable, less what running containers may still grow into (one admitted a
// moment ago has not taken its memory yet, and MemAvailable alone would hand it to the next deploy),
// less the reserve. A container grows into its reservation when it has one, into its limit
// otherwise: limits set at each app's peak add up to the whole server long before the server is
// full, and counting them would admit nothing. A spike above a reservation is not counted — that is
// the price of the reservation, and why it is a choice in boks.yml. In stop-first the copies about to
// be stopped give back what they use, and their own growth no longer counts; in overlap the old copy
// keeps running beside the new one, growth included. replacing names those copies, nil in overlap.
func checkMemory(ctx context.Context, r remote.Runner, log io.Writer, cfg *config.Config, replacing []string) error {
	// The hint is the way out that keeps the check honest: a reservation lowered below what the app
	// uses would let it in by understating it, and undercount it for every deploy after.
	amount, asked, hint := cfg.Memory, cfg.Memory, "lower `memory`"
	if cfg.MemoryReservation != "" {
		amount, asked = cfg.MemoryReservation, cfg.MemoryReservation+" (its memory_reservation)"
		hint = "lower `memory_reservation` only if the app really uses less"
	}
	need, err := config.MemoryBytes(amount)
	if err != nil || need == 0 {
		return err
	}
	// Use first, MemAvailable after it: a container that grows between the two readings is then
	// counted twice (in what it may still take, measured low, and in MemAvailable, measured after)
	// rather than not at all.
	running, err := containerMemory(ctx, r)
	if err != nil {
		return fmt.Errorf("preliminary memory check: %w", err)
	}
	avail, err := memAvailable(ctx, r)
	if err != nil {
		return fmt.Errorf("preliminary memory check: %w", err)
	}
	var toLimit, toReservation, freed int64
	reserved := false
	for _, c := range running {
		if slices.Contains(replacing, c.name) {
			freed += c.used
			continue
		}
		if c.reservation > 0 {
			reserved = true
			toReservation += max(c.reservation-c.used, 0)
		} else if c.limit > c.used {
			toLimit += c.limit - c.used
		}
	}
	free := avail + freed - toLimit - toReservation - memoryReserve
	growth := fmt.Sprintf("%s other containers may still grow into", size(toLimit))
	if reserved {
		growth = fmt.Sprintf("%s other containers may still grow into up to their limits − %s up to their reservations", size(toLimit), size(toReservation))
	}
	terms := fmt.Sprintf("MemAvailable %s + %s used by the copies being stopped − %s − %s reserve",
		size(avail), size(freed), growth, size(memoryReserve))
	if need > free {
		return fmt.Errorf("preliminary memory check: %s needs %s but %s is free (%s); this is a preliminary check, not a guarantee against OOM; "+
			"%s, or free memory on the server", cfg.App, asked, size(max(free, 0)), terms, hint)
	}
	fmt.Fprintf(log, "memory: %s of %s free by the preliminary check (%s)\n", asked, size(free), terms)
	return nil
}

// memAvailable reads MemAvailable from /proc/meminfo, in bytes.
func memAvailable(ctx context.Context, r remote.Runner) (int64, error) {
	out, err := r.Run(ctx, "cat", "/proc/meminfo")
	if err != nil {
		return 0, fmt.Errorf("reading /proc/meminfo: %w", err)
	}
	for _, line := range strings.Split(out, "\n") {
		rest, ok := strings.CutPrefix(line, "MemAvailable:")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) == 2 && f[1] == "kB" {
			if kb, err := strconv.ParseInt(f[0], 10, 64); err == nil {
				return kb << 10, nil
			}
		}
		return 0, fmt.Errorf("unreadable MemAvailable line %q", line)
	}
	return 0, fmt.Errorf("/proc/meminfo has no MemAvailable")
}

// usage is a running container's memory: its limit and its reservation (0 for none) and what it
// uses now.
type usage struct {
	name                     string
	limit, reservation, used int64
}

// containerMemory lists the running containers with their limits, reservations and use, matched by
// id. A container docker stats does not report counts as using nothing, which is the conservative
// side: its whole reservation or limit is still to come, and a copy being stopped gives back nothing.
func containerMemory(ctx context.Context, r remote.Runner) ([]usage, error) {
	out, err := containerLimits(ctx, r)
	if err != nil {
		return nil, err
	}
	var list []usage
	byID := map[string]int{}
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Split(strings.TrimSpace(line), "\t")
		if len(f) != 4 {
			return nil, fmt.Errorf("unreadable container limit %q", line)
		}
		limit, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("unreadable container limit %q", line)
		}
		reservation, err := strconv.ParseInt(f[3], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("unreadable container reservation %q", line)
		}
		byID[f[0]] = len(list)
		list = append(list, usage{name: strings.TrimPrefix(f[1], "/"), limit: limit, reservation: reservation})
	}
	out, err = r.Run(ctx, "docker", "stats", "--no-stream", "--no-trunc", "--format", "{{.ID}}\t{{.MemUsage}}")
	if err != nil {
		return nil, fmt.Errorf("reading container memory use: %w", err)
	}
	for _, line := range strings.Split(out, "\n") {
		id, mem, ok := strings.Cut(strings.TrimSpace(line), "\t")
		if !ok {
			continue
		}
		i, known := byID[id]
		if !known {
			continue
		}
		used, _, _ := strings.Cut(mem, " / ")
		// docker prints `--` for a container whose stats it has none of (one stuck restarting). Its use
		// stays unknown, which counts as nothing: its whole reservation or limit is still to come.
		if strings.TrimSpace(used) == "--" {
			continue
		}
		n, err := parseSize(used)
		if err != nil {
			return nil, fmt.Errorf("unreadable memory use %q of %s: %w", mem, list[i].name, err)
		}
		list[i].used = n
	}
	return list, nil
}

// containerLimits lists the running containers with their limits and reservations. Listing and inspecting are two
// calls, and another app's deploy may remove a container in between — it retires its old copies
// after it has let go of admission — which fails the inspect for a container that no longer uses
// anything. That is asked again, a few times, before it counts as a failure.
func containerLimits(ctx context.Context, r remote.Runner) (string, error) {
	var err error
	for range 3 {
		var out string
		if out, err = r.Run(ctx, "docker", "ps", "-q", "--no-trunc"); err != nil {
			return "", fmt.Errorf("listing running containers: %w", err)
		}
		ids := strings.Fields(out)
		if len(ids) == 0 {
			return "", nil
		}
		if out, err = r.Run(ctx, append([]string{"docker", "container", "inspect", "--format", "{{.Id}}\t{{.Name}}\t{{.HostConfig.Memory}}\t{{.HostConfig.MemoryReservation}}"}, ids...)...); err == nil {
			return out, nil
		}
	}
	return "", fmt.Errorf("reading container limits: %w", err)
}

// sizeUnits are the suffixes docker stats prints: binary on Linux, decimal elsewhere.
var sizeUnits = map[string]float64{
	"B": 1, "KiB": 1 << 10, "MiB": 1 << 20, "GiB": 1 << 30, "TiB": 1 << 40,
	"kB": 1e3, "KB": 1e3, "MB": 1e6, "GB": 1e9, "TB": 1e12,
}

// parseSize reads a size as docker stats prints it, such as 155.3MiB.
func parseSize(s string) (int64, error) {
	s = strings.TrimSpace(s)
	i := strings.IndexFunc(s, func(c rune) bool { return (c < '0' || c > '9') && c != '.' })
	if i <= 0 {
		return 0, fmt.Errorf("not a size")
	}
	n, err := strconv.ParseFloat(s[:i], 64)
	unit, ok := sizeUnits[s[i:]]
	if err != nil || !ok {
		return 0, fmt.Errorf("not a size")
	}
	return int64(n * unit), nil
}

// size prints bytes in MiB, the unit memory limits are usually written in.
func size(n int64) string {
	return strconv.FormatInt(n>>20, 10) + "MiB"
}

// checkCPUs refuses a CPU cap above the CPUs docker sees on this server, which `docker run` would
// refuse only after a stop-first deploy stopped the running copy. The config cannot know: the same
// boks.yml goes to servers of different sizes.
func checkCPUs(ctx context.Context, r remote.Runner, cfg *config.Config) error {
	if cfg.CPUs == "" {
		return nil
	}
	out, err := r.Run(ctx, "docker", "info", "--format", "{{.NCPU}}")
	if err != nil {
		return fmt.Errorf("reading the server's CPUs for cpus: %w", err)
	}
	n, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil || n < 1 {
		return fmt.Errorf("reading the server's CPUs for cpus: unexpected answer %q", out)
	}
	if want, _ := strconv.ParseFloat(cfg.CPUs, 64); want > float64(n) {
		return fmt.Errorf("cpus: %s is more than the %d CPUs of this server, and docker would refuse the container", cfg.CPUs, n)
	}
	return nil
}

// UnbanProxy lifts the ban of one address in the running proxy (proxy.Unban), under the server's
// admission lock — an upgrade swapping the proxy holds it, and an unban in the middle of a swap would
// reach the proxy on its way out — and in the server's journal, the address and what was lifted. The
// entry is one closed line written after the answer (release.Record): an unban leaves nothing a later
// run would have to finish, so it is never the open entry `boks server status` names — the one a cut
// upgrade or apply left stays named, and none it closes. An answer lost on the way back is journaled
// failed, the ban possibly lifted: a repeat says which.
func UnbanProxy(ctx context.Context, r remote.Runner, log io.Writer, a netip.Addr, o Options) (proxy.Unbanned, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	adm, err := admit(ctx, r, log, proxyHolder, o)
	if err != nil {
		return proxy.Unbanned{}, err
	}
	defer adm.release(ctx)
	started := o.Now()
	u, err := proxy.Unban(ctx, r, a)
	if jerr := release.Record(context.WithoutCancel(ctx), r, serverJournal, unbanAction, "", a.String(), unbanResult(u, err), started, o.Now()); jerr != nil {
		fmt.Fprintf(log, "warning: could not journal the unban: %v\n", jerr)
	}
	return u, err
}

const unbanAction = "proxy unban"

// unbanResult is the journal's word for an unban: the bans lifted, "no ban" when there was none.
func unbanResult(u proxy.Unbanned, err error) string {
	switch {
	case err != nil:
		return "failed"
	case u.Rule && u.Trap:
		return "ok: rule and trap"
	case u.Rule:
		return "ok: rule"
	case u.Trap:
		return "ok: trap"
	}
	return "ok: no ban"
}
