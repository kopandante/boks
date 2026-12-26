package deploy

// The server's own policy (server.yml): applied, rolled back and reported per server, under the
// admission lock every run that reloads the proxy takes.

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kopandante/boks/internal/config"
	"github.com/kopandante/boks/internal/proxy"
	"github.com/kopandante/boks/internal/release"
	"github.com/kopandante/boks/internal/remote"
)

// serverJournal is the journal the server's runs keep, as an app keeps its own: release.Dir of it is
// proxy.ServerDir, out of every app's namespace.
const serverJournal = "_server"

// CheckRevision says whether a server running cur takes a policy of revision next — and refuses
// before anything changes: the next edit is the one after the highest revision the server ever applied,
// and the revision it runs, with the same policy, is a run to repeat. A server that never applied a
// policy takes any revision, as a server joining the fleet must.
func CheckRevision(cur, next proxy.Policy) error {
	switch {
	case next.Revision == cur.Revision && proxy.SamePolicy(cur, next):
		return nil
	case cur.Floor == 0 || next.Revision == cur.Floor+1:
		return nil
	case next.Revision <= cur.Floor:
		return fmt.Errorf("server.yml is revision %d, but this server has applied up to %d and runs %d: "+
			"an older file, or another edit made from the same revision; nothing was changed", next.Revision, cur.Floor, cur.Revision)
	}
	return fmt.Errorf("server.yml is revision %d, but this server takes %d next: a revision grows by one; nothing was changed",
		next.Revision, cur.Floor+1)
}

// CheckGateTransition refuses a change of the policy that would leave a site without the token check
// once its own is gone: a group whose site no longer checks (site_gate off) in cur must be, in next —
// matched by app — still in enforce with site_gate off. Otherwise a rollback to an older revision or an
// apply of a file with mode log, off or no gate at all would quietly open the site's API. force lifts
// this refusal alone, for the emergency it is meant for. It is asked twice: before anything changes on
// any server, and again under the admission lock against the policy read there — another apply may
// have changed the server in between.
func CheckGateTransition(cur, next proxy.Policy, force bool) error {
	if force {
		return nil
	}
	curGroups, err := proxy.GateGroups(cur)
	if err != nil {
		return err
	}
	nextGroups, err := proxy.GateGroups(next)
	if err != nil {
		return err
	}
	for _, c := range curGroups {
		if !c.SiteGateOff() {
			continue
		}
		i := slices.IndexFunc(nextGroups, func(n proxy.GateGroup) bool { return n.App == c.App })
		switch {
		case i < 0:
			return fmt.Errorf("gate: %s no longer checks the token itself (site_gate off), and revision %d has no gate group for it: "+
				"its API would be open; nothing was changed (--force for an emergency)", c.App, next.Revision)
		case nextGroups[i].Mode != "enforce" || !nextGroups[i].SiteGateOff():
			return fmt.Errorf("gate: %s no longer checks the token itself (site_gate off), and revision %d puts its group in mode %s, site_gate %s: "+
				"its API would go unchecked; nothing was changed (--force for an emergency)", c.App, next.Revision, nextGroups[i].Mode, siteGate(nextGroups[i]))
		}
	}
	return nil
}

func siteGate(g proxy.GateGroup) string {
	if g.SiteGateOff() {
		return "off"
	}
	return "on"
}

// ApplyServer makes next the server's policy, when CheckRevision and CheckGateTransition let it.
func ApplyServer(ctx context.Context, r remote.Runner, log io.Writer, next proxy.Policy, o Options) error {
	return withServer(ctx, r, log, o, "server apply", func(cur proxy.Policy) (proxy.Policy, error) {
		if err := CheckRevision(cur, next); err != nil {
			return next, err
		}
		if err := CheckGateTransition(cur, next, o.Force); err != nil {
			return next, err
		}
		next.Floor = max(cur.Floor, next.Revision)
		return next, nil
	})
}

// CheckApply asks a server, before anything changes on any server of the file, whether it takes next.
func CheckApply(ctx context.Context, r remote.Runner, next proxy.Policy, force bool) error {
	if _, err := policyProxy(ctx, r); err != nil {
		return err
	}
	cur, err := proxy.ReadPolicy(ctx, r)
	if err != nil {
		return err
	}
	if err := CheckRevision(cur, next); err != nil {
		return err
	}
	if err := CheckGateTransition(cur, next, force); err != nil {
		return err
	}
	if err := proxy.CheckBan(ctx, r, next); err != nil {
		return err
	}
	if err := proxy.CheckKeys(ctx, r, next); err != nil {
		return err
	}
	if err := proxy.CheckGate(ctx, r, next); err != nil {
		return err
	}
	return proxy.CheckEgress(ctx, r, next)
}

// RollbackServer puts back the policy of an earlier revision from the server's history. The floor
// stays: a file of a revision the rollback undid is still refused, and the next edit is the one
// after the highest ever applied.
func RollbackServer(ctx context.Context, r remote.Runner, log io.Writer, rev int, o Options) error {
	return withServer(ctx, r, log, o, "server rollback", func(cur proxy.Policy) (proxy.Policy, error) {
		p, err := policyOfRevision(ctx, r, rev)
		if err != nil {
			return p, err
		}
		p.Revision, p.Floor = rev, cur.Floor
		return p, CheckGateTransition(cur, p, o.Force)
	})
}

// CheckServerRollback asks a server, before anything changes on any server of the file, whether it has rev
// to go back to: a server that joined the fleet later never applied it.
func CheckServerRollback(ctx context.Context, r remote.Runner, rev int, force bool) error {
	if _, err := policyProxy(ctx, r); err != nil {
		return err
	}
	p, err := policyOfRevision(ctx, r, rev)
	if err != nil {
		return err
	}
	cur, err := proxy.ReadPolicy(ctx, r)
	if err != nil {
		return err
	}
	p.Revision = rev
	if err := proxy.CheckCATerm(p, time.Now()); err != nil {
		return fmt.Errorf("revision %d: %w", rev, err)
	}
	if err := CheckGateTransition(cur, p, force); err != nil {
		return err
	}
	if err := proxy.CheckBan(ctx, r, p); err != nil {
		return err
	}
	if err := proxy.CheckKeys(ctx, r, p); err != nil {
		return err
	}
	if err := proxy.CheckGate(ctx, r, p); err != nil {
		return err
	}
	if err := proxy.CheckEgress(ctx, r, p); err != nil {
		return err
	}
	// The server's own boks reads the revision, so that no server refuses it halfway down the list.
	return proxy.CheckServerBoks(ctx, r, p)
}

func policyOfRevision(ctx context.Context, r remote.Runner, rev int) (proxy.Policy, error) {
	p, ok, err := proxy.History(ctx, r, rev)
	if err == nil && !ok {
		err = fmt.Errorf("this server never applied revision %d; nothing was changed", rev)
	}
	// A revision applied before boks cut Cloudflare's Worker address out of the trusted ranges (#142)
	// trusts it whole; rolled back to, it trusts what apply would write now (boks#144). Cut to nothing,
	// the built config trusts no proxy, as with none written.
	if p.TrustedProxies != nil {
		p.TrustedProxies = config.WithoutWorker(p.TrustedProxies)
	}
	return p, err
}

// policyProxy says whether the server's proxy runs. A policy is refused where kamal-proxy still serves:
// it would be written for a Caddy that is not there and reported applied while no request is filtered.
// Where no proxy runs yet, the policy is what Caddy loads when it starts.
func policyProxy(ctx context.Context, r remote.Runner) (running bool, err error) {
	state, kind, err := proxy.State(ctx, r)
	if err != nil {
		return false, err
	}
	if state != "" && kind != proxy.Kind {
		return false, fmt.Errorf("%w; nothing was changed", proxy.NotCaddy())
	}
	return state == "running", nil
}

// withServer runs one change of the server's policy: under the admission lock, between a journal
// entry's start and its close, with the previous entry reported if a run left it open.
func withServer(ctx context.Context, r remote.Runner, log io.Writer, o Options, action string, decide func(proxy.Policy) (proxy.Policy, error)) error {
	if o.Now == nil {
		o.Now = time.Now
	}
	adm, err := admit(ctx, r, log, proxyHolder, o)
	if err != nil {
		return err
	}
	defer adm.release(ctx)
	running, err := policyProxy(ctx, r)
	if err != nil {
		return err
	}
	cur, err := proxy.ReadPolicy(ctx, r)
	if err != nil {
		return err
	}
	next, err := decide(cur)
	if err != nil {
		return err
	}
	// The server's own boks reads next before anything changes: refused only by the load in SetPolicy,
	// it would leave the proxy Reshape made for next serving the policy put back.
	if err := proxy.CheckServerBoks(ctx, r, next); err != nil {
		return err
	}
	// The policy goes to the proxy under the proxy's name, and the visitors must be its.
	if err := proxy.Settle(ctx, r, log); err != nil {
		return fmt.Errorf("%w; the policy was not changed", err)
	}
	op, err := beginServer(ctx, r, log, o, action, strconv.Itoa(cur.Revision), strconv.Itoa(next.Revision))
	if err != nil {
		return err
	}
	// The container first — a port is published only when it is created — then the policy that
	// listens on it. A failed swap leaves the old proxy serving the old policy.
	if err := proxy.Reshape(ctx, r, log, next); err != nil {
		finish(ctx, r, log, serverJournal, op, "failed", o.Now())
		return err
	}
	// An interrupt no longer stops the run: the proxy may publish next's egress port already, and the old
	// policy would leave it listening on the one before.
	ctx = context.WithoutCancel(ctx)
	if err := proxy.SetPolicy(ctx, r, log, next); err != nil {
		finish(ctx, r, log, serverJournal, op, "failed", o.Now())
		return err
	}
	// The stand-in of Reshape's swap may not have gone, and it has the policy before next.
	if err := proxy.Settle(ctx, r, log); err != nil {
		finish(ctx, r, log, serverJournal, op, "failed", o.Now())
		return fmt.Errorf("revision %d is written, but may not be what the visitors are served by: %w", next.Revision, err)
	}
	finish(ctx, r, log, serverJournal, op, "ok", o.Now())
	fmt.Fprintf(log, "server policy: revision %d (%d blocks, %d allows)\n", next.Revision, len(next.Block), len(next.Allow))
	if e := next.Egress; e != nil {
		fmt.Fprintf(log, "  egress proxy on port %d for %s\n", e.Port, strings.Join(e.Allow, ", "))
	}
	if line := proxy.TrustedString(next); line != "" {
		fmt.Fprintf(log, "  %s\n", line)
	}
	if b := next.Ban; b != nil {
		fmt.Fprintf(log, "  %s\n", b)
	}
	if line := proxy.GateString(next); line != "" {
		fmt.Fprintf(log, "  %s\n", line)
	}
	if !running {
		fmt.Fprintf(log, "  %s is not running on this server: nothing is filtered until it starts and loads this policy\n", proxy.Container)
	}
	return nil
}

// beginServer opens an entry in the server's journal, and closes as abandoned the one a cut run left
// open: `boks server status` names the newest open entry, and one left open would be named forever.
func beginServer(ctx context.Context, r remote.Runner, log io.Writer, o Options, action, from, to string) (string, error) {
	if open, err := release.Unfinished(ctx, r, serverJournal); err == nil && open != nil {
		fmt.Fprintf(log, "warning: %s started %s and never finished; this run replaces it\n", open.Action, open.StartedAt.Format(time.RFC3339))
		finish(ctx, r, log, serverJournal, open.Op, "abandoned", o.Now())
	}
	return release.Begin(ctx, r, serverJournal, action, from, to, o.Now())
}

// ServerStatus is what a server applies, the run that changed it and never finished, if any, and what
// of the running proxy the policy does not see (proxy.Drift).
func ServerStatus(ctx context.Context, r remote.Runner) (proxy.Policy, *release.Entry, []string, error) {
	p, err := proxy.ReadPolicy(ctx, r)
	if err != nil {
		return p, nil, nil, err
	}
	open, err := release.Unfinished(ctx, r, serverJournal)
	if err != nil {
		return p, nil, nil, err
	}
	// The policy is the answer; a proxy that cannot be compared with it — docker down, a hosts file gone
	// — is a line of the report, not the end of it.
	drift, err := proxy.Drift(ctx, r, p)
	if err != nil {
		drift = append(drift, fmt.Sprintf("could not compare the running proxy with the policy: %v", err))
	}
	return p, open, drift, nil
}
