package deploy

import (
	"context"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/kopandante/boks/internal/config"
	"github.com/kopandante/boks/internal/proxy"
	"github.com/kopandante/boks/internal/release"
	"github.com/kopandante/boks/internal/remote"
)

// removal is what `boks rm` finds of an app on a server: what goes, and what stays.
type removal struct {
	app    string
	routes []proxy.Route
	// lags says the proxy runs a config behind the routes on file: a run was cut between the two.
	lags       bool
	proxyUp    bool // the proxy is running, so it may hold requests to the app's copies
	containers []string
	network    bool     // the app's network is there
	proxyOn    bool     // and the proxy is on it
	cron       bool     // the crontab has the app's jobs
	files      []string // files boks wrote, each by its own path
	trees      []string // directories a release has to itself
	dirs       []string // directories of boks's that hold nothing else, removed once empty
	served     bool     // server.yml put the app's files on this server
	kept       []string // what else lies in those directories
	volumes    []string
}

// stateFiles are the files boks keeps in an app's directory beside those of a release, and serverFiles
// those `boks server apply` writes for it. The journal is not among them: it stays as the record of what
// was done; nor is the list of images, by which a later deploy of the app prunes the ones it left.
var (
	stateFiles  = append(withTmp("current", "serving", "crontab", "boks-job"), "crontab.new")
	serverFiles = withTmp("boks.yml", "env", "registry.token")
)

// withTmp adds to each name the one an upload cut before its rename leaves (remote.UploadAtomic).
func withTmp(names ...string) []string {
	for _, n := range slices.Clone(names) {
		names = append(names, n+".tmp")
	}
	return names
}

func (p removal) empty() bool {
	return len(p.routes) == 0 && !p.lags && len(p.containers) == 0 && !p.network && !p.cron &&
		len(p.files) == 0 && len(p.trees) == 0 && len(p.dirs) == 0
}

// print says what goes and what stays.
func (p removal) print(w io.Writer) {
	if p.empty() {
		fmt.Fprintf(w, "nothing of %s to remove on this server\n", p.app)
		p.printVolumes(w)
		return
	}
	fmt.Fprintf(w, "to remove of %s:\n", p.app)
	for _, rt := range p.routes {
		fmt.Fprintf(w, "  route %s%s → %s\n", rt.Host, rt.Path, rt.Dial)
	}
	if p.lags {
		fmt.Fprintln(w, "  proxy config: behind the routes on file, reloaded with them")
	}
	if p.cron {
		fmt.Fprintf(w, "  cron: the jobs of %s\n", p.app)
	}
	for _, c := range p.containers {
		fmt.Fprintf(w, "  container %s\n", c)
	}
	if p.network {
		fmt.Fprintf(w, "  network %s\n", config.AppNetwork(p.app))
	}
	for _, f := range slices.Concat(p.files, p.trees, p.dirs) {
		fmt.Fprintf(w, "  %s\n", f)
	}
	if p.served {
		fmt.Fprintf(w, "take %s out of server.yml as well, or the next `boks server apply` writes its files here again\n", p.app)
	}
	if len(p.kept) > 0 {
		fmt.Fprintf(w, "left in %s: %s\n", release.Dir(p.app), strings.Join(p.kept, ", "))
	}
	p.printVolumes(w)
}

func (p removal) printVolumes(w io.Writer) {
	if len(p.volumes) == 0 {
		fmt.Fprintln(w, "volumes: none")
		return
	}
	fmt.Fprintln(w, "volumes, which stay with their data:")
	rm := "docker volume rm"
	for _, v := range p.volumes {
		fmt.Fprintf(w, "  %s\n", v)
		rm += " " + remote.Quote(v)
	}
	fmt.Fprintf(w, "to delete that data for good, once the app is removed, run on this server:\n  %s\n", rm)
}

// CheckRemove prints what Remove would take off this server and what would stay, changing nothing, or
// says why it would refuse.
func CheckRemove(ctx context.Context, r remote.Runner, log io.Writer, app string) error {
	p, err := findRemoval(ctx, r, app)
	if err != nil {
		return err
	}
	p.print(log)
	return nil
}

// Remove takes cfg's app off the server: its routes, its cron jobs, its containers, its network, its
// env files and release snapshots. Its volumes stay. The routes go first, so the proxy never sends to a
// copy that is stopped.
//
// The app's lock and the server's admission lock are held from the check to the end: a deploy that
// `uses` this app joins its network under the admission lock, and one let in between would lose the app
// it had just found healthy.
//
// Nothing is undone when a step fails or the run is cut: what is found is read from the server each
// time, so a run after it goes on from there. The journal entry stays open until one gets to the end.
func Remove(ctx context.Context, r remote.Runner, log io.Writer, cfg *config.Config, o Options) error {
	if o.Now == nil {
		o.Now = time.Now
	}
	app := cfg.App
	mine, err := lock(ctx, r, log, app)
	if err != nil {
		return err
	}
	defer unlock(context.WithoutCancel(ctx), r, log, app, mine)
	o.appLock = mine
	// Counted before the admission lock is taken, whose token says the term. Under the app's lock no run adds one.
	boxes, err := inventory(ctx, r)
	if err != nil {
		return err
	}
	copies := 0
	for _, b := range boxes {
		if b.owner == app {
			copies++
		}
	}
	adm, err := admitFor(ctx, r, log, app, removeHold(cfg, copies), o)
	if err != nil {
		return err
	}
	defer adm.release(ctx)
	p, err := findRemoval(ctx, r, app)
	if err != nil {
		return err
	}
	// Printed before the first change: once a container is gone, nothing on the server says any more which
	// volumes outside the app's names it had.
	p.print(log)
	if p.empty() {
		// A run cut just before its last line left the entry open, with nothing else to do.
		open, err := release.Unfinished(ctx, r, app)
		if err != nil {
			return fmt.Errorf("the operation journal could not be read: %w", err)
		}
		if open != nil && open.Action == removeAction {
			finish(ctx, r, log, app, open.Op, "ok", o.Now())
		}
		return nil
	}
	if err := adm.confirm(ctx, o); err != nil {
		return fmt.Errorf("%w\nnothing of %s was removed", err, app)
	}
	op, err := beginOperation(ctx, r, log, cfg, removeAction, "", o.Now())
	if err != nil {
		return err
	}
	if err := p.run(ctx, r, log, cfg, o); err != nil {
		return fmt.Errorf("%w\n%s may be removed in part: `%s` again goes on from here", err, app, RemoveCommand(cfg))
	}
	finish(ctx, r, log, app, op.id, "ok", o.Now())
	fmt.Fprintf(log, "%s is removed from this server\n", app)
	p.printVolumes(log)
	return nil
}

// RemoveCommand is the command that removes cfg's app, for the advice in a message. It names the config it
// was read from: beside another boks.yml of the same app, the command without it removes the app from
// that one's servers.
func RemoveCommand(cfg *config.Config) string {
	return fmt.Sprintf("boks -f %s rm %s --confirm %s", remote.Quote(cfg.Path), cfg.App, cfg.App)
}

const removeAction = "rm"

// run removes what was found. The files go last: until then they say what the app was.
func (p removal) run(ctx context.Context, r remote.Runner, log io.Writer, cfg *config.Config, o Options) error {
	if len(p.routes) > 0 || p.lags {
		fmt.Fprintf(log, "proxy: removing the routes of %s\n", p.app)
		if _, err := proxy.SetRoutes(ctx, r, log, p.app, nil); err != nil {
			return fmt.Errorf("removing the routes of %s: %w", p.app, err)
		}
	}
	if err := applySchedules(ctx, r, log, &config.Config{App: p.app}); err != nil {
		return err
	}
	// Asked after a cut run as well, whose routes went before it could wait.
	if p.proxyUp && len(p.containers) > 0 {
		drain(ctx, r, log, cfg, p.containers, o.Poll)
	}
	for _, c := range p.containers {
		fmt.Fprintf(log, "remove %s\n", c)
		if _, err := r.Run(ctx, "docker", "stop", c); err != nil {
			return fmt.Errorf("stopping %s: %w", c, err)
		}
		// Without -v, unlike a deploy retiring an old copy: an anonymous volume of the last copy may hold the
		// only data there is.
		if _, err := r.Run(ctx, "docker", "rm", c); err != nil {
			return fmt.Errorf("removing %s: %w", c, err)
		}
	}
	n := config.AppNetwork(p.app)
	if p.proxyOn {
		if err := proxy.Disconnect(ctx, r, log, n); err != nil {
			return fmt.Errorf("taking the proxy off network %s: %w", n, err)
		}
	}
	if p.network {
		fmt.Fprintf(log, "removing network %s\n", n)
		if _, err := r.Run(ctx, "docker", "network", "rm", n); err != nil {
			return fmt.Errorf("removing network %s: %w", n, err)
		}
	}
	// In this order: the logs of a job are known as its by the release that has the job, so they go before
	// that release's directory does, and a run cut between the two still finds them.
	fmt.Fprintln(log, "removing the env files and the release snapshots")
	for _, c := range []struct{ cmd, paths []string }{{[]string{"rm", "-f"}, p.files}, {[]string{"rm", "-rf"}, p.trees}, {[]string{"rmdir"}, p.dirs}} {
		if len(c.paths) == 0 {
			continue
		}
		if _, err := r.Run(ctx, slices.Concat(c.cmd, c.paths)...); err != nil {
			return fmt.Errorf("removing the files of %s: %w", p.app, err)
		}
	}
	return nil
}

// findRemoval reads what the server has of app, and refuses a removal that would take what is not the
// app's or cut off an app that uses it.
func findRemoval(ctx context.Context, r remote.Runner, app string) (removal, error) {
	p := removal{app: app}
	n := config.AppNetwork(app)
	refuse := func(why string, a ...any) (removal, error) {
		return removal{}, fmt.Errorf(why+"; nothing of %s was removed", append(a, app)...)
	}
	owner, exists, err := networkOwner(ctx, r, n)
	if err != nil {
		return removal{}, err
	}
	if exists && owner != app {
		return refuse("network %s was not made by boks for %s (its boks.app label is %q)", n, app, owner)
	}
	p.network = exists
	boxes, err := inventory(ctx, r)
	if err != nil {
		return removal{}, err
	}
	var users []string
	for _, b := range boxes {
		switch {
		case b.owner == app:
			p.containers = append(p.containers, b.name)
		case !b.on(n):
		case b.name == proxy.Container:
			p.proxyOn = true
		default:
			// Stopped ones too: a copy that comes back needs the network it was made with.
			users = append(users, b.owner+" ("+b.name+")")
		}
	}
	if len(users) > 0 {
		slices.Sort(users)
		return refuse("%s is used by %s, on its network %s: remove them, or deploy them without %s in `uses`, first",
			app, strings.Join(users, ", "), n, app)
	}
	state, kind, err := proxy.State(ctx, r)
	if err != nil {
		return removal{}, err
	}
	if state != "" && kind != proxy.Kind {
		return removal{}, proxy.NotCaddy()
	}
	p.proxyUp = state == "running"
	fs, err := proxy.Fragments(ctx, r)
	if err != nil {
		return removal{}, err
	}
	p.routes = proxy.Of(fs, app)
	if p.lags, err = proxy.Lags(ctx, r, fs); err != nil {
		return removal{}, err
	}
	if err := p.findFiles(ctx, r); err != nil {
		return removal{}, err
	}
	p.volumes, err = appVolumes(ctx, r, app, p.containers)
	return p, err
}

// listFiles prints a line "<kind> <path>" for each entry of the directories $@: d a directory, f a regular
// file, p a pipe, o anything else, a link above all. It does not look into what it lists: a container's
// data there may not be readable. A directory that is a link is not boks's and is not listed;
// of the app's own, $1, it says so.
const listFiles = `[ ! -L "$1" ] || { echo link; exit 0; }
for d in "$@"; do
	[ -d "$d" ] && [ ! -L "$d" ] || continue
	find "$d" -mindepth 1 -maxdepth 1 \( -type d -exec printf 'd %s\n' {} + -o -type f -exec printf 'f %s\n' {} + \
		-o -type p -exec printf 'p %s\n' {} + -o -exec printf 'o %s\n' {} + \) || exit 1
done
for f in "$1"/jobs/*/*.sh; do [ ! -f "$f" ] || printf 'job %s\n' "$f"; done
[ ! -s "$1/crontab" ] || echo cron
[ ! -d "$5" ] || [ -L "$5" ] || echo served`

// findFiles sorts what lies in the app's directories into what boks wrote, which goes, and the rest, which
// stays and is named: an operator may keep a container's data there, or an env file of their own. An
// entry is boks's when its whole name and its kind are those boks gives; a directory goes only when
// nothing else is in it. The files server.yml put on this server go too: they hold the app's secrets, and
// the site's CI would deploy the app again with them (deploy-hook).
func (p *removal) findFiles(ctx context.Context, r remote.Runner) error {
	dir, own := release.Dir(p.app), path.Join(appsDir, p.app)
	releases, files, jobs := path.Join(dir, "releases"), path.Join(dir, "files"), path.Join(dir, "jobs")
	out, err := r.Run(ctx, "sh", "-c", listFiles, "boks-list", dir, releases, files, jobs, own)
	if err != nil {
		return fmt.Errorf("reading %s: %w", dir, err)
	}
	if out == "link" {
		return fmt.Errorf("%s is a link, and what it leads to is not boks's to remove: put the directory itself there, or remove the link; "+
			"nothing of %s was removed", dir, p.app)
	}
	id := release.IDForm(p.app)
	var entries [][2]string
	logs := map[string]bool{} // what boks-job keeps for the jobs of the releases here
	for _, line := range strings.Split(out, "\n") {
		kind, f, _ := strings.Cut(line, " ")
		switch kind {
		case "cron":
			p.cron = true
		case "served":
			p.served = true
		case "job":
			if id.MatchString(path.Base(path.Dir(f))) {
				job := strings.TrimSuffix(path.Base(f), ".sh")
				for _, ext := range []string{".log", ".log.1", ".lock", ".out"} {
					logs[job+ext] = true
				}
			}
		case "d", "f", "p", "o":
			entries = append(entries, [2]string{kind, f})
		}
	}
	found, holds := []string{}, map[string]bool{} // boks's directories here, and those with something else in them
	for _, e := range entries {
		kind, f := e[0], e[1]
		in, name := path.Split(f)
		in = path.Clean(in)
		plain := strings.TrimSuffix(name, ".tmp")
		file, tree := false, false
		switch in {
		case dir:
			if kind == "d" && (f == releases || f == files || f == jobs) {
				found = append(found, f)
				continue
			}
			env, isEnv := strings.CutSuffix(plain, ".env")
			file = kind == "f" && (slices.Contains(stateFiles, name) || isEnv && id.MatchString(env))
		case releases:
			snapshot, isJSON := strings.CutSuffix(plain, ".json")
			file = kind == "f" && isJSON && id.MatchString(snapshot)
		case files:
			tree = kind == "d" && id.MatchString(name)
		case jobs:
			tree = kind == "d" && id.MatchString(name)
			// The output is a pipe while a job runs.
			file = (kind == "f" || kind == "p") && logs[name]
		case own:
			file = kind == "f" && slices.Contains(serverFiles, name)
		}
		switch {
		case file:
			p.files = append(p.files, f)
		case tree:
			p.trees = append(p.trees, f)
		default:
			holds[in] = true
			p.kept = append(p.kept, strings.TrimPrefix(f, dir+"/"))
		}
	}
	if p.served {
		found = append(found, own)
	}
	for _, d := range found {
		if !holds[d] {
			p.dirs = append(p.dirs, d)
		}
	}
	for _, l := range [][]string{p.files, p.trees, p.dirs, p.kept} {
		slices.Sort(l)
	}
	return nil
}

// appVolumes are the volumes of app: those under its name — a dot ends it, so `app` does not list
// `app-web`'s — and those its containers mount besides, such as an anonymous one an image declares.
func appVolumes(ctx context.Context, r remote.Runner, app string, containers []string) ([]string, error) {
	prefix := volumeName(app, "")
	out, err := r.Run(ctx, "docker", "volume", "ls", "--quiet", "--filter", "name=^"+regexp.QuoteMeta(prefix))
	if err != nil {
		return nil, fmt.Errorf("listing the volumes of %s: %w", app, err)
	}
	var vs []string
	for _, v := range strings.Fields(out) {
		if strings.HasPrefix(v, prefix) {
			vs = append(vs, v)
		}
	}
	if len(containers) > 0 {
		out, err := r.Run(ctx, append([]string{"docker", "container", "inspect", "--format",
			`{{range .Mounts}}{{if eq .Type "volume"}}{{println .Name}}{{end}}{{end}}`}, containers...)...)
		if err != nil {
			return nil, fmt.Errorf("listing the volumes of %s: %w", app, err)
		}
		vs = append(vs, strings.Fields(out)...)
	}
	slices.Sort(vs)
	return slices.Compact(vs), nil
}
