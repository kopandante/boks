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
	network    bool // the app's network is there
	proxyOn    bool // and the proxy is on it
	cron       bool // the crontab has the app's jobs
	files      []string
	kept       []string // what else lies in the app's directory
	volumes    []string
}

// stateFiles are what boks keeps in an app's directory and a removal deletes, besides the env files.
// The journal stays as the record of what was done, and the list of images so that a later deploy of
// the app still prunes the ones it left.
var stateFiles = []string{"releases", "files", "jobs", "current", "serving", "crontab", "crontab.new", "boks-job"}

// goes says whether a removal of app deletes the entry name of its directory. By name rather than the
// directory whole: an operator may keep a container's data under .boks.
func goes(app, name string) bool {
	name = strings.TrimSuffix(name, ".tmp") // an upload cut before its rename (remote.UploadAtomic)
	return slices.Contains(stateFiles, name) || strings.HasPrefix(name, app+"-") && strings.HasSuffix(name, ".env")
}

func (p removal) empty() bool {
	return len(p.routes) == 0 && !p.lags && len(p.containers) == 0 && !p.network && !p.cron && len(p.files) == 0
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
	for _, f := range p.files {
		fmt.Fprintf(w, "  %s\n", f)
	}
	if slices.Contains(p.files, path.Join(appsDir, p.app)) {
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
	if err := lock(ctx, r, app); err != nil {
		return err
	}
	defer unlock(context.WithoutCancel(ctx), r, log, app)
	adm, err := admit(ctx, r, log, app, o)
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
	op, err := beginOperation(ctx, r, log, cfg, removeAction, "", o.Now())
	if err != nil {
		return err
	}
	if err := p.run(ctx, r, log, cfg, o); err != nil {
		return fmt.Errorf("%w\n%s may be removed in part: `boks rm %s --confirm %s` again goes on from here", err, app, app, app)
	}
	finish(ctx, r, log, app, op.id, "ok", o.Now())
	fmt.Fprintf(log, "%s is removed from this server\n", app)
	p.printVolumes(log)
	return nil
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
	if len(p.files) > 0 {
		fmt.Fprintln(log, "removing the env files and the release snapshots")
		if _, err := r.Run(ctx, append([]string{"rm", "-rf"}, p.files...)...); err != nil {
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

// findFiles reads the app's directory, and whether server.yml put the app's boks.yml, environment and
// token on this server. Those go too: they hold its secrets, and the site's CI would deploy the app
// again with them (deploy-hook).
func (p *removal) findFiles(ctx context.Context, r remote.Runner) error {
	dir, own := release.Dir(p.app), path.Join(appsDir, p.app)
	d := remote.Quote(dir)
	// A line with a slash is no file's name.
	out, err := r.Run(ctx, "sh", "-c", "if [ -d "+d+" ]; then ls -1A "+d+" || exit 1; fi; "+
		"if [ -s "+d+"/crontab ]; then echo /cron; fi; if [ -d "+remote.Quote(own)+" ]; then echo /apps; fi")
	if err != nil {
		return fmt.Errorf("reading %s: %w", dir, err)
	}
	for _, f := range strings.Split(out, "\n") {
		switch {
		case f == "":
		case f == "/cron":
			p.cron = true
		case f == "/apps":
			p.files = append(p.files, own)
		case goes(p.app, f):
			p.files = append(p.files, path.Join(dir, f))
		default:
			p.kept = append(p.kept, f)
		}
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
