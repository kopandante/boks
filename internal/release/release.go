// Package release remembers what was deployed. A successful deploy removes the previous
// container, and with it every trace of the version that worked: image, ports, volumes, the
// environment it was given. Swarm keeps that in its raft state and rolls back for free; on plain
// containers it has to be written down, or `rollback` can only guess from a tag and an operation
// interrupted halfway cannot be told from one that finished.
//
// Storage is files on the server, one JSON document per release. When boksd arrives the index
// moves into SQLite beside it; the snapshot format is what has to survive that move, so it is
// plain data with no server-side interpretation.
package release

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/kopandante/boks/internal/config"
	"github.com/kopandante/boks/internal/remote"
)

// FormatVersion is written into every snapshot. The format is what has to outlive the move to
// boksd, so a reader must be able to tell which shape it is looking at before it trusts a field.
// Version 2 added the memory limit and the replace mode. A version 1 snapshot reads as what it ran:
// no limit, and the replace mode its shape implied. Version 3 added the networks the container
// joined, with the aliases it answered to there; an older snapshot names the one network every app
// shared then. Version 4 added the apps the release used, whose networks it joined: a boks that
// does not know them would put the release back without checking that they are there. Version 5
// added the health check the config gave the container: a boks that drops it would bring a release
// of a stock image back with no health check, and refuse it or leave its consumers unable to tell it
// answers. An older snapshot reads as what it ran: the image's own HEALTHCHECK, if any. Version 6
// added the files mounted into the container: a boks that drops them would bring a release back
// without its configuration files, and the container would start on whatever the image ships.
// Version 7 added the command and the stop signal: without them a release of a stock image (redis
// started with a password) would come back running the image's own CMD. Version 8 added the
// schedules: a boks that drops them would leave cron running the jobs of the release rolled back from.
// Version 9 lets a port carry a path, a path rewrite and header changes: a boks that drops them
// would route a rolled-back release's paths to the whole host, without its header rules.
// Version 10 added the ports published on private addresses of the host (listen): a boks that drops
// them would bring a database back unreachable from the servers of its clients. Version 11 added the
// memory reservation: a boks that drops it would admit the next deploys beside a rolled-back release
// as if it could still grow to its whole limit, and the release would run without its soft limit.
// Version 12 added the CPU and pids limits: a boks that drops them would bring a release back with
// no CPU cap and the default pids limit, whatever it ran with. An older snapshot reads as no CPU cap,
// and its pids limit is today's config's: it ran with none boks set. Version 13 added the stop timeout:
// a boks that drops it would stop a rolled-back release after docker's 10s, killing its drain. A snapshot
// without one is still written as 12 (Save): a boks of the previous version reads it, so an app that never
// sets stop_timeout keeps working with a pinned older boks (CI) beside a newer one.
const FormatVersion = 13

// Snapshot is what a release ran: the image and the digest actually pulled, its ports with their
// routes (hosts, TLS, the certificate's domains), volumes, network and environment file — enough
// to run it again without consulting the current config.
type Snapshot struct {
	Version int           `json:"version"`
	ID      string        `json:"id"`
	App     string        `json:"app"`
	Image   string        `json:"image"`
	Tag     string        `json:"tag"`
	Digest  string        `json:"digest,omitempty"`
	Ports   []config.Port `json:"ports"`
	Volumes []string      `json:"volumes"`
	// TLS says whether the hosts were served with TLS. Every boks has written it; nil is a snapshot that
	// lost it, which a rollback does not take for plain HTTP (boks#223).
	TLS *bool `json:"tls"`
	// CertDomains are the domains of the certificate the routes were deployed with; a host they
	// cover was routed at that certificate rather than at the proxy's automatic HTTPS.
	CertDomains []string `json:"cert_domains,omitempty"`
	// Networks are the networks the container joined, the one it was started on first, with the
	// aliases it answered to in each. Empty before version 3.
	Networks []config.Network `json:"networks,omitempty"`
	// Uses are the apps the release reached, each on its own network, named in Networks after the
	// app's own. Empty before version 4.
	Uses []string `json:"uses,omitempty"`
	// Network is the network every app shared before version 3, which ran the container on it; a
	// newer snapshot leaves it empty and names its networks in Networks.
	Network string `json:"network,omitempty"`
	EnvPath string `json:"env_path,omitempty"`
	// Memory is the hard limit the release ran with, in the config's format; empty is none.
	Memory string `json:"memory,omitempty"`
	// MemoryReservation is the soft limit the release ran with, which the memory check counts in place
	// of the limit; empty when it had none, and before version 11.
	MemoryReservation string `json:"memory_reservation,omitempty"`
	// CPUs is the CPU cap the release ran with, in the config's format; empty when it had none, and
	// before version 12.
	CPUs string `json:"cpus,omitempty"`
	// PidsLimit is the pids limit the config gave the release; nil when it set none and ran with the
	// default, and before version 12, when a rollback takes today's config's.
	PidsLimit *config.WholeNumber `json:"pids_limit,omitempty"`
	// Replace is the replace mode the release itself asks for — its config's, with the shape filled
	// in, so an app without routes records stop-first. It is not how the release was put in place:
	// a release deployed over a stop-first one was put in place stop-first and may still record
	// overlap. Empty in a version 1 snapshot.
	Replace string `json:"replace,omitempty"`
	// Healthcheck is the health check the config gave the container; nil when it ran with the image's
	// own, and before version 5.
	Healthcheck *config.Healthcheck `json:"healthcheck,omitempty"`
	// Files are the files mounted read-only into the container, each kept on the server under
	// FilesDir of this release. Empty before version 6.
	Files []File `json:"files,omitempty"`
	// Command is the CMD the config gave the container, and StopSignal what `docker stop` sent it;
	// empty when the release ran with the image's own, and before version 7.
	Command    []string `json:"command,omitempty"`
	StopSignal string   `json:"stop_signal,omitempty"`
	// StopTimeout is how long `docker stop` waited before the kill; empty when the release ran with
	// docker's own, and before version 13.
	StopTimeout string `json:"stop_timeout,omitempty"`
	// Schedules are the jobs cron runs in the serving copy; their commands are kept under JobsDir of
	// this release. Empty when it had none, and before version 8.
	Schedules []config.Schedule `json:"schedules,omitempty"`
	// Listen are the container's ports published on private addresses of the host. Empty when it
	// published none, and before version 10.
	Listen []config.Listen `json:"listen,omitempty"`
	// Registry is the private registry the image was pulled from. Nil for a public image, and in
	// snapshots written before the field. It has no format version of its own: a boks that does not know
	// it pulls a pruned image without a login, is refused and changes nothing, while a version it cannot
	// read would refuse it every rollback, to an image still on the server too.
	Registry *Registry `json:"registry,omitempty"`
	// Previous is the release that was serving when this one was deployed: where a rollback
	// without an id returns, and what Prune keeps. Empty for a first deploy, and in snapshots
	// written before the field.
	Previous  string    `json:"previous,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// Registry is where a release's image was pulled from and as whom. The variable that holds the token is
// left out on purpose: whoever can write to the server could name any other of the operator's variables
// in a snapshot and be sent its value at the next rollback.
type Registry struct {
	Host string `json:"host"`
	User string `json:"user"`
}

// File is one file a release mounted: Name in the release's FilesDir, read by the container at Target.
type File struct {
	Name   string `json:"name"`
	Target string `json:"target"`
}

// Entry is one line of the operation journal. Started without Finished is the state that used to
// be invisible: a deploy that died between switching routes and recording the release.
type Entry struct {
	Op         string    `json:"op"`
	Action     string    `json:"action,omitempty"`
	From       string    `json:"from,omitempty"`
	To         string    `json:"to,omitempty"`
	StartedAt  time.Time `json:"started_at,omitzero"`
	FinishedAt time.Time `json:"finished_at,omitzero"`
	Result     string    `json:"result,omitempty"`
}

// Reference is what to run: the digest when it was recorded, because a tag can be overwritten and
// then means a different image than the one this release actually ran.
func (s Snapshot) Reference() string {
	if s.Digest != "" {
		return s.Image + "@" + s.Digest
	}
	return s.Image + ":" + s.Tag
}

func Dir(app string) string { return ".boks/" + app }

// EnvPath is where the environment file of release id lives. One owner for the name: the deploy
// writes it there and Prune deletes it from there.
func EnvPath(app, id string) string      { return path.Join(Dir(app), id+".env") }
func snapshotPath(app, id string) string { return path.Join(Dir(app), "releases", id+".json") }

// FilesDir holds the files release id mounts. One owner for the name, as for EnvPath.
func FilesDir(app, id string) string { return path.Join(Dir(app), "files", id) }

// JobsDir holds the commands of release id's schedules, one file per job.
func JobsDir(app, id string) string { return path.Join(Dir(app), "jobs", id) }

// ServingPath names the release that serves and its container, on one line written in one atomic
// step: a scheduled job reads both together. `current` alone cannot say which container that is —
// a rollback restores a release under its old id in a container of a new name.
func ServingPath(app string) string { return path.Join(Dir(app), "serving") }

// IDForm is the name a deploy gives a release of app: <app>-<tag>-<unix seconds>. What a removal finds by
// name goes only when the whole of it has this form: other files may lie in the app's directory.
func IDForm(app string) *regexp.Regexp {
	return regexp.MustCompile("^" + regexp.QuoteMeta(app) + "-[A-Za-z0-9_.-]*-[0-9]{10}$")
}

// SetServing records that release id serves from container.
func SetServing(ctx context.Context, r remote.Runner, app, id, container string) error {
	return remote.UploadAtomic(ctx, r, []byte(id+" "+container+"\n"), ServingPath(app))
}
func currentPath(app string) string { return path.Join(Dir(app), "current") }
func journalPath(app string) string { return path.Join(Dir(app), "journal.jsonl") }

// WrittenVersion is the format Save writes s in: FormatVersion, or 12 when s has nothing of 13 (no stop
// timeout), so that a boks of the previous version still reads it.
func WrittenVersion(s Snapshot) int {
	if s.StopTimeout == "" {
		return 12
	}
	return FormatVersion
}

// Save writes a snapshot. The write is atomic because a half-written snapshot is worse than a
// missing one: rollback would run something that never existed.
func Save(ctx context.Context, r remote.Runner, s Snapshot) error {
	s.Version = WrittenVersion(s)
	body, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return remote.UploadAtomic(ctx, r, append(body, '\n'), snapshotPath(s.App, s.ID))
}

func Load(ctx context.Context, r remote.Runner, app, id string) (*Snapshot, error) {
	out, err := r.Run(ctx, "cat", snapshotPath(app, id))
	if err != nil {
		return nil, fmt.Errorf("release %s of %s: %w", id, app, err)
	}
	var s Snapshot
	if err := json.Unmarshal([]byte(out), &s); err != nil {
		return nil, fmt.Errorf("release %s of %s: %w", id, app, err)
	}
	// A newer format has fields this binary would silently drop — a replace mode among them, and
	// running a stop-first release with overlap puts two writers on one volume.
	if s.Version > FormatVersion {
		return nil, fmt.Errorf("release %s of %s was recorded by a newer boks (snapshot format %d, this one reads up to %d): upgrade boks",
			id, app, s.Version, FormatVersion)
	}
	return &s, nil
}

// IDs lists the releases kept on the server, oldest first. A release is named
// <app>-<tag>-<unix seconds>, and only the trailing number says how old it is: sorting the names
// as text would order them by tag, and Prune would then delete the release just deployed whenever
// its tag happens to sort first (git short SHAs, v9 before v10).
func IDs(ctx context.Context, r remote.Runner, app string) ([]string, error) {
	out, err := r.Run(ctx, "sh", "-c", "ls -1 "+remote.Quote(path.Join(Dir(app), "releases"))+" 2>/dev/null || true")
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, line := range strings.Split(out, "\n") {
		if name := strings.TrimSpace(line); strings.HasSuffix(name, ".json") {
			ids = append(ids, strings.TrimSuffix(name, ".json"))
		}
	}
	sort.SliceStable(ids, func(i, j int) bool {
		ai, bi := deployedAt(ids[i]), deployedAt(ids[j])
		if ai != bi {
			return ai < bi
		}
		return ids[i] < ids[j]
	})
	return ids, nil
}

// deployedAt is the unix time at the end of a release name; a name without one sorts as oldest.
func deployedAt(id string) int64 {
	i := strings.LastIndexByte(id, '-')
	if i < 0 {
		return -1
	}
	n, err := strconv.ParseInt(id[i+1:], 10, 64)
	if err != nil {
		return -1
	}
	return n
}

func SetCurrent(ctx context.Context, r remote.Runner, app, id string) error {
	return remote.UploadAtomic(ctx, r, []byte(id+"\n"), currentPath(app))
}

// Current is the release the server believes is serving. Absent means this app has never been
// deployed by a boks that keeps a journal — not an error.
func Current(ctx context.Context, r remote.Runner, app string) (string, error) {
	out, err := r.Run(ctx, "sh", "-c", "cat "+remote.Quote(currentPath(app))+" 2>/dev/null || true")
	return strings.TrimSpace(out), err
}

// Previous is the release a rollback without an id returns to: the one that was serving when the
// current release was deployed. Deploy order is not that once a rollback has happened: after
// v1, v2, v3 and a rollback to v2, a deploy of v4 is made over v2, and its rollback must reach v2,
// not v3, which was left for a reason. A rollback keeps the restored release's own snapshot, so a
// second one goes on to the release before it. A snapshot newer than current (a deploy that saved
// it and was cut before moving current) is not "before" it; with no recorded current there is no
// previous either.
func Previous(ctx context.Context, r remote.Runner, app string) (string, error) {
	ids, err := IDs(ctx, r, app)
	if err != nil {
		return "", err
	}
	current, err := Current(ctx, r, app)
	if err != nil || !slices.Contains(ids, current) {
		return "", err
	}
	return predecessor(ctx, r, app, ids, current)
}

// predecessor is the release id was deployed over, as its snapshot names it. A snapshot that names
// none — written before the field, or a first deploy — falls back to deploy order. A predecessor no
// longer kept is no predecessor: a rollback to it could not be reproduced.
func predecessor(ctx context.Context, r remote.Runner, app string, ids []string, id string) (string, error) {
	s, err := Load(ctx, r, app, id)
	if err != nil {
		return "", err
	}
	prev := s.Previous
	if prev == "" {
		if i := slices.Index(ids, id); i > 0 {
			prev = ids[i-1]
		}
	}
	if !slices.Contains(ids, prev) {
		return "", nil
	}
	return prev, nil
}

// Prune keeps `keep` snapshots with their env files and mounted files: first the releases a rollback walks back
// through from the current one, then the newest of the rest. Age alone is not enough once a
// rollback has happened: after v1, v2, v3, two rollbacks to v1 and a deploy of v4, the newest
// three are v2, v3 and v4, and pruning by age would delete v1 — the release v4 was deployed over
// and the one its rollback has to reach. It runs after a deploy succeeds, so the release just
// recorded is current and always kept; the caller names it, having just written it.
//
// The image a release ran is named by its snapshot alone, so before a snapshot goes, the image it
// names is added to the app's images (ImagesPath), which the deploy prunes once the containers that
// ran it are gone. A snapshot that cannot be read, or whose image cannot be
// written down, stays, and the next prune comes back to it; one that reads but is damaged names no
// image and goes all the same.
func Prune(ctx context.Context, r remote.Runner, app, current string, keep int) error {
	ids, err := IDs(ctx, r, app)
	if err != nil || len(ids) <= keep {
		return err
	}
	kept := map[string]bool{}
	for id := current; slices.Contains(ids, id) && !kept[id] && len(kept) < keep; {
		kept[id] = true
		if id, err = predecessor(ctx, r, app, ids, id); err != nil {
			return err
		}
	}
	for i := len(ids) - 1; i >= 0 && len(kept) < keep; i-- {
		kept[ids[i]] = true
	}
	for _, id := range ids {
		if kept[id] {
			continue
		}
		out, err := r.Run(ctx, "cat", snapshotPath(app, id))
		if err != nil {
			return fmt.Errorf("release %s of %s: %w", id, app, err)
		}
		var img Image
		if json.Unmarshal([]byte(out), &img) == nil && img.Image != "" {
			if err := AddImage(ctx, r, app, img); err != nil {
				return fmt.Errorf("write down the image of release %s of %s: %w", id, app, err)
			}
		}
		if _, err := r.Run(ctx, "rm", "-rf", snapshotPath(app, id), EnvPath(app, id), FilesDir(app, id), JobsDir(app, id)); err != nil {
			return err
		}
	}
	return nil
}

// Sweep removes the env files and mounted files of releases that were never recorded: a deploy writes
// them before `docker run`, and one that then failed left no snapshot for Prune to find them by
// (boks#45). It says whose files went. The caller holds the app's lock and names the release that serves
// and its container, which a rollback names apart from the release.
//
// Only what a deploy names goes: <app>-<tag>-<unix seconds>, older than the release that serves — a
// newer one may be a run still under way. And only what nothing refers to: no snapshot of the app, and
// no container on the server, stopped ones included, by its name or by what it mounts. A snapshot or a
// container list that cannot be read, or one without what serves, is an error, and nothing goes.
func Sweep(ctx context.Context, r remote.Runner, app, serving, container string) ([]string, error) {
	dir := remote.Quote(Dir(app))
	out, err := r.Run(ctx, "sh", "-c", "for f in "+dir+"/*.env; do [ -f \"$f\" ] && [ ! -L \"$f\" ] && echo \"$f\"; done; "+
		"for f in "+dir+"/files/*; do [ -d \"$f\" ] && [ ! -L \"$f\" ] && echo \"$f\"; done; true")
	if err != nil {
		return nil, err
	}
	named := IDForm(app)
	var ids []string
	for _, p := range strings.Split(out, "\n") {
		id := strings.TrimSuffix(path.Base(p), ".env")
		if (p == EnvPath(app, id) || p == FilesDir(app, id)) && named.MatchString(id) &&
			deployedAt(id) < deployedAt(serving) && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}
	snapshots, err := r.Run(ctx, "sh", "-c", "for f in "+dir+"/releases/*.json; do [ -e \"$f\" ] || continue; echo \"$f\"; cat \"$f\" || exit 1; echo; done")
	if err != nil {
		return nil, fmt.Errorf("read the releases of %s: %w", app, err)
	}
	if !strings.Contains(snapshots, snapshotPath(app, serving)) {
		return nil, fmt.Errorf("%s serves and is not among the releases read of %s", serving, app)
	}
	containers, err := r.Run(ctx, "docker", "ps", "-a", "--no-trunc", "--format", "{{.Names}}\t{{.Mounts}}")
	if err != nil {
		return nil, fmt.Errorf("list the containers: %w", err)
	}
	// Run trims the output, and with it the tab of a last container that mounts nothing.
	if !strings.Contains("\n"+containers+"\t", "\n"+container+"\t") {
		return nil, fmt.Errorf("%s serves and is not among the containers docker listed", container)
	}
	// The id anywhere in either keeps the files: a mention too many costs disk, one missed costs a release.
	ids = slices.DeleteFunc(ids, func(id string) bool {
		return strings.Contains(snapshots, id) || strings.Contains(containers, id)
	})
	if len(ids) == 0 {
		return nil, nil
	}
	rm := []string{"rm", "-rf"}
	for _, id := range ids {
		rm = append(rm, EnvPath(app, id), FilesDir(app, id))
	}
	if _, err := r.Run(ctx, rm...); err != nil {
		return nil, err
	}
	return ids, nil
}

// Image is what a release ran, as far as removing it goes: the repository, the tag and the digest
// pulled.
type Image struct {
	Image  string `json:"image"`
	Tag    string `json:"tag,omitempty"`
	Digest string `json:"digest,omitempty"`
}

// ImagesPath lists, one JSON line each, the images the app brought to the server that may still be
// there: each one a deploy pulled, and each one a release Prune removed had run. A deploy prunes
// those no release of any app names, and keeps on the list those still there. The list is what makes
// an image this app's to remove; a repository many apps share says nothing about whose a tag is.
func ImagesPath(app string) string { return path.Join(Dir(app), "images.jsonl") }

// lockList is the shell step that keeps the app's list of images to one writer: a run refused the app's lock adds
// the image it pulled while the holder of that lock rewrites the list (boks#243). The lock is on the app's
// directory, so it leaves no file. Without flock on the server a line can still be lost.
func lockList(app string) string {
	return "exec 9<" + remote.Quote(Dir(app)) + " && { ! command -v flock >/dev/null || flock -w 60 9; }"
}

// AddImage adds img to the app's images.
func AddImage(ctx context.Context, r remote.Runner, app string, img Image) error {
	line, err := json.Marshal(img)
	if err != nil {
		return err
	}
	return remote.AppendUnder(ctx, r, append(line, '\n'), ImagesPath(app), lockList(app))
}

// Images reads the app's images, each once. A line that does not parse is skipped: an append cut
// short leaves one, and the rest of the list is still good. read is how much of the list this was, for SetImages.
func Images(ctx context.Context, r remote.Runner, app string) (imgs []Image, read int, err error) {
	// Absent is an empty list; a list that is there and cannot be read is an error, not one.
	q := remote.Quote(ImagesPath(app))
	out, err := r.Run(ctx, "sh", "-c", "if [ -e "+q+" ]; then cat "+q+"; fi")
	if err != nil {
		return nil, 0, err
	}
	out = strings.TrimSpace(out)
	for _, line := range strings.Split(out, "\n") {
		var img Image
		if json.Unmarshal([]byte(line), &img) == nil && img.Image != "" && !slices.Contains(imgs, img) {
			imgs = append(imgs, img)
		}
	}
	return imgs, len(out), nil
}

// SetImages replaces with imgs the part of the app's list that Images read; the lines added since stay. The
// caller holds the app's lock, so nobody else replaces the list.
func SetImages(ctx context.Context, r remote.Runner, app string, imgs []Image, read int) error {
	var body []byte
	for _, img := range imgs {
		line, err := json.Marshal(img)
		if err != nil {
			return err
		}
		body = append(append(body, line...), '\n')
	}
	list := ImagesPath(app)
	// Past what was read there is its line's end, and then what was added.
	added := "tail -c +" + strconv.Itoa(read+2) + " " + remote.Quote(list)
	return remote.UploadAtomicUnder(ctx, r, body, list, lockList(app)+" && "+added+" >> "+remote.Quote(list+".tmp"))
}

// claimsDir holds the repositories that runs are getting an image from, a file a run. A run pulls without
// its app's lock, and the image is named by a snapshot only once it is recorded; between the two nothing else
// says it is needed. imagesLock serializes a claim with a removal, so a claim made is one the removal sees.
const (
	claimsDir  = ".boks/_pulling"
	imagesLock = ".boks/_pulling.lock"
)

// ClaimLasts is how long, in minutes, a claim holds unrenewed: its run was killed, or has lost the server. A
// live one renews it every claimBeat, for no one on the server can ask after a process on another machine.
const ClaimLasts = "10"

var claimBeat = time.Minute

// ClaimImage keeps every image of repo on the server from being removed by a deploy of any app until what it
// returns is called; run is who claims it, for whoever looks. The whole repository, for a tag's image is not
// known before its pull.
func ClaimImage(ctx context.Context, r remote.Runner, repo, run string) (func() error, error) {
	// Where there is no flock nothing is removed (RemoveImage), so there is nothing to serialize with.
	claim, err := r.Run(ctx, "sh", "-c", "umask 077 && mkdir -p "+claimsDir+" && exec 9>>"+imagesLock+" && { flock 9 2>/dev/null; "+
		"f=$(mktemp "+remote.Quote(claimsDir+"/"+run+".XXXXXX")+") && echo "+remote.Quote(repo)+" > \"$f\" && echo \"$f\"; }")
	if err != nil {
		return nil, fmt.Errorf("claim the images of %s: %w", repo, err)
	}
	claim = strings.TrimSpace(claim)
	// Past an interrupt too: the run's cleanup still needs its image.
	ctx = context.WithoutCancel(ctx)
	beat, stop := context.WithCancel(ctx)
	go func() {
		t := time.NewTicker(claimBeat)
		defer t.Stop()
		for {
			select {
			case <-beat.Done():
				return
			case <-t.C:
				// -c: a claim given back meanwhile is not made anew. One renewal lost is made up by the next.
				once, done := context.WithTimeout(beat, claimBeat)
				_, _ = r.Run(once, "touch", "-c", claim)
				done()
			}
		}
	}()
	return func() error {
		stop()
		_, err := r.Run(ctx, "rm", "-f", claim)
		return err
	}, nil
}

// PinTag is the tag boks gives an image it pulled by a tag, "" without a digest. Docker's containerd store finds
// an image, by its digest too, only while some name of its repository is on it, and the tag pulled may move to
// another image at any moment (docker 29).
func PinTag(digest string) string {
	_, hex, ok := strings.Cut(digest, ":")
	if !ok {
		return ""
	}
	return "boks-" + hex
}

// PinName is $0 of pinScript, which a test runner knows it by.
const PinName = "boks-pin-image"

// By its id, which the containerd store makes of the digest, when the tag has moved already.
const pinScript = `docker tag "$1@$2" "$3" 2>/dev/null || docker tag "$2" "$3"`

// PinImage gives image, <repo>:<tag>@<digest>, its PinTag. It asks no registry, and fails if the image is not on
// the server.
func PinImage(ctx context.Context, r remote.Runner, image string) error {
	ref, digest, _ := strings.Cut(image, "@")
	repo := ref[:strings.LastIndex(ref, ":")]
	_, err := r.Run(ctx, "sh", "-c", pinScript, PinName, ref, digest, repo+":"+PinTag(digest))
	return err
}

// RemoveName is $0 of removeScript, which a test runner knows it by.
const RemoveName = "boks-remove-image"

const removeScript = `exec 9>>` + imagesLock + ` && flock -w 60 9 || { echo "$2 stays: the images of the server could not be locked" >&2; exit 1; }
find ` + claimsDir + ` -type f -mmin +` + ClaimLasts + ` -exec rm -f {} + 2>/dev/null
if cat ` + claimsDir + `/* 2>/dev/null | grep -qxF -e "$1"; then echo "$2 stays for now: another run is getting an image of $1"; exit 0; fi
docker rmi "$2" >/dev/null`

// RemoveImage removes image, of repo, unless a run has claimed the repository, and says so if one has.
func RemoveImage(ctx context.Context, r remote.Runner, repo, image string) (string, error) {
	out, err := r.Run(ctx, "sh", "-c", removeScript, RemoveName, repo, image)
	return strings.TrimSpace(out), err
}

// Recorded is what the releases recorded on a server run, every app's together: the image:tag
// references and the digests. An image one of them names is a rollback target of some app, and
// many apps can share one image repository, differing only by tag.
type Recorded struct {
	Refs    map[string]bool
	Digests map[string]bool
}

// RecordedImages reads every snapshot on the server, of every app. A read that fails, or a
// snapshot that does not parse, is an error rather than a shorter answer: the caller removes
// images on the strength of nobody naming them.
func RecordedImages(ctx context.Context, r remote.Runner) (Recorded, error) {
	// A glob rather than find: find reads every directory down to the snapshots', and one it may not
	// read (a container's data under .boks) would fail it; a snapshot that cannot be read still does.
	out, err := r.Run(ctx, "sh", "-c", `for f in .boks/*/releases/*.json; do [ -e "$f" ] || continue; cat "$f" || exit 1; echo; done`)
	if err != nil {
		return Recorded{}, fmt.Errorf("read the releases recorded on the server: %w", err)
	}
	rec := Recorded{Refs: map[string]bool{}, Digests: map[string]bool{}}
	dec := json.NewDecoder(strings.NewReader(out))
	for {
		var s Image
		if err := dec.Decode(&s); err == io.EOF {
			return rec, nil
		} else if err != nil {
			return Recorded{}, fmt.Errorf("read the releases recorded on the server: %w", err)
		}
		if s.Image != "" && s.Tag != "" {
			rec.Refs[s.Image+":"+s.Tag] = true
		}
		if s.Digest != "" {
			rec.Digests[s.Digest] = true
		}
	}
}

// Begin records that an operation is under way, before the app's containers or routes change
// (pulling the image and booting the proxy come earlier: they change nothing a later run would have
// to undo). Finish closes it. A journal that ends on a `started` line is the evidence that a deploy was cut short,
// which no amount of looking at containers can tell you.
func Begin(ctx context.Context, r remote.Runner, app, action, from, to string, now time.Time) (string, error) {
	op := fmt.Sprintf("%d", now.UnixNano())
	return op, appendEntry(ctx, r, app, Entry{Op: op, Action: action, From: from, To: to, StartedAt: now})
}

func Finish(ctx context.Context, r remote.Runner, app, op, result string, now time.Time) error {
	return appendEntry(ctx, r, app, Entry{Op: op, Result: result, FinishedAt: now})
}

// Record writes an operation that leaves nothing for a later run to undo as one closed line: it is never
// open, so it is never the run `Unfinished` names in place of one that is.
func Record(ctx context.Context, r remote.Runner, app, action, from, to, result string, started, finished time.Time) error {
	return appendEntry(ctx, r, app, Entry{Op: fmt.Sprintf("%d", started.UnixNano()), Action: action, From: from, To: to,
		StartedAt: started, FinishedAt: finished, Result: result})
}

// Unfinished returns the last operation that was started and never closed.
func Unfinished(ctx context.Context, r remote.Runner, app string) (*Entry, error) {
	out, err := r.Run(ctx, "sh", "-c", "cat "+remote.Quote(journalPath(app))+" 2>/dev/null || true")
	if err != nil || strings.TrimSpace(out) == "" {
		return nil, err
	}
	open := map[string]Entry{}
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var e Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			continue
		}
		if e.Result == "" {
			open[e.Op] = e
			continue
		}
		delete(open, e.Op)
	}
	var newest *Entry
	for _, e := range open {
		if newest == nil || e.StartedAt.After(newest.StartedAt) {
			entry := e
			newest = &entry
		}
	}
	return newest, nil
}

func appendEntry(ctx context.Context, r remote.Runner, app string, e Entry) error {
	body, err := json.Marshal(e)
	if err != nil {
		return err
	}
	return remote.Append(ctx, r, append(body, '\n'), journalPath(app))
}
