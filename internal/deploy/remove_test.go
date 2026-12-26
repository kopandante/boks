package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kopandante/boks/internal/proxy"
	"github.com/kopandante/boks/internal/release"
)

// rmServer is a server that remembers: docker's containers, networks and volumes, the config Caddy runs,
// the locks. Files and the crontab are real, in a home of the test's own, and the shell boks writes runs
// there: what an `rm -rf` or a `sed` takes with it is what these tests are about.
type rmServer struct {
	local
	t     *testing.T
	boxes map[string]*rmBox
	nets  map[string]string // network -> its boks.app label
	vols  []string
	kind  string // the proxy's boks.proxy label
	caddy string
	lock  bool
	admit string
	stuck bool // the proxy's stand-in cannot be taken down

	// The call number at goes wrong as fault says; dead is a connection that is gone from then on.
	n, at  int
	fault  string
	hit    string
	dead   bool
	cancel context.CancelFunc
	broken []string
}

type rmBox struct {
	app     string
	nets    []string
	vols    []string
	running bool
}

const rmYaml = "app: demo\nimage: ghcr.io/x/y\nservers: [lab]\ndrain_timeout: 20ms\nports:\n  - {name: web, port: 3000, host: demo.example}\n"

// newRmServer has demo with everything an app can leave on a server, and beside it demo-web, whose name
// begins with demo's, db, which demo uses, and a line of the operator's in the crontab.
func newRmServer(t *testing.T) *rmServer {
	t.Helper()
	s := &rmServer{local: local{home: t.TempDir()}, t: t, kind: proxy.Kind,
		boxes: map[string]*rmBox{
			"boks-proxy":        {nets: []string{"boks", "boks-demo", "boks-demo-web"}, running: true},
			"demo-v2-2":         {app: "demo", nets: []string{"boks-demo", "boks-db"}, vols: []string{"demo.data", "0a1b2c"}, running: true},
			"demo-v1-1":         {app: "demo", nets: []string{"boks-demo", "boks-db"}, vols: []string{"demo-old"}},
			"demo-web-v1-1":     {app: "demo-web", nets: []string{"boks-demo-web"}, vols: []string{"demo-web.data"}, running: true},
			"db-v1-1":           {app: "db", nets: []string{"boks-db"}, vols: []string{"db.data"}, running: true},
			"demo-by-hand-v1-1": {nets: []string{"bridge"}, running: true},
		},
		nets: map[string]string{"boks": "", "boks-demo": "demo", "boks-demo-web": "demo-web", "boks-db": "db"},
		vols: []string{"0a1b2c", "db.data", "demo-old", "demo-web.data", "demo.data", "demo.unused"},
	}
	bin := newBin(t)
	stub(t, bin, "crontab", `[ "$1" = -l ] && exec cat "$HOME/cron"
exec cp "$1" "$HOME/cron"
`)
	if _, err := exec.LookPath("flock"); err != nil {
		realFlock(t, bin)
	}
	s.path = bin
	frags := []proxy.Fragment{
		{App: "demo", Routes: []proxy.Route{{Host: "demo.example", Dial: "demo-v2-2:3000"}}},
		{App: "demo-web", Routes: []proxy.Route{{Host: "web.example", Dial: "demo-web-v1-1:3000"}}},
	}
	for _, f := range frags {
		b, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		s.put(".boks/_proxy/routes/"+f.App+".json", string(b)+"\n")
	}
	conf, err := proxy.Config(proxy.Policy{}, frags)
	if err != nil {
		t.Fatal(err)
	}
	s.put(".boks/_proxy/caddy.json", string(conf))
	s.caddy = string(conf)
	for _, app := range []string{"demo", "demo-web"} {
		d, id := ".boks/"+app+"/", app+"-v1-1700000001"
		s.put(d+"releases/"+id+".json", `{"version":12,"id":"`+id+`","app":"`+app+`"}`)
		s.put(d+id+".env", "SECRET=1\n")
		s.put(d+app+"-v0-1690000000.env.tmp", "SECRET=0\n") // an upload cut before its rename
		s.put(d+"files/"+id+"/app.conf", "x")
		s.put(d+"jobs/"+id+"/tick.sh", "true")
		s.put(d+"jobs/tick.log", "ran\n")
		s.put(d+"jobs/tick.lock", "")
		s.put(d+"current", id+"\n")
		s.put(d+"serving", id+" "+id+"\n")
		s.put(d+"boks-job", runner)
		s.put(d+"journal.jsonl", `{"op":"1","action":"deploy","started_at":"2026-01-01T00:00:00Z"}`+"\n"+`{"op":"1","result":"ok"}`+"\n")
		s.put(d+"images.jsonl", `{"image":"ghcr.io/x/y","tag":"v1"}`+"\n")
		s.put(d+"crontab", rmCron(app))
		s.put(".boks/_server/apps/"+app+"/env", "SECRET=1\n")
	}
	for _, f := range rmOperators {
		s.put(f, "the operator's own")
	}
	s.put("cron", "0 1 * * * backup\n"+rmCron("demo-web")+rmCron("demo"))
	return s
}

// rmOperators are the operator's own files among boks's: names that only resemble boks's, and a directory
// where boks has a file.
var rmOperators = []string{
	".boks/demo/pgdata/PG_VERSION",
	".boks/demo/demo-prod.env",
	".boks/demo/demo-backup.env/dump.sql",
	".boks/demo/demo-dir-1700000001.env/dump.sql",
	".boks/demo/demo-v1-1700000001.env.bak",
	".boks/demo/demo-web-1700000001",
	".boks/demo/releases/notes.json",
	".boks/demo/files/uploads/a.png",
	".boks/demo/jobs/other.log",
	".boks/_server/apps/demo/notes",
}

func rmCron(app string) string {
	return "# boks:" + app + " begin\n* * * * * sh $HOME/.boks/" + app + "/boks-job " + app + " tick\n# boks:" + app + " end\n"
}

func (s *rmServer) put(p, body string) {
	s.t.Helper()
	p = filepath.Join(s.home, p)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		s.t.Fatal(err)
	}
}

func (s *rmServer) Run(ctx context.Context, args ...string) (string, error) {
	return s.Pipe(ctx, nil, args...)
}

var errRmCut = errors.New("connection reset")

func (s *rmServer) Pipe(ctx context.Context, in []byte, args ...string) (string, error) {
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if s.dead {
		return "", errRmCut
	}
	s.n++
	now := s.n == s.at
	if now {
		s.hit = strings.Join(args, " ")
		s.dead = strings.HasPrefix(s.fault, "cut")
		if s.fault == "cut half" { // the server went down in the middle of an rm
			if args[0] == "rm" {
				_, _ = s.act(ctx, in, args[:2+(len(args)-2)/2])
			}
			return "", errRmCut
		}
		if strings.HasSuffix(s.fault, "before") {
			return "", errRmCut
		}
		if s.fault == "interrupt" {
			s.cancel()
		}
	}
	out, err := s.act(context.WithoutCancel(ctx), in, args)
	for _, m := range regexp.MustCompile(`"dial":\s*"([^":]+):`).FindAllStringSubmatch(s.caddy, -1) {
		if b := s.boxes[m[1]]; b == nil || !b.running {
			s.broken = append(s.broken, fmt.Sprintf("the proxy sends to %s, which is not running, after %q", m[1], args))
		}
	}
	if now && strings.HasSuffix(s.fault, "after") {
		return "", errRmCut
	}
	return out, err
}

func (s *rmServer) act(ctx context.Context, in []byte, args []string) (string, error) {
	cmd, last := strings.Join(args, " "), args[len(args)-1]
	has := func(p string) bool { return strings.HasPrefix(cmd, p) }
	switch {
	case has("mkdir /tmp/boks-demo.lock"):
		if s.lock {
			return "", errors.New("exists")
		}
		s.lock = true
	case has("rmdir /tmp/boks-demo.lock"):
		if !s.lock {
			return "", errors.New("no such directory")
		}
		s.lock = false
	case has("ln -sn "):
		if s.admit != "" {
			return "", errors.New("exists")
		}
		s.admit = args[2]
	case has("sh -c readlink " + admitLock):
		return s.admit, nil
	case has("sh -c [ \"$(readlink " + admitLock):
		if strings.Contains(cmd, "'"+s.admit+"'") {
			s.admit = ""
		}
	case has("sh -c case \"$(readlink " + admitLock):
		if strings.HasPrefix(s.admit, "demo.") {
			s.admit = ""
			return "freed", nil
		}
	case has(netOwner):
		n := regexp.MustCompile(`'(boks[a-z-]*)'`).FindStringSubmatch(cmd)[1]
		owner, ok := s.nets[n]
		if !ok {
			return "absent", nil
		}
		b, _ := json.Marshal(map[string]string{"boks.app": owner})
		return string(b), nil
	case has(boxes):
		var out []string
		for _, n := range slices.Sorted(maps.Keys(s.boxes)) {
			b := s.boxes[n]
			nets := map[string]any{}
			for _, net := range b.nets {
				nets[net] = map[string]any{}
			}
			labels := map[string]string{}
			if b.app != "" {
				labels["boks.app"] = b.app
			}
			line, _ := json.Marshal(map[string]any{"id": "0123456789abcdef", "name": "/" + n, "labels": labels, "networks": nets, "running": b.running})
			out = append(out, string(line))
		}
		return strings.Join(out, "\n"), nil
	case has(proxyProbe):
		return "running\t" + s.kind, nil
	case len(args) > 4 && args[3] == "boks-left":
		if s.boxes[args[4]] != nil {
			return "container\nrules", nil
		}
	case has("docker exec boks-proxy wget -q -O /dev/null"):
	case len(args) > 4 && args[3] == standDown:
		if s.stuck {
			return "", errors.New("a password is required")
		}
		delete(s.boxes, args[4])
	case has("docker volume ls --quiet --filter name=^"):
		re := regexp.MustCompile(strings.TrimPrefix(last, "name="))
		return strings.Join(slices.DeleteFunc(slices.Clone(s.vols), func(v string) bool { return !re.MatchString(v) }), "\n"), nil
	case has("docker container inspect --format {{range .Mounts}}"):
		var out []string
		for _, n := range args[5:] {
			if s.boxes[n] == nil {
				return "", errors.New("No such container: " + n)
			}
			out = append(out, s.boxes[n].vols...)
		}
		return strings.Join(out, "\n"), nil
	case has(upstreams):
		return "[]", nil
	case has(reloadVia):
		b, err := os.ReadFile(filepath.Join(s.home, ".boks/_proxy/caddy.next.json"))
		s.caddy = string(b)
		return "", err
	case has("docker exec boks-proxy wget -q -O - http://127.0.0.1:2019/config/"):
		return s.caddy, nil
	case has("docker stop "):
		if s.boxes[last] == nil {
			return "", errors.New("No such container")
		}
		s.boxes[last].running = false
	case has("docker rm "):
		if len(args) != 3 || s.boxes[last] == nil || s.boxes[last].running {
			return "", fmt.Errorf("refused: %s", cmd)
		}
		delete(s.boxes, last)
	case has("docker network disconnect "):
		b := s.boxes[last]
		i := slices.Index(b.nets, args[3])
		if i < 0 {
			return "", errors.New("is not connected")
		}
		b.nets = slices.Delete(b.nets, i, i+1)
	case has("docker network rm "):
		for n, b := range s.boxes {
			if slices.Contains(b.nets, last) {
				return "", errors.New("has active endpoints: " + n)
			}
		}
		if _, ok := s.nets[last]; !ok {
			return "", errors.New("not found")
		}
		delete(s.nets, last)
	case args[0] == "docker":
		s.t.Errorf("a docker command the server does not know: %s", cmd)
		return "", errors.New("unknown")
	default:
		return s.local.Pipe(ctx, in, args...)
	}
	return "", nil
}

// state is everything on the server, for a comparison.
func (s *rmServer) state() map[string]string {
	s.t.Helper()
	st := map[string]string{"caddy": s.caddy, "volumes": fmt.Sprint(s.vols), "locks": fmt.Sprint(s.lock, s.admit)}
	for n, b := range s.boxes {
		st["container "+n] = fmt.Sprintf("%+v", *b)
	}
	for n, o := range s.nets {
		st["network "+n] = o
	}
	err := filepath.WalkDir(s.home, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		rel, _ := filepath.Rel(s.home, p)
		st[rel] = string(b)
		return err
	})
	if err != nil {
		s.t.Fatal(err)
	}
	return st
}

// checkRemoved: nothing of demo is left but its volumes, journal and list of images, and everything
// else is as it was.
func (s *rmServer) checkRemoved(before map[string]string) []string {
	bad := slices.Clone(s.broken)
	after := s.state()
	ours := regexp.MustCompile(`^(container demo-v|network boks-demo$|\.boks/_proxy/routes/demo\.json$|\.boks/_server/apps/demo/env$|` +
		`\.boks/demo/(releases/demo-|files/demo-|jobs/demo-|jobs/tick\.|current$|serving$|crontab|boks-job$|demo-v[01]-[0-9]{10}\.env(\.tmp)?$))`)
	changed := map[string]bool{"caddy": true, "cron": true, "container boks-proxy": true, ".boks/_proxy/caddy.json": true,
		".boks/demo/journal.jsonl": true, ".boks/crontab.lock": true, ".boks/_proxy/caddy.next.json": true}
	for k, v := range before {
		if ours.MatchString(k) {
			if _, left := after[k]; left {
				bad = append(bad, "left: "+k)
			}
		} else if after[k] != v && !changed[k] {
			bad = append(bad, fmt.Sprintf("%s was %q and is %q", k, v, after[k]))
		}
	}
	for k := range after {
		if _, was := before[k]; !was && !changed[k] {
			bad = append(bad, "new: "+k)
		}
	}
	if want := "0 1 * * * backup\n" + rmCron("demo-web"); after["cron"] != want {
		bad = append(bad, fmt.Sprintf("the crontab is %q", after["cron"]))
	}
	if strings.Contains(s.caddy, "demo.example") || !strings.Contains(s.caddy, "demo-web-v1-1:3000") || s.caddy != after[".boks/_proxy/caddy.json"] {
		bad = append(bad, "the proxy runs "+s.caddy)
	}
	if got := s.boxes["boks-proxy"].nets; !slices.Equal(got, []string{"boks", "boks-demo-web"}) {
		bad = append(bad, fmt.Sprintf("the proxy is on %v", got))
	}
	if open, err := release.Unfinished(context.Background(), s, "demo"); err != nil || open != nil {
		bad = append(bad, fmt.Sprintf("the journal is left open: %+v %v", open, err))
	}
	return bad
}

func rmOptions(sec int64) Options {
	return Options{Now: func() time.Time { return time.Unix(sec, 0) }, Poll: time.Millisecond, AdmitWait: 20 * time.Millisecond}
}

func TestRemoveTakesTheAppAndNothingElse(t *testing.T) {
	s := newRmServer(t)
	before := s.state()
	var log strings.Builder
	if err := Remove(context.Background(), s, &log, parse(t, rmYaml), rmOptions(1700000000)); err != nil {
		t.Fatalf("%v\n%s", err, log.String())
	}
	for _, bad := range s.checkRemoved(before) {
		t.Error(bad)
	}
	// The volumes under the app's name, and those only its containers named; none of demo-web's.
	if want := "  docker volume rm '0a1b2c' 'demo-old' 'demo.data' 'demo.unused'\n"; strings.Count(log.String(), want) != 2 {
		t.Errorf("want %q before the first change and at the end:\n%s", want, log.String())
	}
	if !strings.Contains(log.String(), "left in .boks/demo: .boks/_server/apps/demo/notes, demo-backup.env, demo-dir-1700000001.env, "+
		"demo-prod.env, demo-v1-1700000001.env.bak, demo-web-1700000001, files/uploads, images.jsonl, jobs/other.log, journal.jsonl, pgdata, releases/notes.json\n") {
		t.Errorf("what stays is not named:\n%s", log.String())
	}
	// Again: nothing to do, and nothing done.
	done := s.state()
	log.Reset()
	if err := Remove(context.Background(), s, &log, parse(t, rmYaml), rmOptions(1700000100)); err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(done, s.state()) || !strings.Contains(log.String(), "nothing of demo to remove") || !strings.Contains(log.String(), "  demo.data\n") {
		t.Errorf("a second run changed something or did not say so:\n%s", log.String())
	}
}

// Every call of a removal goes wrong in turn: refused, or done with its answer lost; that call alone, or
// the connection with it (nothing after it runs, the locks stay: boks killed); or a signal comes while it
// runs. The proxy never sends to a copy that is down, the locks are given back while there is a
// connection to do it over, and a run after it ends where an uncut one does.
func TestRemoveCutAnywhereIsFinishedByTheNextRun(t *testing.T) {
	for _, fault := range []string{"fail before", "fail after", "cut before", "cut after", "cut half", "interrupt"} {
		t.Run(fault, func(t *testing.T) {
			t.Parallel()
			for at := 1; ; at++ {
				s := newRmServer(t)
				before := s.state()
				ctx, cancel := context.WithCancel(context.Background())
				s.at, s.fault, s.cancel = at, fault, cancel
				var log strings.Builder
				err := Remove(ctx, s, &log, parse(t, rmYaml), rmOptions(1700000000))
				cancel()
				if s.hit == "" {
					if err != nil {
						t.Fatalf("an uncut removal failed: %v", err)
					}
					t.Logf("%d calls", at-1)
					return
				}
				where := fmt.Sprintf("%s at call %d (%.120s)", fault, at, s.hit)
				// A lock whose own taking or giving back went wrong may stay, as after any deploy.
				aboutLocks := strings.Contains(s.hit, "/tmp/boks")
				if (s.lock || s.admit != "") && !s.dead && !aboutLocks {
					t.Errorf("%s: locks left: %v %q", where, s.lock, s.admit)
				}
				s.dead, s.at = false, 0
				if s.lock || s.admit != "" {
					_ = Unlock(context.Background(), s, "demo") // what the operator is told to run
				}
				log.Reset()
				if err := Remove(context.Background(), s, &log, parse(t, rmYaml), rmOptions(1700000100)); err != nil {
					t.Errorf("%s: the next run failed: %v\n%s", where, err, log.String())
				}
				for _, bad := range s.checkRemoved(before) {
					t.Errorf("%s: %s", where, bad)
				}
				if s.lock || s.admit != "" {
					t.Errorf("%s: the next run left its locks: %v %q", where, s.lock, s.admit)
				}
				if t.Failed() {
					return
				}
			}
		})
	}
}

// What a removal must not do, it refuses before anything changes, and the look before it says the same.
func TestRemoveRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		set  func(s *rmServer)
		want string
	}{
		"another app uses it": {func(s *rmServer) {
			s.boxes["shop-v1-1"] = &rmBox{app: "shop", nets: []string{"boks-shop", "boks-demo"}, running: true}
		}, "demo is used by shop (shop-v1-1)"},
		"a stopped copy of an app with a like name uses it": {func(s *rmServer) {
			s.boxes["demo-web-v1-1"].nets = append(s.boxes["demo-web-v1-1"].nets, "boks-demo")
		}, "demo is used by demo-web (demo-web-v1-1)"},
		"a container no app labelled is on its network": {func(s *rmServer) {
			s.boxes["demo-by-hand-v1-1"].nets = []string{"boks-demo"}
		}, "demo is used by container demo-by-hand-v1-1"},
		"the network is another's": {func(s *rmServer) { s.nets["boks-demo"] = "demo-web" }, `its boks.app label is "demo-web"`},
		"kamal-proxy":              {func(s *rmServer) { s.kind = "" }, "boks proxy migrate"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newRmServer(t)
			c.set(s)
			before := s.state()
			for what, err := range map[string]error{
				"rm":    Remove(context.Background(), s, io.Discard, parse(t, rmYaml), rmOptions(1700000000)),
				"check": CheckRemove(context.Background(), s, io.Discard, "demo"),
			} {
				if err == nil || !strings.Contains(err.Error(), c.want) {
					t.Errorf("%s: want %q, got %v", what, c.want, err)
				}
			}
			if after := s.state(); !maps.Equal(before, after) {
				t.Errorf("a refusal changed the server:\n%v\n%v", before, after)
			}
		})
	}
}

// An app's directory that is a link: what lies behind it is not removed, nor is the app said to be.
func TestRemoveRefusesALinkedAppDirectory(t *testing.T) {
	for _, to := range []string{"archive", "gone"} {
		s := newRmServer(t)
		dir := filepath.Join(s.home, ".boks/demo")
		if err := os.Rename(dir, filepath.Join(s.home, "archive")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(s.home, to), dir); err != nil {
			t.Fatal(err)
		}
		// The link itself is left out of the comparison, which reads files.
		look := func() map[string]string {
			if err := os.Remove(dir); err != nil {
				t.Fatal(err)
			}
			st := s.state()
			if err := os.Symlink(filepath.Join(s.home, to), dir); err != nil {
				t.Fatal(err)
			}
			return st
		}
		before := look()
		var log strings.Builder
		for what, err := range map[string]error{
			"rm":    Remove(context.Background(), s, &log, parse(t, rmYaml), rmOptions(1700000100)),
			"check": CheckRemove(context.Background(), s, &log, "demo"),
		} {
			if err == nil || !strings.Contains(err.Error(), ".boks/demo is a link") {
				t.Errorf("%s: %v", what, err)
			}
		}
		if !maps.Equal(before, look()) || strings.Contains(log.String(), "removed") {
			t.Errorf("something was changed, or said to be:\n%s", log.String())
		}
	}
}

// A removal waits behind another app's admission and, refused, leaves that lock alone.
func TestRemoveLeavesAnotherAppsAdmissionAlone(t *testing.T) {
	s := newRmServer(t)
	s.admit = "demo-web.1"
	before := s.state()
	if err := Remove(context.Background(), s, io.Discard, parse(t, rmYaml), rmOptions(1700000000)); err == nil || !strings.Contains(err.Error(), "demo-web") {
		t.Errorf("err = %v", err)
	}
	if !maps.Equal(before, s.state()) {
		t.Error("something changed without the server's lock")
	}
}

// Without anything of the operator's, no directory of boks's is left, and only the two files kept on
// purpose.
func TestRemoveLeavesNoEmptyDirectories(t *testing.T) {
	s := newRmServer(t)
	for _, f := range rmOperators {
		if err := os.RemoveAll(filepath.Join(s.home, f)); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"pgdata", "demo-backup.env", "demo-dir-1700000001.env", "files/uploads"} {
		if err := os.Remove(filepath.Join(s.home, ".boks/demo", d)); err != nil {
			t.Fatal(err)
		}
	}
	if err := Remove(context.Background(), s, io.Discard, parse(t, rmYaml), rmOptions(1700000100)); err != nil {
		t.Fatal(err)
	}
	left, _ := filepath.Glob(filepath.Join(s.home, ".boks/demo/*"))
	if len(left) != 2 {
		t.Errorf("left: %v", left)
	}
	if _, err := os.Stat(filepath.Join(s.home, ".boks/_server/apps/demo")); !os.IsNotExist(err) {
		t.Errorf("the server's files of demo: %v", err)
	}
}

// The look before a removal changes nothing and names all that would go.
func TestCheckRemoveOnlyLooks(t *testing.T) {
	s := newRmServer(t)
	before := s.state()
	var log strings.Builder
	if err := CheckRemove(context.Background(), s, &log, "demo"); err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(before, s.state()) {
		t.Error("the look changed the server")
	}
	for _, want := range []string{"route demo.example → demo-v2-2:3000", "cron: the jobs of demo", "container demo-v1-1", "container demo-v2-2",
		"network boks-demo", ".boks/demo/demo-v1-1700000001.env", ".boks/demo/releases/demo-v1-1700000001.json", ".boks/_server/apps/demo/env", "take demo out of server.yml"} {
		if !strings.Contains(log.String(), want+"\n") && !strings.Contains(log.String(), want+" as well") {
			t.Errorf("not named: %s\n%s", want, log.String())
		}
	}
	if strings.Contains(strings.ReplaceAll(log.String(), "demo-web-1700000001,", ""), "demo-web") {
		t.Errorf("another app's things are named:\n%s", log.String())
	}
}

// The stand-in a cut swap of the proxy left is on the app's network, and its rules have the traffic: rm ends it
// as boks does, never tells the operator to remove it, and removes nothing when it does not go.
func TestRemoveSettlesACutSwapOfTheProxy(t *testing.T) {
	left := func() *rmServer {
		s := newRmServer(t)
		s.boxes["boks-proxy.standin"] = &rmBox{nets: []string{"boks", "boks-demo"}, running: true}
		return s
	}
	s := left()
	before := s.state()
	if err := CheckRemove(context.Background(), s, io.Discard, "demo"); err != nil || !maps.Equal(before, s.state()) {
		t.Errorf("the look: %v", err)
	}
	if err := Remove(context.Background(), s, io.Discard, parse(t, rmYaml), rmOptions(1700000000)); err != nil {
		t.Errorf("rm: %v", err)
	}
	if _, ok := s.nets["boks-demo"]; ok || s.boxes["boks-proxy.standin"] != nil {
		t.Errorf("left: %v %v", s.nets, s.boxes)
	}
	s = left()
	s.stuck = true
	if err := Remove(context.Background(), s, io.Discard, parse(t, rmYaml), rmOptions(1700000000)); err == nil ||
		!strings.Contains(err.Error(), "nothing of demo was removed") || !maps.Equal(before, s.state()) {
		t.Errorf("the stand-in does not go: %v", err)
	}
}
