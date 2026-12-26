package deploy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kopandante/boks/internal/config"
)

// The runner is a shell script, so it is run, not read: under sh, with docker and flock stood in
// by scripts on PATH, against a home directory laid out the way a deploy leaves it.
func runRunner(t *testing.T, app string, setup func(home, bin string)) string {
	t.Helper()
	home, bin := t.TempDir(), newBin(t)
	write := func(p, body string, mode os.FileMode) {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	// docker: `inspect` answers from $RUNNING, `exec -i <c> sh -s` runs the script here and records the container.
	stub(t, bin, "docker", `case "$1" in
  inspect) echo "${RUNNING:-true}" ;;
  exec) echo "exec in $3" >> "$HOME/execs"; sh -s ;;
esac
`)
	// flock: only the non-blocking lock of the descriptor the runner opened is a skip, not a queue.
	stub(t, bin, "flock", "[ \"$*\" = \"-n 9\" ] || { echo \"flock called as: $*\"; exit 2; }\nexit ${FLOCK_RC:-0}\n")
	write(filepath.Join(home, runnerPath(app)), runner, 0o600)
	if setup != nil {
		setup(home, bin)
	}
	// A runner that hangs fails the test instead of the whole run: its background reader would hold
	// the output pipe open, so the wait on it is bounded too.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", filepath.Join(home, runnerPath(app)), app, "tick")
	cmd.WaitDelay = time.Second
	cmd.Env = append(os.Environ(), "HOME="+home, "PATH="+bin)
	for _, kv := range []string{"RUNNING", "FLOCK_RC"} {
		if v, ok := os.LookupEnv("T_" + kv); ok {
			cmd.Env = append(cmd.Env, kv+"="+v)
		}
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("runner failed: %v\n%s", err, out)
	}
	log, _ := os.ReadFile(filepath.Join(home, ".boks", app, "jobs", "tick.log"))
	execs, _ := os.ReadFile(filepath.Join(home, "execs"))
	return string(log) + "--execs--\n" + string(execs)
}

func serve(home, app, rel, container, cmd string) {
	d := filepath.Join(home, ".boks", app)
	os.MkdirAll(filepath.Join(d, "jobs", rel), 0o755)
	os.WriteFile(filepath.Join(d, "serving"), []byte(rel+" "+container+"\n"), 0o600)
	if cmd != "" {
		os.WriteFile(filepath.Join(d, "jobs", rel, "tick.sh"), []byte(cmd+"\n"), 0o600)
	}
}

// The job runs in the serving container, and its exit status — not that of the line that logs it —
// is what the log reports.
func TestRunnerRunsTheJobInTheServingCopyAndLogsItsExit(t *testing.T) {
	out := runRunner(t, "rjob1", func(home, _ string) { serve(home, "rjob1", "r-2", "c-new", "echo hello; exit 3") })
	if !strings.Contains(out, "start release=r-2 container=c-new") || !strings.Contains(out, "hello") ||
		!strings.Contains(out, "end exit=3") || !strings.Contains(out, "exec in c-new") {
		t.Errorf("want the job run in c-new and its exit 3 logged:\n%s", out)
	}
}

// Each reason not to run is a logged skip, and nothing is executed.
func TestRunnerSkipsWithAReason(t *testing.T) {
	cases := map[string]struct {
		setup func(home, bin string)
		env   map[string]string
		want  string
	}{
		"no serving line":                {func(home, _ string) {}, nil, "no serving release recorded"},
		"job not in the serving release": {func(home, _ string) { serve(home, "rjob2", "r-1", "c", "") }, nil, "release r-1 has no job tick"},
		"copy not running":               {func(home, _ string) { serve(home, "rjob2", "r-1", "c", "true") }, map[string]string{"T_RUNNING": "false"}, "c is not running"},
		"previous run going":             {func(home, _ string) { serve(home, "rjob2", "r-1", "c", "true") }, map[string]string{"T_FLOCK_RC": "1"}, "still going"},
	}
	for name, c := range cases {
		for k, v := range c.env {
			t.Setenv(k, v)
		}
		out := runRunner(t, "rjob2", c.setup)
		if !strings.Contains(out, "skip: ") || !strings.Contains(out, c.want) || strings.Contains(out, "exec in") {
			t.Errorf("%s: want a skip naming %q and no exec:\n%s", name, c.want, out)
		}
		for k := range c.env {
			os.Unsetenv(k)
		}
	}
}

// While a deploy of the app holds its lock, a directory, or the cleanup of a cut one does, a file, the
// serving copy is about to change: skip.
func TestRunnerSkipsWhileTheLockIsHeld(t *testing.T) {
	lock := "/tmp/boks-rjob3.lock"
	for holder, take := range map[string]func() error{
		"deploy":  func() error { return os.Mkdir(lock, 0o755) },
		"cleanup": func() error { return os.WriteFile(lock, []byte("token 1\n"), 0o600) },
	} {
		if err := take(); err != nil {
			t.Skip("cannot create the deploy lock: ", err)
		}
		out := runRunner(t, "rjob3", func(home, _ string) { serve(home, "rjob3", "r-1", "c", "true") })
		os.Remove(lock)
		if !strings.Contains(out, "skip: a deploy of rjob3 is in progress") || strings.Contains(out, "exec in") {
			t.Errorf("%s: want a skip:\n%s", holder, out)
		}
	}
}

// local runs the commands boks sends to a server on this machine, in a home directory of its own and
// with only the given PATH: the shell boks writes is run, not compared as text.
type local struct{ home, path string }

func (l local) cmd(ctx context.Context, args []string) *exec.Cmd {
	// Looked up in the given PATH, not in this process's, where exec would find the machine's own: a
	// crontab stood in for must never be the real one, whose table is somebody's. sh alone may be.
	program := filepath.Join(l.home, "not-on-its-PATH", args[0])
	if filepath.IsAbs(args[0]) || args[0] == "sh" {
		program = args[0]
	} else {
		for _, dir := range filepath.SplitList(l.path) {
			if st, err := os.Stat(filepath.Join(dir, args[0])); err == nil && !st.IsDir() {
				program = filepath.Join(dir, args[0])
				break
			}
		}
	}
	// Nor may a script find it there: a PATH with the system's directories runs nothing (newBin).
	if dirs := filepath.SplitList(l.path); slices.Contains(dirs, "/usr/bin") || slices.Contains(dirs, "/bin") {
		program = filepath.Join(l.home, "a-PATH-with-the-real-crontab")
	}
	c := exec.CommandContext(ctx, program, args[1:]...)
	c.Dir, c.Env = l.home, []string{"HOME=" + l.home, "PATH=" + l.path}
	return c
}

func (l local) Run(ctx context.Context, args ...string) (string, error) {
	return output(l.cmd(ctx, args))
}

func (l local) Pipe(ctx context.Context, content []byte, args ...string) (string, error) {
	c := l.cmd(ctx, args)
	c.Stdin = bytes.NewReader(content)
	return output(c)
}

// output is what c prints, or an error with its stderr, as remote's runners give them.
func output(c *exec.Cmd) (string, error) {
	out, err := c.Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return "", fmt.Errorf("%w: %s", err, strings.TrimSpace(string(exit.Stderr)))
	}
	return strings.TrimSpace(string(out)), err
}

// realFlock is a flock(1) for machines without one (macOS): perl takes the lock on the descriptor the
// shell opened, and the lock lasts while the shell keeps it open — as with the real tool.
func realFlock(t *testing.T, bin string) {
	t.Helper()
	if _, err := exec.LookPath("perl"); err != nil {
		t.Skip("perl is needed to stand in for flock")
	}
	stub(t, bin, "flock", `n=; [ "$1" = -n ] && { n=1; shift; }; [ "$1" = -w ] && shift 2
exec perl -MFcntl=:flock -e 'open(my $f, ">&=", $ARGV[0]) or die "fd: $!"; flock($f, LOCK_EX | ($ARGV[1] ? LOCK_NB : 0)) or exit 1' "$1" "$n"
`)
}

// newBin is a directory to be a test's whole PATH: links to the system's programs that boks's scripts and
// the stand-ins run, beside which the test puts its stand-ins. crontab is never among them. With /usr/bin on
// the PATH, sh goes on to the real one when the stand-in is there and does not start — no execute
// bit, a temporary directory on a noexec disk — and a test edits the table of whoever runs it (boks#239).
func newBin(t *testing.T) string {
	t.Helper()
	bin := t.TempDir()
	for _, tool := range []string{"sh", "awk", "cat", "chmod", "cmp", "cp", "cut", "date", "dd", "find", "flock", "grep", "head", "ls", "mkdir", "mkfifo",
		"mktemp", "mv", "perl", "printf", "readlink", "rm", "rmdir", "sed", "sha256sum", "shasum", "sleep", "tail", "tr", "wc"} {
		for _, dir := range []string{"/usr/bin", "/bin"} { // not this process's PATH, which may have anything
			if _, err := os.Stat(filepath.Join(dir, tool)); err != nil {
				continue // flock is not on macOS: realFlock
			}
			if err := os.Symlink(filepath.Join(dir, tool), filepath.Join(bin, tool)); err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	return bin
}

func stub(t *testing.T, dir, name, body string) {
	t.Helper()
	// A write would go through newBin's link to the system's program.
	if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
}

// A server needs both crontab and flock: without either the jobs would never run.
func TestCheckCronNeedsCrontabAndFlock(t *testing.T) {
	cfg := &config.Config{App: "c", Schedules: []config.Schedule{{Name: "j", Cron: "* * * * *", Command: "true"}}}
	for name, tools := range map[string][]string{"none": nil, "crontab only": {"crontab"}, "flock only": {"flock"}, "both": {"crontab", "flock"}} {
		bin := newBin(t)
		if err := os.Remove(filepath.Join(bin, "flock")); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		for _, tool := range tools {
			stub(t, bin, tool, "exit 0\n")
		}
		err := checkCron(context.Background(), local{t.TempDir(), bin}, cfg)
		if (err == nil) != (name == "both") {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

// The app's block replaces its earlier one and leaves the operator's lines and other apps' blocks
// as they were; a release without schedules removes the block, and once it is gone cron is left alone.
func TestApplySchedulesEditsOnlyTheAppsBlock(t *testing.T) {
	home, bin := t.TempDir(), newBin(t)
	// crontab: -l prints the installed table (fails when there is none), a file argument installs it.
	stub(t, bin, "crontab", `echo "$*" >> "$HOME/crontab.calls"
if [ "$1" = -l ]; then cat "$HOME/installed" 2>/dev/null; exit $?; fi
cp "$1" "$HOME/installed"
`)
	realFlock(t, bin)
	r := local{home, bin}
	installed := func() string { b, _ := os.ReadFile(filepath.Join(home, "installed")); return string(b) }
	before := "MAILTO=\"\"\n0 1 * * * /usr/local/bin/backup\n# boks:other begin\n* * * * * sh $HOME/.boks/other/boks-job other x\n# boks:other end\n" +
		"# boks:app begin\n0 0 * * * sh $HOME/.boks/app/boks-job app gone\n# boks:app end\n"
	if err := os.WriteFile(filepath.Join(home, "installed"), []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	// The block on the server says an earlier release left one.
	if err := os.MkdirAll(filepath.Join(home, ".boks", "app"), 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(home, ".boks", "app", "crontab"), []byte("# boks:app begin\n# boks:app end\n"), 0o600)
	cfg := &config.Config{App: "app", Schedules: []config.Schedule{{Name: "warm", Cron: "*/4  * * * *", Command: "true"}}}
	if err := applySchedules(context.Background(), r, io.Discard, cfg); err != nil {
		t.Fatal(err)
	}
	want := "MAILTO=\"\"\n0 1 * * * /usr/local/bin/backup\n# boks:other begin\n* * * * * sh $HOME/.boks/other/boks-job other x\n# boks:other end\n" +
		"# boks:app begin\n*/4 * * * * sh $HOME/.boks/app/boks-job app warm\n# boks:app end\n"
	if got := installed(); got != want {
		t.Errorf("installed crontab:\n%s\nwant:\n%s", got, want)
	}
	if b, err := os.ReadFile(filepath.Join(home, runnerPath("app"))); err != nil || string(b) != runner {
		t.Errorf("the runner must be on the server: %v", err)
	}

	cfg.Schedules = nil
	if err := applySchedules(context.Background(), r, io.Discard, cfg); err != nil {
		t.Fatal(err)
	}
	if got, want := installed(), "MAILTO=\"\"\n0 1 * * * /usr/local/bin/backup\n# boks:other begin\n* * * * * sh $HOME/.boks/other/boks-job other x\n# boks:other end\n"; got != want {
		t.Errorf("after a release without schedules:\n%s\nwant:\n%s", got, want)
	}
	calls, _ := os.ReadFile(filepath.Join(home, "crontab.calls"))
	if err := applySchedules(context.Background(), r, io.Discard, cfg); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.ReadFile(filepath.Join(home, "crontab.calls")); string(again) != string(calls) {
		t.Errorf("with no block left, cron must not be touched: %q", strings.TrimPrefix(string(again), string(calls)))
	}
}

// A server whose user has no crontab yet gets one with just the app's block.
func TestApplySchedulesOnAnEmptyCrontab(t *testing.T) {
	home, bin := t.TempDir(), newBin(t)
	stub(t, bin, "crontab", `if [ "$1" = -l ]; then echo "no crontab for $USER" >&2; exit 1; fi
cp "$1" "$HOME/installed"
`)
	realFlock(t, bin)
	cfg := &config.Config{App: "app", Schedules: []config.Schedule{{Name: "warm", Cron: "0 3 * * *", Command: "true"}}}
	if err := applySchedules(context.Background(), local{home, bin}, io.Discard, cfg); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(home, "installed"))
	if want := "# boks:app begin\n0 3 * * * sh $HOME/.boks/app/boks-job app warm\n# boks:app end\n"; string(b) != want {
		t.Errorf("installed crontab %q, want %q", b, want)
	}
}

// A crontab that cannot be read is not an empty one: neither adding an app's jobs nor removing them
// touches it, and the deploy is refused before it starts (boks#230). A read that breaks off after some
// lines, and one that says nothing, are failures as well.
func TestAnUnreadableCrontabIsLeftAlone(t *testing.T) {
	for name, fail := range map[string]string{
		"refused":  `echo "You (u) are not allowed to use this program (crontab)" >&2; exit 1`,
		"silent":   `exit 1`,
		"cut read": `head -n 1 "$HOME/installed"; echo "crontab: input/output error" >&2; exit 1`,
		"killed":   `kill -9 $$`,
	} {
		t.Run(name, func(t *testing.T) {
			home, bin := t.TempDir(), newBin(t)
			stub(t, bin, "crontab", `if [ "$1" = -l ]; then `+fail+`; fi
cp "$1" "$HOME/installed"
`)
			realFlock(t, bin)
			r := local{home, bin}
			app := "# boks:app begin\n* * * * * sh $HOME/.boks/app/boks-job app j\n# boks:app end\n"
			before := "0 1 * * * backup\n# boks:other begin\n* * * * * other\n# boks:other end\n" + app
			os.WriteFile(filepath.Join(home, "installed"), []byte(before), 0o600)
			with := &config.Config{App: "app", Schedules: []config.Schedule{{Name: "j", Cron: "0 3 * * *", Command: "true"}}}
			if err := checkCron(context.Background(), r, with); err == nil || !strings.Contains(err.Error(), "the crontab was not changed") {
				t.Errorf("the check before a deploy: %v", err)
			}
			for what, cfg := range map[string]*config.Config{"adding": with, "removing": {App: "app"}} {
				os.MkdirAll(filepath.Join(home, ".boks", "app"), 0o700)
				os.WriteFile(filepath.Join(home, ".boks", "app", "crontab"), []byte(app), 0o600)
				if err := applySchedules(context.Background(), r, io.Discard, cfg); err == nil || !strings.Contains(err.Error(), "the crontab was not changed") {
					t.Errorf("%s: %v", what, err)
				}
				if b, _ := os.ReadFile(filepath.Join(home, "installed")); string(b) != before {
					t.Errorf("%s: the crontab was changed:\n%s", what, b)
				}
				// Still there for the next deploy to try again.
				if b, _ := os.ReadFile(filepath.Join(home, ".boks", "app", "crontab")); len(b) == 0 {
					t.Errorf("%s: the app's block is taken for removed", what)
				}
			}
		})
	}
}

// limited runs commands with files capped at 1 or 2 KiB (sh counts in 512 or 1024 bytes), a write past
// which fails: what a full disk does to them, without one.
type limited struct{ local }

func (l limited) Run(ctx context.Context, args ...string) (string, error) {
	return l.local.Run(ctx, append([]string{"sh", "-c", `trap '' XFSZ; ulimit -f 2; exec "$@"`, "sh"}, args...)...)
}

// A disk that fills up while the new table is written: Debian's crontab -l does not notice it and exits 0
// (3.0pl1), nor may another tool. The table is installed only when all of it was written; where the
// file breaks off, at another app's lines or at the app's own, does not matter.
func TestACrontabNotWrittenWholeIsNotInstalled(t *testing.T) {
	app := "# boks:app begin\n* * * * * sh $HOME/.boks/app/boks-job app j\n# boks:app end\n"
	for name, others := range map[string]int{"within the others' lines": 200, "within the app's own": 20} {
		t.Run(name, func(t *testing.T) {
			before := strings.Repeat("0 1 * * * /usr/local/bin/backup-of-it\n", others) + app
			many := &config.Config{App: "app"}
			for i := range 60 {
				many.Schedules = append(many.Schedules, config.Schedule{Name: fmt.Sprint("j", i), Cron: "0 3 * * *", Command: "true"})
			}
			for what, cfg := range map[string]*config.Config{"adding": many, "removing": {App: "app"}} {
				if what == "removing" && others == 20 {
					continue // what is left fits
				}
				home, bin := t.TempDir(), newBin(t)
				stub(t, bin, "crontab", `if [ "$1" = -l ]; then cat "$HOME/installed" 2>/dev/null; exit 0; fi
echo installed >> "$HOME/calls"
`)
				realFlock(t, bin)
				os.WriteFile(filepath.Join(home, "installed"), []byte(before), 0o600)
				os.MkdirAll(filepath.Join(home, ".boks", "app"), 0o700)
				os.WriteFile(filepath.Join(home, ".boks", "app", "crontab"), []byte(app), 0o600)
				r := limited{local{home, bin}}
				if err := applySchedules(context.Background(), r, io.Discard, cfg); err == nil || !strings.Contains(err.Error(), "the crontab was not changed") {
					t.Errorf("%s: %v", what, err)
				}
				if _, err := os.Stat(filepath.Join(home, "calls")); err == nil {
					t.Errorf("%s: a table was installed", what)
				}
				if left, _ := filepath.Glob(filepath.Join(home, ".boks/app/*.new")); left != nil {
					t.Errorf("%s: a part of the table is left: %v", what, left)
				}
			}
		})
	}
}

// Whatever stops the schedules from being applied fails the deploy, though the release serves: its copy is
// recorded and the old one is retired.
func TestDeployFailsWhenItsSchedulesAreNotApplied(t *testing.T) {
	for name, set := range map[string]func(f *fake){
		"the edit": func(f *fake) { f.fail["sh -c "+cronEdit] = errors.New("sh: exit status 1: no space left") },
		"the block": func(f *fake) {
			f.pipeFail = func(path, _ string) error {
				if path == ".boks/bot/crontab" {
					return errors.New("no space left")
				}
				return nil
			}
		},
	} {
		f := routelessFake("healthy")
		f.out["sh -c command -v crontab"] = "yes"
		set(f)
		err := Run(context.Background(), f, io.Discard, parse(t, withSchedule), "v2", quick())
		if err == nil || !strings.Contains(err.Error(), "its schedules were not applied") || !strings.Contains(err.Error(), "no space left") {
			t.Errorf("%s: err = %v", name, err)
		}
		if !strings.HasPrefix(f.uploads[".boks/bot/current"], "bot-v2-") || !f.has("docker rm -v bot-v1-1") {
			t.Errorf("%s: the release must be recorded and the old copy retired: %v", name, f.calls)
		}
	}
}

// cronHome is a server with a crontab of its own, set and read with the crontab command alone.
type cronHome struct {
	local
	t *testing.T
}

// cronProgram is crontab(1) as Debian's: a table is replaced whole or not at all, and -l does not notice a
// failed write.
const cronProgram = `if [ "$1" = -l ]; then
	[ -e "$HOME/installed" ] || { echo "no crontab for u" >&2; exit 1; }
	/bin/cat "$HOME/installed" 2>/dev/null; exit 0
fi
/bin/cp "$1" "$HOME/installing" && /bin/mv "$HOME/installing" "$HOME/installed"
`

// cronBin has the crontab program. Its tests share one, made before any of them runs: a program written
// while another test forks cannot be started for a moment ("text file busy").
func cronBin(t *testing.T) string {
	t.Helper()
	bin := newBin(t)
	stub(t, bin, "crontab", cronProgram)
	if _, err := exec.LookPath("flock"); err != nil {
		realFlock(t, bin)
	}
	return bin
}

func newCronHome(t *testing.T, bin, table, block string) cronHome {
	t.Helper()
	h := cronHome{local{t.TempDir(), bin}, t}
	if err := os.MkdirAll(filepath.Join(h.home, ".boks", "app"), 0o700); err != nil {
		t.Fatal(err)
	}
	h.write("seed", table)
	if _, err := h.Run(context.Background(), "crontab", "seed"); err != nil {
		t.Fatal(err)
	}
	h.write(".boks/app/crontab", block)
	return h
}

func (h cronHome) bin() string { return strings.Split(h.path, ":")[0] }

func (h cronHome) write(p, body string) {
	h.t.Helper()
	if err := os.WriteFile(filepath.Join(h.home, p), []byte(body), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func (h cronHome) table() string {
	h.t.Helper()
	out, err := h.cmd(context.Background(), []string{h.bin() + "/crontab", "-l"}).Output()
	if err != nil {
		h.t.Fatal(err)
	}
	return string(out)
}

const (
	cronOthers = "MAILTO=\"\"\n0 1 * * * /usr/local/bin/backup 100% \xff\t \n# boks:app-web begin\n* * * * * sh $HOME/.boks/app-web/boks-job app-web x\n# boks:app-web end\n"
	cronOwn    = "# boks:app begin\n0 0 * * * sh $HOME/.boks/app/boks-job app gone\n# boks:app end\n"
	cronNew    = "# boks:app begin\n0 3 * * * sh $HOME/.boks/app/boks-job app warm\n# boks:app end\n"
	cronAfter  = "30 2 * * * after\n"
)

// cronEdits are the two edits of a table of cronOthers, cronOwn and cronAfter, and what each makes of it.
var cronEdits = map[string]struct {
	cfg  *config.Config
	want string
}{
	"adding":   {&config.Config{App: "app", Schedules: []config.Schedule{{Name: "warm", Cron: "0 3 * * *", Command: "true"}}}, cronOthers + cronAfter + cronNew},
	"removing": {&config.Config{App: "app"}, cronOthers + cronAfter},
}

// A stand-in that cannot start fails its test: the shell does not go on to this machine's crontab.
func TestAStandInThatDoesNotStartIsNotReplacedByTheRealCrontab(t *testing.T) {
	bin := cronBin(t)
	h := newCronHome(t, bin, cronOthers+cronOwn, cronOwn)
	if err := os.Chmod(filepath.Join(bin, "crontab"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Reads alone, so that a PATH that does lead to the real one changes nothing.
	for _, cmd := range [][]string{{"crontab", "-l"}, {"sh", "-c", "crontab -l"}} {
		if out, err := h.Run(context.Background(), cmd...); err == nil || strings.Contains(err.Error(), "no crontab for") {
			t.Errorf("%v reached another crontab: %q %v", cmd, out, err)
		}
	}
	for _, path := range []string{"/usr/bin", bin + ":/bin"} {
		if err := (local{h.home, path}).cmd(context.Background(), []string{"sh", "-c", "true"}).Run(); err == nil {
			t.Errorf("a command ran with the PATH %s", path)
		}
	}
}

// An operator, who takes no lock, edits the table while boks makes the new one: the edit stays and boks
// refuses, whether there was a table before or not.
func TestAnEditMadeMeanwhileIsNotLost(t *testing.T) {
	bin := cronBin(t)
	real, err := os.Readlink(filepath.Join(bin, "sed"))
	if err != nil {
		t.Fatal(err)
	}
	stub(t, bin, "sed", `cp "$HOME/edited" "$HOME/installed"; exec `+real+` "$@"`+"\n")
	for name, before := range map[string]string{"a table": cronOthers + cronOwn, "none": ""} {
		for what, e := range cronEdits {
			h := newCronHome(t, bin, before, cronOwn)
			if before == "" {
				if err := os.Remove(filepath.Join(h.home, "installed")); err != nil {
					t.Fatal(err)
				}
			}
			h.write("edited", before+cronAfter)
			err := applySchedules(context.Background(), h, io.Discard, e.cfg)
			if err == nil || !strings.Contains(err.Error(), "it was changed meanwhile") || h.table() != before+cronAfter {
				t.Errorf("%s, %s: %v\n%s", name, what, err, h.table())
			}
		}
	}
}

// Every program the edit runs goes wrong in turn: does not start; is killed with its output made and
// empty; writes a part and exits 1; writes a part, or nothing, and exits 0, as Debian's crontab -l does on a full disk
// (but for the install itself, whose word is all there is). Either the table is right and the edit says so, or it is what it was,
// byte for byte, and the edit fails. A crontab.new of an earlier boks, as long as the new table, lies
// beside and never gets in.
func TestAFaultInAnyStepNeverHarmsTheCrontab(t *testing.T) {
	const wrapper = `read -r n < "$HOME/n"; n=$((n+1)); echo "$n" > "$HOME/n"
read -r at fault < "$HOME/fault"
if [ "$n" = "$at" ]; then
	echo "NAME $*" > "$HOME/hit"
	case $fault in
	absent) exit 127;;
	killed) kill -9 $$;;
	nothing) exit 0;;
	esac
	case "NAME $1" in
	"crontab -l"|sed*|cat*|awk*|cmp*|mktemp*) "REAL" "$@" > "$HOME/part"; /usr/bin/head -c $(($(/usr/bin/wc -c < "$HOME/part") / 2)) "$HOME/part";;
	esac
	[ "$fault" = quiet ]; exit
fi
exec "REAL" "$@"
`
	bin, wrapped := cronBin(t), t.TempDir()
	for _, tool := range []string{"mkdir", "flock", "mktemp", "crontab", "sed", "cat", "awk", "cmp", "rm", "cp", "mv", "tee", "wc"} {
		real := ""
		for _, dir := range []string{"/bin", "/usr/bin", bin} { // the last that has it
			if _, err := os.Stat(filepath.Join(dir, tool)); err == nil {
				real = filepath.Join(dir, tool)
			}
		}
		stub(t, wrapped, tool, strings.NewReplacer("NAME", tool, "REAL", real).Replace(wrapper))
	}
	for what, e := range cronEdits {
		for _, fault := range []string{"absent", "killed", "part", "quiet", "nothing"} {
			t.Run(what+" "+fault, func(t *testing.T) {
				t.Parallel()
				before := cronOthers + cronOwn + cronAfter
				var hits []string
				for at := 1; ; at++ {
					h := newCronHome(t, bin, before, cronOwn)
					h.write(".boks/app/crontab.new", strings.Repeat("#", len(e.want)-1)+"\n")
					h.write("n", "0\n")
					h.write("fault", fmt.Sprintln(at, fault))
					// Only the edit runs with the fault: the uploads before it are remote's own.
					mode := map[string]string{"adding": "add", "removing": "remove"}[what]
					if mode == "add" {
						h.write(".boks/app/crontab", cronNew)
					}
					_, err := local{h.home, wrapped}.Run(context.Background(), "/bin/sh", "-c", cronEdit, "boks-cron", "app", ".boks/app/crontab", mode)
					hit, _ := os.ReadFile(filepath.Join(h.home, "hit"))
					if len(hit) == 0 {
						if err != nil || h.table() != e.want {
							t.Fatalf("without a fault: %v\n%s", err, h.table())
						}
						t.Logf("%d programs: %s", at-1, strings.Join(hits, ", "))
						return
					}
					tool, _, _ := strings.Cut(string(hit), " ")
					hits = append(hits, tool)
					if (fault == "quiet" || fault == "nothing") && tool == "crontab" && !strings.HasPrefix(string(hit), "crontab -l") {
						continue
					}
					if got := h.table(); !(err == nil && got == e.want) && !(err != nil && got == before) {
						t.Errorf("%s at program %d (%.60q): err %v, the table is\n%s", fault, at, hit, err, got)
					}
					// What the directory's own making or removal left behind cannot be helped.
					if left, _ := filepath.Glob(filepath.Join(h.home, ".boks/crontab.??????")); left != nil && tool != "rm" && tool != "mktemp" {
						t.Errorf("%s at program %d (%.60q): left %v", fault, at, hit, left)
					}
					if err := applySchedules(context.Background(), h, io.Discard, e.cfg); err != nil || h.table() != e.want {
						t.Errorf("%s at program %d (%.60q): the next run: %v\n%s", fault, at, hit, err, h.table())
					}
				}
			})
		}
	}
}

// The commands of these tests come from the PATH they give, never from this machine's.
func TestLocalTakesNoProgramOfThisMachine(t *testing.T) {
	if out, err := (local{t.TempDir(), t.TempDir()}).Run(context.Background(), "cat", "/dev/null"); err == nil {
		t.Errorf("cat ran without being on the PATH: %q", out)
	}
}

// A block without its end, or with another beginning before it: whose the lines after it are cannot be
// told, so nothing is taken out and the deploy is refused before it starts. An end alone is a line like
// any other.
func TestABlockWithoutItsEndIsNotEdited(t *testing.T) {
	bin := cronBin(t)
	for name, c := range map[string]struct {
		table  string
		broken bool
	}{
		"no end":       {"# boks:app begin\n* * * * * x\n" + cronOthers, true},
		"begins twice": {"# boks:app begin\n* * * * * x\n" + cronOthers + cronOwn, true},
		"an end alone": {cronOthers + "# boks:app end\n" + cronAfter, false},
		"two blocks":   {cronOwn + cronOthers + cronOwn, false},
	} {
		for what, e := range cronEdits {
			h := newCronHome(t, bin, c.table, cronOwn)
			err := applySchedules(context.Background(), h, io.Discard, e.cfg)
			if c.broken && (err == nil || !strings.Contains(err.Error(), `"# boks:app begin" without its "# boks:app end"`) || h.table() != c.table) {
				t.Errorf("%s, %s: %v\n%s", name, what, err, h.table())
			}
			if !c.broken && (err != nil || !strings.HasPrefix(h.table(), cronOthers)) {
				t.Errorf("%s, %s: %v\n%s", name, what, err, h.table())
			}
		}
		if err := checkCron(context.Background(), newCronHome(t, bin, c.table, cronOwn), cronEdits["adding"].cfg); (err != nil) != c.broken {
			t.Errorf("%s: the check before a deploy: %v", name, err)
		}
	}
}

// A log past 1 MB is moved aside before the run writes to it, so a chatty job cannot fill the disk.
func TestRunnerRotatesALargeLog(t *testing.T) {
	big := strings.Repeat("x", 1048577)
	out := runRunner(t, "rjob4", func(home, _ string) {
		serve(home, "rjob4", "r-1", "c", "echo fresh")
		os.WriteFile(filepath.Join(home, ".boks", "rjob4", "jobs", "tick.log"), []byte(big), 0o600)
		t.Cleanup(func() {
			old, _ := os.ReadFile(filepath.Join(home, ".boks", "rjob4", "jobs", "tick.log.1"))
			if string(old) != big {
				t.Errorf("the old log must be kept as tick.log.1 (%d bytes)", len(old))
			}
		})
	})
	if strings.Contains(out, "xxx") || !strings.Contains(out, "fresh") {
		t.Errorf("want the run in a fresh log:\n%.200s", out)
	}
}

// A rollback is refused when any one of the release's commands is gone, the last one included.
func TestJobsPresentChecksEveryCommand(t *testing.T) {
	home := t.TempDir()
	r := local{home, newBin(t)}
	jobs := []config.Schedule{{Name: "a"}, {Name: "b"}}
	dir := filepath.Join(home, ".boks", "app", "jobs", "r-1")
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "a.sh"), []byte("true\n"), 0o600)
	if err := jobsPresent(context.Background(), r, "app", "r-1", jobs); err == nil || !strings.Contains(err.Error(), "b.sh") {
		t.Errorf("want a refusal naming b.sh, got %v", err)
	}
	os.WriteFile(filepath.Join(dir, "b.sh"), []byte("true\n"), 0o600)
	if err := jobsPresent(context.Background(), r, "app", "r-1", jobs); err != nil {
		t.Errorf("all commands are there: %v", err)
	}
}

// Deploys of two apps edit the one crontab at the same time — they hold different app locks — and
// neither block is lost.
func TestApplySchedulesOfTwoAppsAtOnceKeepsBoth(t *testing.T) {
	home, bin := t.TempDir(), newBin(t)
	// A read that returns before the edit is done makes the window in which two unserialized edits would overwrite each other.
	stub(t, bin, "crontab", `if [ "$1" = -l ]; then cat "$HOME/installed" 2>/dev/null || { echo "no crontab for u" >&2; exit 1; }; sleep 0.3; exit 0; fi
cp "$1" "$HOME/installed"
`)
	realFlock(t, bin)
	r := local{home, bin}
	errs := make(chan error, 2)
	for _, app := range []string{"one", "two"} {
		go func(app string) {
			errs <- applySchedules(context.Background(), r, io.Discard,
				&config.Config{App: app, Schedules: []config.Schedule{{Name: "j", Cron: "* * * * *", Command: "true"}}})
		}(app)
	}
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(filepath.Join(home, "installed"))
	if !strings.Contains(string(b), "# boks:one begin") || !strings.Contains(string(b), "# boks:two begin") {
		t.Errorf("both apps' blocks must be installed:\n%s", b)
	}
}

// Removing one app's block while another app adds its own: the removal is serialized too.
func TestApplySchedulesRemovalAlongsideAnotherAppsEdit(t *testing.T) {
	home, bin := t.TempDir(), newBin(t)
	stub(t, bin, "crontab", `if [ "$1" = -l ]; then cat "$HOME/installed" 2>/dev/null || { echo "no crontab for u" >&2; exit 1; }; sleep 0.3; exit 0; fi
cp "$1" "$HOME/installed"
`)
	realFlock(t, bin)
	old := "# boks:two begin\n* * * * * sh $HOME/.boks/two/boks-job two j\n# boks:two end\n"
	os.WriteFile(filepath.Join(home, "installed"), []byte(old), 0o600)
	os.MkdirAll(filepath.Join(home, ".boks", "two"), 0o700)
	os.WriteFile(filepath.Join(home, ".boks", "two", "crontab"), []byte(old), 0o600)
	r := local{home, bin}
	errs := make(chan error, 2)
	go func() {
		errs <- applySchedules(context.Background(), r, io.Discard,
			&config.Config{App: "one", Schedules: []config.Schedule{{Name: "j", Cron: "* * * * *", Command: "true"}}})
	}()
	go func() { errs <- applySchedules(context.Background(), r, io.Discard, &config.Config{App: "two"}) }()
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(filepath.Join(home, "installed"))
	if !strings.Contains(string(b), "# boks:one begin") || strings.Contains(string(b), "# boks:two") {
		t.Errorf("want one's block installed and two's removed:\n%s", b)
	}
}

// One run keeps at most 1 MiB of its output — the rest read to the end, so the job is not stopped
// by a closed pipe — and the exit status logged is still the job's; stderr lands in the log too.
func TestRunnerCapsOneRunsOutputAndKeepsItsExit(t *testing.T) {
	var home string
	out := runRunner(t, "rjob6", func(h, _ string) {
		home = h
		// 1.5 MiB with no newline, then a line on stderr, then exit 42.
		serve(h, "rjob6", "r-1", "c-1", "head -c 1572864 /dev/zero | tr '\\0' z; echo oops >&2; exit 42")
	})
	if !strings.Contains(out, "output past 1 MiB dropped: about") || !strings.Contains(out, "end exit=42") {
		t.Errorf("want the cut named and exit 42:\n%.300s", out[len(out)-300:])
	}
	log, _ := os.ReadFile(filepath.Join(home, ".boks", "rjob6", "jobs", "tick.log"))
	if n := bytes.Count(log, []byte("z")); n != 1048576 {
		t.Errorf("want exactly 1 MiB of the job's output kept, got %d bytes", n)
	}
	if _, err := os.Stat(filepath.Join(home, ".boks", "rjob6", "jobs", "tick.out")); !os.IsNotExist(err) {
		t.Errorf("want the pipe removed: %v", err)
	}
	small := runRunner(t, "rjob7", func(h, _ string) { serve(h, "rjob7", "r-1", "c-1", "echo oops >&2; exit 0") })
	if !strings.Contains(small, "oops") || strings.Contains(small, "dropped") || !strings.Contains(small, "end exit=0") {
		t.Errorf("want stderr kept and nothing dropped:\n%s", small)
	}
}

// A run that fires while the previous one is going logs its skip and leaves the log alone: moving
// it to .log.1 would move the file the running job writes.
func TestRunnerLeavesTheLogOfARunningJobAlone(t *testing.T) {
	t.Setenv("T_FLOCK_RC", "1")
	var home string
	runRunner(t, "rjob8", func(h, _ string) {
		home = h
		serve(h, "rjob8", "r-1", "c-1", "echo hi")
		os.WriteFile(filepath.Join(h, ".boks", "rjob8", "jobs", "tick.log"), bytes.Repeat([]byte("y"), 1048577), 0o600)
	})
	log, _ := os.ReadFile(filepath.Join(home, ".boks", "rjob8", "jobs", "tick.log"))
	if _, err := os.Stat(filepath.Join(home, ".boks", "rjob8", "jobs", "tick.log.1")); !os.IsNotExist(err) || !bytes.Contains(log, []byte("skip: the previous run")) {
		t.Errorf("want the skip appended and no rotation: %v %d", err, len(log))
	}
}

// The command file can go between the check that it is there and the run — a deploy prunes the
// release that served a moment ago — and the run then fails like any job and lets the next one in.
// Opened before the pipe's writer, a missing file would leave the reader waiting for a writer that
// never comes, holding the job's lock, and every later run would skip as still going.
func TestRunnerFinishesWhenTheCommandCannotBeOpened(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a file with no permissions, so the open does not fail")
	}
	var home string
	out := runRunner(t, "rjob9", func(h, _ string) {
		home = h
		serve(h, "rjob9", "r-1", "c-1", "echo hi")
		os.Chmod(filepath.Join(h, ".boks", "rjob9", "jobs", "r-1", "tick.sh"), 0)
	})
	if !strings.Contains(out, "end exit=") || strings.Contains(out, "end exit=0") {
		t.Errorf("want the run finished with a failure logged:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(home, ".boks", "rjob9", "jobs", "tick.out")); !os.IsNotExist(err) {
		t.Errorf("want the pipe removed: %v", err)
	}
}

// What the job writes reaches the log while it runs, as it did before the cap: a job that hangs
// after a line of progress must leave that line where it can be read.
func TestRunnerLogsOutputAsTheJobWritesIt(t *testing.T) {
	out := runRunner(t, "rjob10", func(h, _ string) {
		serve(h, "rjob10", "r-1", "c-1", `echo step1; l="$HOME/.boks/rjob10/jobs/tick.log"; i=0
until grep -q step1 "$l" || [ $i -ge 50 ]; do sleep 0.1; i=$((i+1)); done
grep -q step1 "$l" && echo seen-live`)
	})
	if !strings.Contains(out, "seen-live") {
		t.Errorf("want the job's first line in the log before it ended:\n%s", out)
	}
}
