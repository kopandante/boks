package deploy

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// brought is a state of the server at the moment the cleanup of a failed stop-first deploy runs. demo-old-1
// served and was stopped by the deploy; demo-v2-2 is its new copy, demo-v3-3 the copy of another run.
type brought struct {
	removal string // of v2: none (it never ran), ok, unlisted (removed, and docker does not list), stays
	beside  string // another copy that ran before this deploy and was not stopped yet: no, yes
	other   string // v3: no, serves, runs (without serving)
	ps      string // docker's answer about what runs: ok, once (fails once), fails
	asked   string // who says which copy serves: proxy, silent (the proxy does not answer), record (no routes)
	lock    string // the app's: ours, free, stuck
}

// table is the decision, the first row that fits. "" fits anything. It is the one in docs/architecture.md.
var table = []struct {
	brought
	starts bool // demo-old-1 starts
	loud   bool // a message with commands goes to the server's log
}{
	{brought{removal: "stays"}, false, true},
	{brought{other: "serves", ps: "ok", asked: "proxy"}, false, false},
	{brought{other: "serves", ps: "once", asked: "proxy"}, false, false},
	{brought{other: "serves", ps: "ok", asked: "record"}, false, false},
	{brought{other: "serves", ps: "once", asked: "record"}, false, false},
	{brought{ps: "fails"}, true, true},
	{brought{other: "serves", asked: "silent"}, true, true},
	{brought{other: "runs"}, true, true},
	{brought{lock: "stuck"}, true, true},
	{brought{}, true, false},
}

func (row brought) fits(b brought) bool {
	for _, f := range [][2]string{{row.removal, b.removal}, {row.beside, b.beside}, {row.other, b.other}, {row.ps, b.ps}, {row.asked, b.asked}, {row.lock, b.lock}} {
		if f[0] != "" && f[0] != f[1] {
			return false
		}
	}
	return true
}

// The commands act on box/<name>, which holds running or exited; <x>-fails holds how many more times x fails.
// They are functions of the shell that runs the script, which is what makes every state cheap to try.
const bringBackDocker = `fails() { read -r n 2>/dev/null < "$1-fails" || return 1; [ "$n" -gt 0 ] || return 1; echo $((n-1)) > "$1-fails"; echo "Cannot connect to the Docker daemon" >&2; }
docker() {
	for last; do :; done
	case "$*" in
	"ps -a "*) ! fails psa || return 1; [ ! -e box/demo-v2-2 ] || echo demo-v2-2;;
	"ps "*) ! fails ps || return 1; for f in box/*; do read -r is < "$f"; [ "$is" != running ] || echo "${f#box/}"; done;;
	"exec "*) ! fails caddy || return 1; read -r is < caddy; echo "$is";;
	"stop "*) [ -e "box/$last" ] && echo exited > "box/$last";;
	"rm "*) ! fails rm || return 1; rm -f "box/$last";;
	"start "*) ! fails start || return 1; [ -e "box/$last" ] && echo running > "box/$last";;
	esac
}
sleep() { :; }
logger() { echo "$*" >> logged; }
`

// mainScript is what main ran in the place of bringBackRule before boks#235 (4797a4ca).
const mainScript = `trap '' HUP INT PIPE TERM
%sdocker start demo-old-1 2>&1 >/dev/null
true`

// run runs script on a server in state b, and says what then runs and what the server's log has.
func (b brought) run(t *testing.T, script string) (up []string, logged string) {
	t.Helper()
	dir := t.TempDir()
	write := func(name, body string) {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write("box/demo-old-1", "exited\n")
	serving := "demo-old-1"
	if b.removal != "none" {
		write("box/demo-v2-2", "running\n")
	}
	switch b.removal {
	case "unlisted":
		write("psa-fails", "99\n")
	case "stays":
		write("rm-fails", "99\n")
	}
	if b.beside == "yes" {
		write("box/demo-v9-9", "running\n")
	}
	if b.other != "no" {
		write("box/demo-v3-3", "running\n")
	}
	if b.other == "serves" {
		serving = "demo-v3-3"
	}
	switch b.ps {
	case "once":
		write("ps-fails", "1\n")
	case "fails":
		write("ps-fails", "99\n")
	}
	if b.asked == "record" {
		write(".boks/demo/serving", serving+" "+serving+"\n")
	} else {
		write(".boks/_proxy/routes/demo.json", "7\n{}\n")
		write("caddy", `{"handle":[{"upstreams":[{"dial": "`+serving+`:3000"}]}]}`+"\n")
	}
	if b.asked == "silent" {
		write("caddy-fails", "99\n")
	}
	write("tmp/x", "")
	if b.lock != "free" && b.lock != "taken over" {
		if err := os.Mkdir(filepath.Join(dir, "tmp/boks-demo.lock"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if b.lock == "ours" {
		if err := os.Symlink("demo.1", filepath.Join(dir, "tmp/boks.admit.lock")); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("sh", "-c", bringBackDocker+strings.ReplaceAll(script, "/tmp/boks", dir+"/tmp/boks"))
	cmd.Dir, cmd.Env = dir, []string{"PATH=/usr/bin:/bin"}
	_ = cmd.Run()
	if _, err := os.Stat(filepath.Join(dir, "tmp/boks-demo.lock")); (err == nil) != (b.lock != "free") {
		t.Errorf("%+v: the app's lock was changed", b)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "box/*"))
	for _, f := range files {
		if body, _ := os.ReadFile(f); strings.TrimSpace(string(body)) == "running" {
			up = append(up, filepath.Base(f))
		}
	}
	body, _ := os.ReadFile(filepath.Join(dir, "logged"))
	return up, string(body)
}

// Every state there is, against the table; and in none of them is the app worse off than main left it: if the
// copy that serves runs there, it runs here (the reviews of boks#238).
func TestBringBackFollowsTheTable(t *testing.T) {
	was := bringBackWait
	bringBackWait = 3 * time.Second
	t.Cleanup(func() { bringBackWait = was })
	var states []brought
	for _, removal := range []string{"none", "ok", "unlisted", "stays"} {
		for _, beside := range []string{"no", "yes"} {
			for _, other := range []string{"no", "serves", "runs"} {
				for _, ps := range []string{"ok", "once", "fails"} {
					for _, asked := range []string{"proxy", "silent", "record"} {
						for _, lock := range []string{"ours", "free", "stuck"} {
							states = append(states, brought{removal, beside, other, ps, asked, lock})
						}
					}
				}
			}
		}
	}
	row := func(b brought) int {
		for i, r := range table {
			if r.fits(b) {
				return i
			}
		}
		return -1
	}
	used := map[int]bool{}
	for _, b := range states {
		used[row(b)] = true
	}
	if len(used) != len(table) || used[-1] {
		t.Errorf("%d states use rows %v of %d", len(states), used, len(table))
	}
	const parts = 8
	for part := range parts {
		t.Run(fmt.Sprint(part), func(t *testing.T) {
			t.Parallel()
			for i := part; i < len(states); i += parts {
				states[i].check(t, table[row(states[i])].starts, table[row(states[i])].loud)
			}
		})
	}
}

func (b brought) check(t *testing.T, starts, loud bool) {
	name, rm := "demo-v2-2", "docker stop demo-v2-2 2>&1 >/dev/null\ndocker rm -f -v demo-v2-2 2>&1 >/dev/null\nleft=$(docker ps -a x) && [ -z \"$left\" ] || exit 1\n"
	if b.removal == "none" {
		name, rm = "", ""
	}
	live := []string{"demo-old-1"}
	if b.beside == "yes" {
		live = append(live, "demo-v9-9")
	}
	up, logged := b.run(t, bringBackScript("demo", name, []string{"demo-old-1"}, live, "demo.1"))
	if slices.Contains(up, "demo-old-1") != starts {
		t.Errorf("%+v: want the old copy started %v, running %v", b, starts, up)
	}
	if told := strings.Contains(logged, "docker start demo-old-1"); told != loud {
		t.Errorf("%+v: want the server's log told %v, it has %q", b, loud, logged)
	}
	serving := "demo-old-1"
	if b.other == "serves" {
		serving = "demo-v3-3"
	}
	if onMain, _ := b.run(t, fmt.Sprintf(mainScript, rm)); slices.Contains(onMain, serving) && !slices.Contains(up, serving) {
		t.Errorf("%+v: %s serves on main (%v) and not here (%v)", b, serving, onMain, up)
	}
}

// A docker start that fails for a moment is asked again; one that goes on failing is told to a person.
func TestBringBackStartsAgain(t *testing.T) {
	for fails, starts := range map[string]bool{"3": true, "99": false} {
		b := brought{"none", "no", "no", "ok", "proxy", "ours"}
		up, logged := b.run(t, "echo "+fails+" > start-fails\n"+bringBackScript("demo", "", []string{"demo-old-1"}, []string{"demo-old-1"}, "demo.1"))
		if slices.Contains(up, "demo-old-1") != starts || strings.Contains(logged, "docker start demo-old-1") == starts {
			t.Errorf("%s failures: running %v, log %q", fails, up, logged)
		}
	}
}

// The lock the cleanup took is cleared by hand while it starts the old copy, and another run takes it: it is
// that run's, and stays (boks#243).
func TestBringBackLeavesALockThatIsNotItsOwn(t *testing.T) {
	for holder, take := range map[string]string{
		"a deploy":        "mkdir /tmp/boks-demo.lock",
		"another cleanup": "echo another > /tmp/boks-demo.lock",
	} {
		b := brought{"none", "no", "no", "ok", "proxy", "taken over"}
		script := strings.Replace(bringBackScript("demo", "", []string{"demo-old-1"}, []string{"demo-old-1"}, "demo.1"),
			"\nstart() {", "\nrm -rf /tmp/boks-demo.lock; "+take+"\nstart() {", 1)
		if up, _ := b.run(t, script); !slices.Contains(up, "demo-old-1") {
			t.Errorf("%s: the old copy was not started: %v", holder, up)
		}
	}
}
