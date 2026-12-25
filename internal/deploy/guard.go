package deploy

import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/kopandante/boks/internal/remote"
)

// guard brings the old copies of a stop-first run back when its boks is gone in the middle: killed outright, or
// cut off from the server. A cleanup needs a boks to start it, and between the stop of the old copy and the new
// one ready the app has no other (boks#248).
//
// It is a process on the server, armed before the first stop. The boks shows itself every GuardBeat; not seen for
// GuardGone, it is taken for dead, and the old copies come back by bringBackRule. A boks that was only slow may go
// on after that, so the guard and the start of the new copy pass one file between them: a rename that only one of
// them can make. The start makes it for as long as docker takes, and the guard, once it has made it, for good.
//
// It ends with the server: a reboot in the middle of a run is not covered.
type guard struct {
	r    remote.Runner
	dir  string
	stop func()
	off  bool
}

// GuardBeat and GuardGone, the latter in seconds. Longer than a stop_timeout may be (45s), so that a stop the dead
// boks asked for is over: a start of a copy still stopping does nothing. And longer than a dropped connection takes
// to be made anew.
var (
	GuardBeat = 5 * time.Second
	GuardGone = 60
)

// GuardName, StartName and DisarmName are $0 of the guard's scripts, which a test runner knows them by.
const (
	GuardName  = "boks-guard"
	StartName  = "boks-guarded-start"
	DisarmName = "boks-guard-off"
)

// guardLost is what a run says that finds its guard has acted.
const guardLost = "this run was out of touch with the server for so long that the previous copies were started again without it"

// guardScript is what is brought back (bringBackSet), then the guard. It counts its own seconds: a clock that
// jumps must not make a live boks a dead one.
const guardScript = `umask 077 && mkdir "$guard" && : > "$guard/armed" || exit 1
(
unseen=0
while sleep 1; do
	if [ -e "$guard/off" ] || [ ! -d "$guard" ]; then rm -rf "$guard"; exit; fi
	if rm "$guard/seen"; then unseen=0; else unseen=$((unseen+1)); fi
	[ "$unseen" -lt "$gone" ] || ! mv "$guard/armed" "$guard/fired" || break
done
logger -t boks "$app: the boks deploying $new is gone; starting $* again; 'boks unlock' before the next deploy"
until mine=$(docker ps -a --filter "$exact" --filter "label=boks.app=$app" --format '{{.Names}}'); do sleep 1; done
[ -n "$mine" ] || new=
rm -rf "$guard"
` + bringBackRule + `
) </dev/null >/dev/null 2>&1 &`

// startScript runs the command that starts the new copy, unless the guard has acted.
const startScript = `mv "$1/armed" "$1/starting" 2>/dev/null || { echo '` + guardLost + `' >&2; exit 1; }
g=$1; shift
"$@"; st=$?
mv "$g/starting" "$g/armed"
exit $st`

// disarmScript may be run again: its answer may have been lost.
const disarmScript = `[ -e "$1/off" ] || mv "$1/armed" "$1/off" 2>/dev/null || { echo '` + guardLost + `' >&2; exit 1; }`

// armGuard sets a guard for the run whose new copy is name, over the copies live.
func armGuard(ctx context.Context, r remote.Runner, app, name string, live []string, token string) (*guard, error) {
	g := &guard{r: r, dir: "/tmp/boks.guard." + name}
	set := "guard=" + remote.Quote(g.dir) + " gone=" + strconv.Itoa(GuardGone) + "\n"
	if _, err := r.Run(ctx, "sh", "-c", remote.Unstoppable+set+bringBackSet(app, name, live, live, token)+guardScript, GuardName, name); err != nil {
		return nil, fmt.Errorf("could not set the guard that would start the old copies again without boks: %w", err)
	}
	// Past an interrupt too: the cleanup is the live boks's.
	beat, stop := context.WithCancel(context.WithoutCancel(ctx))
	g.stop = sync.OnceFunc(stop)
	go func() {
		t := time.NewTicker(GuardBeat)
		defer t.Stop()
		for {
			select {
			case <-beat.Done():
				return
			case <-t.C:
				once, done := context.WithTimeout(beat, 4*GuardBeat)
				_, _ = r.Run(once, "touch", g.dir+"/seen")
				done()
			}
		}
	}()
	return g, nil
}

// start is args, the command that starts the new copy, as one that starts none once the guard has acted.
func (g *guard) start(args ...string) []string {
	if g == nil {
		return args
	}
	return append([]string{"sh", "-c", remote.Unstoppable + startScript, StartName, g.dir}, args...)
}

// disarm ends the guard. An error means that it may have acted: the old copies run, and the new one must go.
func (g *guard) disarm(ctx context.Context) error {
	if g == nil || g.off {
		return nil
	}
	// An interrupt that comes once the new copy is ready no longer undoes the run.
	_, err := g.r.Run(context.WithoutCancel(ctx), "sh", "-c", disarmScript, DisarmName, g.dir)
	if err == nil {
		g.off = true
		g.stop()
	}
	return err
}
