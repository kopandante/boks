package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kopandante/boks/internal/deploy"
	"github.com/kopandante/boks/internal/remote"
)

// The server of these tests is a directory: ssh runs the script it is given in it, with /tmp turned into
// a tmp of its own and docker the one below, whose containers are files holding running or exited. As on
// a real one, a command goes on when its ssh dies: TestServerSide runs it out of the client's reach.
const fakeSSH = `#!/bin/sh
for a in "$@"; do [ "$a" = -O ] && exit 0; script=$a; done
cd "$BOKS_TEST_SERVER" || exit 1
script=$(printf '%s\n' "$script" | sed "s#/tmp/boks#$BOKS_TEST_SERVER/tmp/boks#g")
BOKS_TEST_SCRIPT=$script exec "$BOKS_TEST_EXE" "-test.run=^TestServerSide$"
`

const fakeDocker = `#!/bin/sh
for a in "$@"; do last=$a; done
echo "$1 $last" >> calls
# The second to stop a container whose stop is held returns once it is stopped; and, unless its removal is held
# too, once it is gone, so that what it asks next is always asked of a container that is not there.
if [ "$1" = stop ] && [ "$(cat held-stop 2>/dev/null)" = "$last" ]; then touch joined
  while grep -q running "box/$last" 2>/dev/null; do sleep 0.05; done
  while [ ! -e hold-rm ] && [ ! -e held-rm ] && [ -e "box/$last" ]; do sleep 0.05; done
fi
step=$1
[ "$1" != login ] || echo $$ > login-pid
case "$*" in "inspect --format {{if .State.Health}}"*) step=health;; esac
# slow makes the step a signal is aimed at last: it says it began, and acts only after its seconds.
# A step that is held says so and acts only once the test lets it go.
if [ -e "hold-$step" ]; then rm "hold-$step"; echo "$last" > "held-$step"; until [ -e "go-$step" ]; do sleep 0.05; done; rm "go-$step"; fi
# As docker does, stop waits for a stop of the same container already under way, and no container is an error.
gone() { echo "Error response from daemon: No such container: $last" >&2; exit 1; }
if [ -e "slow-$step" ]; then s=$(cat "slow-$step"); rm "slow-$step"; touch began; sleep "$s" >/dev/null 2>&1; trap 'touch acted' EXIT; fi
# ps-fails has how many more times docker does not say what runs.
case "$*" in "ps --filter label="*)
  n=$(cat ps-fails 2>/dev/null || echo 0)
  if [ "$n" -gt 0 ]; then echo $((n-1)) > ps-fails; echo 'Cannot connect to the Docker daemon' >&2; exit 1; fi;;
esac
case "$*" in
info*) echo '{}';;
login*) cat >/dev/null; mkdir -p conf; echo '{"auths":{"ghcr.io":{"auth":"dG9rZW4="}}}' > conf/config.json;;
logout*) echo '{"auths":{}}' > conf/config.json;;
"network inspect"*) echo '{"boks.app":"demo"}';;
"image inspect"*) echo '["CMD","true"]';;
"inspect --type image"*) echo '[]';;
"inspect --format"*) cat health;;
"container inspect --format {{.State.Running}}"*) [ -e "box/$last" ] || gone; grep -q running "box/$last" && echo true || echo false;;
"container inspect"*) echo 0;;
"ps -aq"*|"volume ls"*) ;;
"ps -a --filter name="*) for f in box/*; do n=${f#box/}; case "$*" in *"name=^$n\$"*) printf '%s\tdemo\n' "$n";; esac; done;;
"ps -a --filter label="*) for f in box/*; do printf '%s\t[]\tstop-first\n' "${f#box/}"; done;;
"ps --filter label="*) for f in box/*; do grep -q running "$f" && echo "${f#box/}"; done; true;;
"run -d"*) while [ $# -gt 0 ]; do [ "$1" = --name ] && echo running > "box/$2"; shift; done;;
stop*) [ -e "box/$last" ] || gone; echo exited > "box/$last";;
start*) [ -e "box/$last" ] || gone; echo running > "box/$last";;
pull*) [ ! -e pull-fails ] || { echo 'Error response from daemon: manifest unknown' >&2; exit 1; }; echo 'Digest: sha256:pulled';;
rm*) rm -f "box/$last";;
esac
[ "$(cat box/* 2>/dev/null | grep -c running)" -lt 2 ] || touch two-copies
`

// fakeLego takes a second over its certificate, and says so when it is told to stop.
const fakeLego = `#!/bin/sh
trap 'touch "$BOKS_TEST_SERVER/lego-cut"; exit 1' INT TERM HUP
touch "$BOKS_TEST_SERVER/began"
sleep 1 & wait $!
touch "$BOKS_TEST_SERVER/acted"
`

// signalled is a boks deploying in a process group of its own, as a shell runs it, against the server
// in dir.
type signalled struct {
	t   *testing.T
	dir string
	cmd *exec.Cmd
	out bytes.Buffer
}

// setting is what a test changes of the deploy: local has boks run on the server itself, as deploy-hook
// does; takes is how many seconds the step does, one if unset; health is what docker says of a new copy;
// wrap runs boks under a command.
type setting struct {
	local        bool
	takes        int
	health, yaml string
	args, wrap   []string
	stderr       *os.File
}

const demoYAML = "app: demo\nimage: ghcr.io/x/demo\nservers: [a]\n"

// deployUntil starts the deploy and returns once docker's step is under way; with no step it
// returns at once.
func deployUntil(t *testing.T, step string, c setting) *signalled {
	t.Helper()
	dir := t.TempDir()
	for _, d := range []string{"bin", "tmp", "box", "ssh"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if c.health == "" {
		c.health = "healthy"
	}
	if c.yaml == "" {
		c.yaml = demoYAML
	}
	if c.args == nil {
		c.args = []string{"deploy", "v2"}
	}
	for name, body := range map[string]string{"ssh/ssh": fakeSSH, "ssh/lego": fakeLego, "bin/docker": fakeDocker,
		"bin/logger":     "#!/bin/sh\necho \"$*\" >> \"$BOKS_TEST_SERVER/logged\"\n",
		"box/demo-old-1": "running\n", "health": c.health + "\n", "boks.yml": c.yaml} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	s := &signalled{t: t, dir: dir}
	// What a killed boks left running on the server ends before the server goes.
	t.Cleanup(func() {
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if busy, _ := filepath.Glob(filepath.Join(dir, "busy-*")); len(busy) == 0 {
				return
			}
		}
	})
	if step != "" {
		s.slow(step, max(c.takes, 1))
	}
	s.start(c)
	if step != "" {
		s.await("began")
	}
	return s
}

// start runs boks against the server as c says; s.cmd is that run.
func (s *signalled) start(c setting) {
	s.t.Helper()
	argv := append(c.wrap, os.Args[0], "-test.run=^TestInterruptedBoks$")
	s.cmd = exec.Command(argv[0], argv[1:]...)
	path := s.dir + "/ssh:" + os.Getenv("PATH")
	if c.local {
		path = s.dir + "/bin:" + path
	}
	s.cmd.Env = append(os.Environ(), "BOKS_TEST_SERVER="+s.dir, "BOKS_TEST_EXE="+os.Args[0], "BOKS_TEST_LOCAL="+strconv.FormatBool(c.local),
		"BOKS_TEST_ARGS="+strings.Join(c.args, " "), "DOCKER_CONFIG="+s.dir+"/conf", "SHOP_TOKEN=t0ken",
		// Under -race a process sleeps a second as it exits, and every ssh here is one.
		"GORACE=atexit_sleep_ms=0", "PATH="+path)
	s.cmd.Stdout, s.cmd.Stderr = &s.out, &s.out
	if c.stderr != nil {
		s.cmd.Stderr = c.stderr
	}
	s.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	s.cmd.WaitDelay = 5 * time.Second
	if err := s.cmd.Start(); err != nil {
		s.t.Fatal(err)
	}
	pid := s.cmd.Process.Pid
	s.t.Cleanup(func() { _ = syscall.Kill(-pid, syscall.SIGKILL) })
}

// slow has docker's next call of step take seconds.
func (s *signalled) slow(step string, seconds int) {
	s.t.Helper()
	for _, f := range []string{"began", "acted"} {
		_ = os.Remove(filepath.Join(s.dir, f))
	}
	if err := os.WriteFile(filepath.Join(s.dir, "slow-"+step), []byte(strconv.Itoa(seconds)), 0o600); err != nil {
		s.t.Fatal(err)
	}
}

// cleanedUp is what a run that did not deploy must leave: no lock, no guard to act later, and the old copy
// running alone.
func (s *signalled) cleanedUp() {
	s.t.Helper()
	if s.has("tmp/boks-demo.lock") || s.has("tmp/boks.admit.lock") {
		s.t.Errorf("a lock was left\n%s", s.out.String())
	}
	// The guard's directory goes within a second of this, by the guard itself.
	if armed, _ := filepath.Glob(filepath.Join(s.dir, "tmp/boks.guard.*/armed")); len(armed) > 0 {
		s.t.Errorf("a guard was left\n%s", s.out.String())
	}
	if got := s.boxes(); got != "demo-old-1 running" {
		s.t.Errorf("containers: %s\n%s", got, s.out.String())
	}
}

// await waits for the slow docker command to say it began, or that it acted. Its bound is for a run that
// hangs, not one that is slow.
func (s *signalled) await(what string) {
	s.t.Helper()
	for end := time.Now().Add(2 * time.Minute); !s.has(what); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			s.t.Fatalf("the slow docker command never %s", what)
		}
	}
}

func (s *signalled) has(name string) bool {
	_, err := os.Lstat(filepath.Join(s.dir, name))
	return err == nil
}

// signal signals the whole group, as a terminal does.
func (s *signalled) signal(sig syscall.Signal) {
	if err := syscall.Kill(-s.cmd.Process.Pid, sig); err != nil {
		s.t.Fatal(err)
	}
}

func (s *signalled) boxes() string {
	var out []string
	files, _ := filepath.Glob(filepath.Join(s.dir, "box/*"))
	for _, f := range files {
		b, _ := os.ReadFile(f)
		out = append(out, filepath.Base(f)+" "+strings.TrimSpace(string(b)))
	}
	return strings.Join(out, ", ")
}

// TestInterruptedBoks is the boks the tests below signal, in a process of its own.
func TestInterruptedBoks(t *testing.T) {
	dir := os.Getenv("BOKS_TEST_SERVER")
	if dir == "" {
		t.Skip("run by the tests of signals")
	}
	socketRoot = dir
	deploy.GuardBeat, deploy.GuardGone = 200*time.Millisecond, 6
	if os.Getenv("BOKS_TEST_LOCAL") == "true" {
		connect = func(string) remote.Runner { return onServer{dir} }
	}
	os.Exit(run(append([]string{"-f", filepath.Join(dir, "boks.yml")}, strings.Fields(os.Getenv("BOKS_TEST_ARGS"))...), os.Stdout, os.Stderr))
}

// onServer is the runner of a boks on the server itself, with /tmp turned as fakeSSH turns it.
type onServer struct{ dir string }

func (o onServer) Run(ctx context.Context, args ...string) (string, error) {
	return o.Pipe(ctx, nil, args...)
}

func (o onServer) Pipe(ctx context.Context, content []byte, args ...string) (string, error) {
	moved := make([]string, len(args))
	for i, a := range args {
		moved[i] = strings.ReplaceAll(a, "/tmp/boks", o.dir+"/tmp/boks")
	}
	return remote.Local{Dir: o.dir}.Pipe(ctx, content, moved...)
}

// TestServerSide is sshd and what it runs, for fakeSSH: killing the ssh that waits for it does not stop it.
func TestServerSide(t *testing.T) {
	script := os.Getenv("BOKS_TEST_SCRIPT")
	if script == "" {
		t.Skip("run by the ssh of the tests of signals")
	}
	// The file is there while the command runs, whatever became of its ssh (deployUntil).
	cmd := exec.Command("sh", "-c", ": > busy-$$; "+script+"; st=$?; rm -f busy-$$; exit $st")
	cmd.Env = append(os.Environ(), "PATH="+filepath.Join(os.Getenv("BOKS_TEST_SERVER"), "bin")+":"+os.Getenv("PATH"))
	// Copied, not handed over: the command must not hold the output of an ssh that is gone.
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, struct{ io.Writer }{os.Stdout}, struct{ io.Writer }{os.Stderr}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if cmd.Run() != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

// Ctrl-C, a cancelled CI job or a closed terminal in the middle of a stop-first deploy: the docker
// command under way finishes on the server, the new copy goes, the old one runs again, and both locks
// are given back (boks#54). The signals are real and go to the whole process group.
func TestASignalMidDeployCleansUp(t *testing.T) {
	for _, local := range []bool{false, true} {
		for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
			for _, step := range []string{"pull", "stop", "run"} {
				t.Run(fmt.Sprintf("%s during %s, on the server %v", sig, step, local), func(t *testing.T) {
					t.Parallel()
					s := deployUntil(t, step, setting{local: local})
					s.signal(sig)
					if sig == syscall.SIGHUP {
						s.signal(sig) // the kernel's and the shell's
					}
					err := s.cmd.Wait()
					if step != "pull" { // a pull is cut
						s.await("acted")
					}
					if s.cmd.ProcessState.ExitCode() != 1 {
						t.Errorf("want boks to end by itself with 1, got %v\n%s", err, s.out.String())
					}
					s.cleanedUp()
				})
			}
		}
	}
}

// SIGHUP to the group again and again, all through the cleanup: every command of it acts, and both locks are
// given back (boks#243).
func TestRepeatedHangupsLeaveNoLock(t *testing.T) {
	for i := range 12 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			s := deployUntil(t, "run", setting{local: i%2 == 0})
			ended := make(chan struct{})
			go func() { _ = s.cmd.Wait(); close(ended) }()
			for on := true; on; {
				_ = syscall.Kill(-s.cmd.Process.Pid, syscall.SIGHUP)
				select {
				case <-ended:
					on = false
				case <-time.After(200 * time.Microsecond):
				}
			}
			s.cleanedUp()
		})
	}
}

// GNU timeout, which CI runs boks under, sends its signal to the process and then to the group: that is
// one signal, and the cleanup runs to its end. BOKS_TEST_TIMEOUTS runs the real one more times.
func TestATimeoutIsOneSignal(t *testing.T) {
	t.Run("twice in a row", func(t *testing.T) {
		t.Parallel()
		s := deployUntil(t, "health", setting{health: "starting"})
		_ = syscall.Kill(s.cmd.Process.Pid, syscall.SIGTERM)
		time.Sleep(50 * time.Millisecond)
		s.signal(syscall.SIGTERM)
		_ = s.cmd.Wait()
		if s.cmd.ProcessState.ExitCode() != 1 {
			t.Errorf("exit %d\n%s", s.cmd.ProcessState.ExitCode(), s.out.String())
		}
		s.cleanedUp()
	})
	timeout, err := exec.LookPath("timeout")
	if err != nil {
		t.Skip("no timeout on this machine")
	}
	times, _ := strconv.Atoi(os.Getenv("BOKS_TEST_TIMEOUTS"))
	for i := range max(times, 2) {
		t.Run(fmt.Sprint("timeout ", i), func(t *testing.T) {
			t.Parallel()
			s := deployUntil(t, "health", setting{health: "starting", wrap: []string{timeout, "--signal=TERM", "600"}})
			// Its timer is SIGALRM: sent now, it runs out while the new copy is waited for, however slow the machine.
			_ = syscall.Kill(s.cmd.Process.Pid, syscall.SIGALRM)
			_ = s.cmd.Wait()
			if s.cmd.ProcessState.ExitCode() != 124 || !strings.Contains(s.out.String(), "finishing the step under way") {
				t.Errorf("want the timeout to end the run, got %d\n%s", s.cmd.ProcessState.ExitCode(), s.out.String())
			}
			s.cleanedUp()
		})
	}
}

// A second signal while the new copy of a stop-first deploy is being stopped, as a cancelled GitHub job
// sends it: boks is gone, and the server still puts the old copy back (boks#222).
func TestASecondSignalMidCleanupKeepsTheAppUp(t *testing.T) {
	for _, local := range []bool{false, true} {
		t.Run(fmt.Sprint("on the server ", local), func(t *testing.T) {
			t.Parallel()
			s := deployUntil(t, "health", setting{health: "starting", local: local})
			s.await("acted")
			s.slow("stop", 2)
			s.signal(syscall.SIGINT)
			s.await("began")
			s.signal(syscall.SIGTERM)
			_ = s.cmd.Wait()
			if s.has("acted") || s.cmd.ProcessState.ExitCode() != 130 {
				t.Errorf("want boks gone with 130 before the stop ended, got %d\n%s", s.cmd.ProcessState.ExitCode(), s.out.String())
			}
			for end := time.Now().Add(10 * time.Second); s.boxes() != "demo-old-1 running"; time.Sleep(20 * time.Millisecond) {
				if time.Now().After(end) {
					t.Fatalf("containers: %s\n%s", s.boxes(), s.out.String())
				}
			}
		})
	}
}

// let has the held step of docker go on; hold has its next call wait for that.
func (s *signalled) let(step string)  { s.touch("go-" + step) }
func (s *signalled) hold(step string) { s.touch("hold-" + step) }

func (s *signalled) touch(name string) { s.t.Helper(); s.write(name, "") }

func (s *signalled) write(name, body string) {
	s.t.Helper()
	if err := os.WriteFile(filepath.Join(s.dir, name), []byte(body), 0o600); err != nil {
		s.t.Fatal(err)
	}
}

// guarded says whether a guard of a stop-first run is still on the server.
func (s *signalled) guarded() bool {
	g, _ := filepath.Glob(filepath.Join(s.dir, "tmp/boks.guard.*"))
	return len(g) > 0
}

// until waits for cond, for as long as a run that hangs is told from a slow one.
func (s *signalled) until(what string, cond func() bool) {
	s.t.Helper()
	for end := time.Now().Add(2 * time.Minute); !cond(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			s.t.Fatalf("never %s: %s\n%s", what, s.boxes(), s.out.String())
		}
	}
}

// The server's cleanup outlives its boks by the stop of the new copy, and the app is unlocked meanwhile.
// Whatever comes next, one copy runs in the end, and never two at once (boks#235, the review of boks#238).
func TestACleanupThatOutlivesItsRunMeetsTheNextOne(t *testing.T) {
	const old = "demo-old-1 running"
	v3 := setting{args: []string{"deploy", "v3"}}
	gone := func(s *signalled) func() bool { return func() bool { return !strings.Contains(s.boxes(), "demo-v2-") } }
	// The cleanup has removed v2 and found the app's lock held: it asks for the lock right after.
	atLock := func(s *signalled) { s.until("v2 removed", gone(s)); time.Sleep(time.Second) }
	health := func(s *signalled, h string) {
		if err := os.WriteFile(filepath.Join(s.dir, "health"), []byte(h+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fails := func(s *signalled, times string) {
		if err := os.WriteFile(filepath.Join(s.dir, "ps-fails"), []byte(times), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	unlock := func(s *signalled) {
		s.start(setting{args: []string{"unlock", "--own"}})
		if err := s.cmd.Wait(); err != nil {
			t.Fatalf("%v\n%s", err, s.out.String())
		}
	}
	for _, c := range []struct {
		name string
		next func(s *signalled)
		want string
	}{
		{"left alone", func(s *signalled) { unlock(s); s.let("stop") }, old},
		{"docker does not say what runs, once", func(s *signalled) { unlock(s); fails(s, "1"); s.let("stop") }, old},
		{"docker never says what runs", func(s *signalled) {
			unlock(s)
			fails(s, "99")
			s.let("stop")
			s.until("told the server's log", func() bool {
				b, _ := os.ReadFile(filepath.Join(s.dir, "logged"))
				return strings.Contains(string(b), "docker start demo-old-1")
			})
		}, old},
		{"v3 finds v2 still stopping", func(s *signalled) {
			unlock(s)
			health(s, "healthy")
			s.start(v3)
			s.until("v3 waiting for v2 to stop", func() bool { return s.has("joined") })
			s.let("stop")
			if err := s.cmd.Wait(); err != nil {
				t.Errorf("v3: %v\n%s", err, s.out.String())
			}
		}, "demo-v3-"},
		{"v3 pulls for long", func(s *signalled) {
			// The old copy comes back while the image of the next deploy is still on its way (boks#243).
			unlock(s)
			health(s, "healthy")
			s.hold("pull")
			s.start(v3)
			s.until("v3 pulling", func() bool { return s.has("held-pull") })
			s.let("stop")
			for end := time.Now().Add(15 * time.Second); s.boxes() != old; time.Sleep(20 * time.Millisecond) {
				if time.Now().After(end) {
					t.Errorf("the app is down while v3 pulls: %s", s.boxes())
					break
				}
			}
			s.let("pull")
			if err := s.cmd.Wait(); err != nil {
				t.Errorf("v3: %v\n%s", err, s.out.String())
			}
		}, "demo-v3-"},
		{"v3 does not pull", func(s *signalled) {
			unlock(s)
			s.touch("pull-fails")
			s.hold("pull")
			s.start(v3)
			s.until("v3 pulling", func() bool { return s.has("held-pull") })
			s.let("stop")
			atLock(s)
			s.let("pull")
			if s.cmd.Wait() == nil {
				t.Error("want v3 to fail")
			}
		}, old},
		{"v3 starts first and is not healthy", func(s *signalled) {
			unlock(s)
			s.hold("rm")
			s.start(v3)
			s.until("v3 waiting for v2 to stop", func() bool { return s.has("joined") })
			s.let("stop")
			s.until("v3 started", func() bool { return strings.Contains(s.boxes(), "demo-v3-") })
			s.let("rm")
			atLock(s)
			health(s, "unhealthy")
			if s.cmd.Wait() == nil {
				t.Error("want v3 to fail")
			}
		}, old},
		{"v3 comes after the cleanup and is not healthy", func(s *signalled) {
			unlock(s)
			s.hold("pull")
			s.start(v3)
			s.until("v3 pulling", func() bool { return s.has("held-pull") })
			s.let("stop")
			atLock(s)
			health(s, "unhealthy")
			s.let("pull")
			if s.cmd.Wait() == nil {
				t.Error("want v3 to fail")
			}
		}, old},
		{"between the two calls of unlock", func(s *signalled) {
			// boks unlock's two, with the cleanup at the lock in the moment between them.
			_ = os.Remove(filepath.Join(s.dir, "tmp/boks.admit.lock"))
			s.let("stop")
			atLock(s)
			_ = os.Remove(filepath.Join(s.dir, "tmp/boks-demo.lock"))
		}, old},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			s := deployUntil(t, "health", setting{health: "starting"})
			s.await("acted")
			s.hold("stop")
			s.signal(syscall.SIGINT)
			s.until("stopping v2", func() bool { return s.has("held-stop") })
			s.signal(syscall.SIGTERM)
			_ = s.cmd.Wait()
			c.next(s)
			one := func() bool {
				got := s.boxes()
				return strings.HasPrefix(got, c.want) && strings.HasSuffix(got, " running") && !strings.Contains(got, ",")
			}
			for end := time.Now().Add(15 * time.Second); !one() || s.has("tmp/boks-demo.lock"); time.Sleep(20 * time.Millisecond) {
				if time.Now().After(end) {
					t.Fatalf("want %s alone and no lock, got %q, locked %v\n%s", c.want, s.boxes(), s.has("tmp/boks-demo.lock"), s.out.String())
				}
			}
			// What a cleanup still at the lock would do, it does within its next second.
			time.Sleep(2 * time.Second)
			if !one() || s.has("two-copies") || s.has("tmp/boks.admit.lock") {
				t.Errorf("two copies at once %v, now %q\n%s", s.has("two-copies"), s.boxes(), s.out.String())
			}
		})
	}
}

// A login that takes longer than boks gives a command to end on the server is ended with it: nothing is
// left that could write the token later (boks#235).
func TestASignalMidLoginLeavesNoToken(t *testing.T) {
	s := deployUntil(t, "login", setting{local: true, takes: 13, yaml: demoYAML + "registry: {host: ghcr.io, token_env: SHOP_TOKEN}\n"})
	s.await("login-pid")
	_ = syscall.Kill(s.cmd.Process.Pid, syscall.SIGTERM)
	_ = s.cmd.Wait()
	b, _ := os.ReadFile(filepath.Join(s.dir, "login-pid"))
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	if syscall.Kill(pid, 0) == nil {
		t.Errorf("docker login still runs and will write the token\n%s", s.out.String())
	}
	if b, _ := os.ReadFile(filepath.Join(s.dir, "conf/config.json")); strings.Contains(string(b), "ghcr.io") {
		t.Errorf("the token is left: %s", b)
	}
}

// deploy-hook's pull runs on the server beside boks: told to stop, by one signal or two, it logs out of
// the registry before it goes.
func TestASignalMidPullLeavesNoToken(t *testing.T) {
	for _, sigs := range [][]syscall.Signal{{syscall.SIGTERM}, {syscall.SIGINT, syscall.SIGTERM}} {
		t.Run(fmt.Sprint(sigs), func(t *testing.T) {
			t.Parallel()
			s := deployUntil(t, "pull", setting{local: true, takes: 15, yaml: demoYAML + "registry: {host: ghcr.io, token_env: SHOP_TOKEN}\n"})
			token := func() bool {
				b, err := os.ReadFile(filepath.Join(s.dir, "conf/config.json"))
				return err != nil || strings.Contains(string(b), "ghcr.io")
			}
			if !token() {
				t.Fatal("the pull is not logged in")
			}
			for _, sig := range sigs {
				_ = syscall.Kill(s.cmd.Process.Pid, sig)
			}
			_ = s.cmd.Wait()
			for end := time.Now().Add(5 * time.Second); token(); time.Sleep(20 * time.Millisecond) {
				if len(sigs) == 1 || time.Now().After(end) {
					t.Fatalf("the token is left on the server\n%s", s.out.String())
				}
			}
		})
	}
}

// An interrupted cert run lets lego finish the certificate, and does not blame the DNS token.
func TestASignalLetsLegoFinish(t *testing.T) {
	s := deployUntil(t, "", setting{args: []string{"cert", "renew"}, yaml: demoYAML + "ports: [{name: web, port: 80, host: a.lab.example.com}]\n" +
		"cert: {domains: ['*.lab.example.com'], dns: cloudflare, email: a@b.c}\n"})
	s.await("began")
	s.signal(syscall.SIGINT)
	_ = s.cmd.Wait()
	if !s.has("acted") || s.has("lego-cut") {
		t.Errorf("lego was cut\n%s", s.out.String())
	}
	if out := s.out.String(); s.cmd.ProcessState.ExitCode() != 1 || strings.Contains(out, "token") || !strings.Contains(out, "interrupted") {
		t.Errorf("exit %d\n%s", s.cmd.ProcessState.ExitCode(), out)
	}
}

// A reader of stderr that hangs with its pipe full does not hold up the signals.
func TestASecondSignalWithStderrStuck(t *testing.T) {
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	defer write.Close()
	_ = write.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
	for err == nil {
		_, err = write.Write(make([]byte, 4096))
	}
	s := deployUntil(t, "run", setting{stderr: write})
	s.signal(syscall.SIGINT)
	s.signal(syscall.SIGTERM)
	gone := make(chan struct{})
	go func() { _ = s.cmd.Wait(); close(gone) }()
	select {
	case <-gone:
		if s.cmd.ProcessState.ExitCode() != 130 {
			t.Errorf("exit %d", s.cmd.ProcessState.ExitCode())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the second signal did not end boks")
	}
}

// The second signal ends boks at once, its ssh with it, and says what may be left.
func TestASecondSignalExitsAtOnce(t *testing.T) {
	s := deployUntil(t, "health", setting{health: "starting"})
	s.await("acted")
	s.slow("stop", 4)
	s.signal(syscall.SIGINT)
	s.await("began")
	children := func() []string {
		out, _ := exec.Command("pgrep", "-P", strconv.Itoa(s.cmd.Process.Pid)).Output()
		return strings.Fields(string(out))
	}
	ssh := children()
	if len(ssh) == 0 {
		t.Fatal("no ssh under way")
	}
	time.Sleep(repeatWindow + 200*time.Millisecond) // sooner, it would be the first one again
	s.signal(syscall.SIGINT)
	_ = s.cmd.Wait()
	if s.has("acted") || s.cmd.ProcessState.ExitCode() != 130 {
		t.Errorf("want boks gone with 130 before the docker command acted, got %d\n%s", s.cmd.ProcessState.ExitCode(), s.out.String())
	}
	if !strings.Contains(s.out.String(), "boks unlock") {
		t.Errorf("want the locks named: %s", s.out.String())
	}
	for _, pid := range ssh {
		n, _ := strconv.Atoi(pid)
		for end := time.Now().Add(2 * time.Second); syscall.Kill(-n, 0) == nil; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("ssh %d outlived boks", n)
			}
		}
	}
	s.await("acted")
}
