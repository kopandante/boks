package main

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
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
# slow makes the step a signal is aimed at last: it says it began, and acts only after a while.
if [ -e "slow-$1" ]; then rm "slow-$1"; touch began; sleep 1; trap 'touch acted' EXIT; fi
case "$*" in
"network inspect"*) echo '{"boks.app":"demo"}';;
"image inspect"*) echo '["CMD","true"]';;
"inspect --type image"*) echo '[]';;
"inspect --format"*) echo healthy;;
"container inspect --format {{.State.Running}}"*) grep -q running "box/$last" && echo true || echo false;;
"container inspect"*) echo 0;;
"ps -aq"*|"volume ls"*) ;;
"ps -a --filter name="*) for f in box/*; do n=${f#box/}; case "$*" in *"name=^$n\$"*) printf '%s\tdemo\n' "$n";; esac; done;;
"ps -a --filter label="*) for f in box/*; do printf '%s\t[]\tstop-first\n' "${f#box/}"; done;;
"ps --filter label="*) for f in box/*; do grep -q running "$f" && echo "${f#box/}"; done; true;;
"run -d"*) while [ $# -gt 0 ]; do [ "$1" = --name ] && echo running > "box/$2"; shift; done;;
stop*) echo exited > "box/$last";;
start*) echo running > "box/$last";;
rm*) rm -f "box/$last";;
esac
`

// signalled is a boks deploying in a process group of its own, as a shell runs it, against the server
// in dir.
type signalled struct {
	t   *testing.T
	dir string
	cmd *exec.Cmd
	out bytes.Buffer
}

func deployUntil(t *testing.T, step string) *signalled {
	t.Helper()
	dir := t.TempDir()
	for _, d := range []string{"bin", "tmp", "box", "ssh"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{"ssh/ssh": fakeSSH, "bin/docker": fakeDocker, "box/demo-old-1": "running\n", "slow-" + step: "",
		"boks.yml": "app: demo\nimage: ghcr.io/x/demo\nservers: [a]\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	s := &signalled{t: t, dir: dir, cmd: exec.Command(os.Args[0], "-test.run=^TestInterruptedBoks$")}
	s.cmd.Env = append(os.Environ(), "BOKS_TEST_SERVER="+dir, "BOKS_TEST_EXE="+os.Args[0],
		// Under -race a process sleeps a second as it exits, and every ssh here is one.
		"GORACE=atexit_sleep_ms=0", "PATH="+dir+"/ssh:"+os.Getenv("PATH"))
	s.cmd.Stdout, s.cmd.Stderr = &s.out, &s.out
	s.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	s.cmd.WaitDelay = 5 * time.Second
	if err := s.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Kill(-s.cmd.Process.Pid, syscall.SIGKILL) })
	s.await("began")
	return s
}

// await waits for the slow docker command to say it began, or that it acted.
func (s *signalled) await(what string) {
	s.t.Helper()
	for end := time.Now().Add(20 * time.Second); !s.has(what); time.Sleep(10 * time.Millisecond) {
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
	os.Exit(run([]string{"-f", filepath.Join(dir, "boks.yml"), "deploy", "v2"}, os.Stdout, os.Stderr))
}

// TestServerSide is sshd and what it runs, for fakeSSH: killing the ssh that waits for it does not stop it.
func TestServerSide(t *testing.T) {
	script := os.Getenv("BOKS_TEST_SCRIPT")
	if script == "" {
		t.Skip("run by the ssh of the tests of signals")
	}
	cmd := exec.Command("sh", "-c", script)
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
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		for _, step := range []string{"pull", "stop", "run"} {
			t.Run(sig.String()+" during "+step, func(t *testing.T) {
				t.Parallel()
				s := deployUntil(t, step)
				s.signal(sig)
				if sig == syscall.SIGHUP {
					s.signal(sig) // the kernel's and the shell's
				}
				err := s.cmd.Wait()
				s.await("acted")
				if s.cmd.ProcessState.ExitCode() != 1 {
					t.Errorf("want boks to end by itself with 1, got %v\n%s", err, s.out.String())
				}
				if s.has("tmp/boks-demo.lock") || s.has("tmp/boks.admit.lock") {
					t.Errorf("a lock was left\n%s", s.out.String())
				}
				if got := s.boxes(); got != "demo-old-1 running" {
					t.Errorf("containers: %s\n%s", got, s.out.String())
				}
			})
		}
	}
}

// The second signal ends boks at once, its ssh with it, and says what may be left.
func TestASecondSignalExitsAtOnce(t *testing.T) {
	s := deployUntil(t, "run")
	children := func() []string {
		out, _ := exec.Command("pgrep", "-P", strconv.Itoa(s.cmd.Process.Pid)).Output()
		return strings.Fields(string(out))
	}
	ssh := children()
	if len(ssh) == 0 {
		t.Fatal("no ssh under way")
	}
	s.signal(syscall.SIGINT)
	time.Sleep(200 * time.Millisecond)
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
