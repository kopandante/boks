package ci

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os/exec"
	"slices"
	"strings"
	"time"
)

// docker runs one docker command; tests put a fake in its place.
type docker func(ctx context.Context, stdin io.Reader, args ...string) (string, error)

// waitDelay bounds the wait for the children of a command that was cut off: they hold its output open.
const waitDelay = 10 * time.Second

func dockerCLI(ctx context.Context, stdin io.Reader, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.WaitDelay = waitDelay
	var out, errOut bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, &out, &errOut
	if err := cmd.Run(); err != nil {
		// The first word only: the rest of a command line is options, and an option may be a value to keep out of a log.
		return "", fmt.Errorf("docker %s: %w: %s", args[0], err, strings.TrimSpace(errOut.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

// Every container and volume of a job carries its name, so a dispatcher started later finds them.
const (
	labelJob  = "boks.ci.job"
	labelSet  = "boks.ci.set"
	labelPart = "boks.ci.part"
	// The parts besides the sidecars, which go by their own names.
	partJob    = "job"
	partVolume = "volume"
)

// jitFile is where the job container finds the config of its runner. A file and not an option: the options of a
// container are in docker inspect for as long as it lives.
const (
	jitFile = ".boks-jit"
	home    = "/home/runner"
	// The user of ghcr.io/actions/actions-runner.
	runnerUID = 1001
	startJob  = `cd ` + home + ` && ACTIONS_RUNNER_INPUT_JITCONFIG=$(cat ` + jitFile + `) && rm -f ` + jitFile +
		` && export ACTIONS_RUNNER_INPUT_JITCONFIG && exec ./run.sh`
)

func labels(name, set, part string) []string {
	return []string{"--label", labelJob + "=" + name, "--label", labelSet + "=" + set, "--label", labelPart + "=" + part}
}

// volumeArgs, sidecarArgs and jobArgs are the whole command lines of a job, so a test can hold them to a pattern.
func volumeArgs(name string, set Set, suffix string, opts []string) []string {
	a := append([]string{"volume", "create"}, labels(name, set.String(), partVolume)...)
	return append(append(a, expand(name, opts)...), name+"-"+suffix)
}

func sidecarArgs(name string, set Set, s Sidecar) []string {
	a := append([]string{"run", "-d", "--name", name + "-" + s.Name, "--log-opt", "max-size=5m"}, labels(name, set.String(), s.Name)...)
	a = append(append(a, expand(name, s.Run)...), s.Image)
	return append(a, expand(name, s.Cmd)...)
}

func jobArgs(name string, set Set, r Role) []string {
	a := append([]string{"create", "--name", name, "--log-opt", "max-size=5m"}, labels(name, set.String(), partJob)...)
	for _, k := range slices.Sorted(maps.Keys(r.Env)) {
		a = append(a, "-e", k+"="+strings.ReplaceAll(r.Env[k], "{job}", name))
	}
	a = append(a, expand(name, r.Run)...)
	return append(a, "--entrypoint", "/bin/bash", r.Image, "-c", startJob)
}

func expand(name string, in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.ReplaceAll(s, "{job}", name)
	}
	return out
}

// prepare brings up everything a job needs but its container.
func (d docker) prepare(ctx context.Context, name string, set Set, r Role) error {
	for _, suffix := range slices.Sorted(maps.Keys(r.Volumes)) {
		if _, err := d(ctx, nil, volumeArgs(name, set, suffix, r.Volumes[suffix])...); err != nil {
			return err
		}
	}
	for _, s := range r.Sidecars {
		if _, err := d(ctx, nil, sidecarArgs(name, set, s)...); err != nil {
			return fmt.Errorf("sidecar %s: %w", s.Name, err)
		}
	}
	for _, s := range r.Sidecars {
		if len(s.Ready) == 0 {
			continue
		}
		if err := d.ready(ctx, name+"-"+s.Name, s.Ready); err != nil {
			return fmt.Errorf("sidecar %s: %w", s.Name, err)
		}
	}
	return nil
}

func (d docker) ready(ctx context.Context, container string, probe []string) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	for {
		try, stop := context.WithTimeout(ctx, 10*time.Second)
		_, err := d(try, nil, append([]string{"exec", container}, probe...)...)
		stop()
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("not ready in a minute: %w", err)
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// start creates the job's container, puts the runner's config into it and starts it.
func (d docker) start(ctx context.Context, name string, set Set, r Role, jit string) error {
	if _, err := d(ctx, nil, jobArgs(name, set, r)...); err != nil {
		return err
	}
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	if err := errors.Join(
		w.WriteHeader(&tar.Header{Name: jitFile, Mode: 0o600, Size: int64(len(jit)), Uid: runnerUID, Gid: runnerUID}),
		func() error { _, err := io.WriteString(w, jit); return err }(),
		w.Close(),
	); err != nil {
		return err
	}
	if _, err := d(ctx, &b, "cp", "-a", "-", name+":"+home); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Not cut off by a stop: docker may have started the job by then, and it would be taken for one that failed.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	_, err := d(ctx, nil, "start", name)
	return err
}

// parts is the state of each container of a job: running, exited and so on.
func (d docker) parts(ctx context.Context, name string) (map[string]string, error) {
	out, err := d(ctx, nil, "ps", "-a", "--no-trunc", "--filter", "label="+labelJob+"="+name,
		"--format", `{{.Label "`+labelPart+`"}} {{.State}}`)
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if part, state, ok := strings.Cut(l, " "); ok {
			m[part] = state
		}
	}
	return m, nil
}

// remove takes away every container and volume of a job. -v goes with it: the images of the databases declare
// volumes of their own.
func (d docker) remove(ctx context.Context, name string) error {
	ids, err := d(ctx, nil, "ps", "-aq", "--filter", "label="+labelJob+"="+name)
	if err != nil {
		return err
	}
	if ids != "" {
		if _, err := d(ctx, nil, append([]string{"rm", "-fv"}, strings.Fields(ids)...)...); err != nil {
			return err
		}
	}
	vols, err := d(ctx, nil, "volume", "ls", "-q", "--filter", "label="+labelJob+"="+name)
	if err != nil || vols == "" {
		return err
	}
	_, err = d(ctx, nil, append([]string{"volume", "rm", "-f"}, strings.Fields(vols)...)...)
	return err
}

// jobs lists what earlier dispatchers left: the name of each job and the set it belongs to.
func (d docker) jobs(ctx context.Context) (map[string]string, error) {
	jobs := map[string]string{}
	for _, list := range [][]string{{"ps", "-a"}, {"volume", "ls"}} {
		out, err := d(ctx, nil, append(list, "--filter", "label="+labelJob,
			"--format", `{{.Label "`+labelJob+`"}} {{.Label "`+labelSet+`"}}`)...)
		if err != nil {
			return nil, err
		}
		for _, l := range strings.Split(out, "\n") {
			if name, set, ok := strings.Cut(l, " "); ok {
				jobs[name] = set
			}
		}
	}
	return jobs, nil
}

// build makes the images in order. An image that does not build keeps its earlier version, so a registry that is
// down does not stop the jobs.
func (d docker) build(ctx context.Context, images []Image) error {
	var errs []error
	for _, i := range images {
		a := []string{"build", "-q", "-t", i.Tag}
		if i.Pull {
			a = append(a, "--pull")
		}
		for _, k := range slices.Sorted(maps.Keys(i.Args)) {
			a = append(a, "--build-arg", k+"="+i.Args[k])
		}
		if _, err := d(ctx, nil, append(a, i.Context)...); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", i.Tag, err))
		}
	}
	return errors.Join(errs...)
}
