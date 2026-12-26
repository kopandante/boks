// Package ci runs GitHub Actions jobs on this machine on demand (#212): one process holds a runner scale set
// for each pair of repository and label, and starts one container per job when GitHub asks for a runner.
// Nothing runs while there is no job. Which machine a job goes to is its runs-on label, so machines need no
// centre and know nothing of each other.
package ci

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config is the machine's file: the roles a job container can have and the sets it serves. The names of
// repositories and the limits live there, not in boks.
type Config struct {
	// Machine starts the names of the runners and owns the sessions.
	Machine string `yaml:"machine"`
	// Owner is the account the repositories of Sets belong to.
	Owner string `yaml:"owner"`
	// App holds paths, not values: the key stays in its file and never enters a job container.
	App struct {
		ID           string `yaml:"id_file"`
		Key          string `yaml:"key_file"`
		Installation int64  `yaml:"installation"`
	} `yaml:"app"`
	// Labels go to every set besides its own label, so runs-on: [self-hosted, <label>] matches too.
	Labels []string `yaml:"labels"`
	// Metrics is a node_exporter textfile; empty writes none.
	Metrics string `yaml:"metrics"`
	// Probe must succeed on the host before each job: the check that the network guard is in force.
	Probe []string `yaml:"probe"`
	// Mounts are the paths of the host a job may see, read-only.
	Mounts []string `yaml:"mounts"`
	// Slots is how much weight of jobs is up at once on the machine; what does not fit waits. 0 is no limit.
	Slots int `yaml:"slots"`
	// Memory is the second condition of the queue; absent, only the slots count.
	Memory *Memory `yaml:"memory"`
	// Express are the events whose jobs do not wait for a place. Only events whose workflow GitHub takes from the
	// default branch: under any other a pull request would let its own heavy job past the queue.
	Express []string `yaml:"express"`
	// Networks are the docker networks a job may join: the ones the guard of Probe watches.
	Networks []string        `yaml:"networks"`
	Images   []Image         `yaml:"images"`
	Roles    map[string]Role `yaml:"roles"`
	Sets     []Set           `yaml:"sets"`
}

// Image is a local image the dispatcher builds at start and once a day. The order matters: a later image may be
// built from an earlier one.
type Image struct {
	Tag     string            `yaml:"tag"`
	Context string            `yaml:"context"`
	Args    map[string]string `yaml:"args"`
	// Pull refreshes the base; off for an image built from another local one.
	Pull bool `yaml:"pull"`
}

// Role is how the container of a job runs. In Run, Env, volume options and sidecars {job} is the job's name.
type Role struct {
	Image string            `yaml:"image"`
	Run   []string          `yaml:"run"`
	Env   map[string]string `yaml:"env"`
	// Max is how many containers of one set are up at once; 1 when absent.
	Max int `yaml:"max"`
	// Weight is how many of the machine's slots a job takes with its sidecars; 0 when absent, it does not wait.
	Weight int `yaml:"weight"`
	// First puts the jobs of this role before the others in the queue.
	First bool `yaml:"first"`
	// Volumes are created for the job and removed with it: the suffix of the name -> options of docker volume create.
	Volumes map[string][]string `yaml:"volumes"`
	// Sidecars start before the job, in order, and are removed with it. A job whose sidecar dies is stopped.
	Sidecars []Sidecar `yaml:"sidecars"`
}

type Sidecar struct {
	Name  string   `yaml:"name"`
	Image string   `yaml:"image"`
	Run   []string `yaml:"run"`
	Cmd   []string `yaml:"cmd"`
	// Ready is executed inside until it succeeds.
	Ready []string `yaml:"ready"`
}

// Set is one runner scale set: the jobs of one repository with one label.
type Set struct {
	Repo  string `yaml:"repo"`
	Label string `yaml:"label"`
	Role  string `yaml:"role"`
}

func (s Set) String() string { return s.Repo + "/" + s.Label }

// The names become container names, so they keep to what docker takes.
var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

func (c *Config) validate() error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	for what, v := range map[string]string{"machine": c.Machine, "owner": c.Owner} {
		if !nameRE.MatchString(v) {
			bad("%s: %q is not a name", what, v)
		}
	}
	if c.App.ID == "" || c.App.Key == "" || c.App.Installation == 0 {
		bad("app: id_file, key_file and installation are required")
	}
	if len(c.Probe) == 0 {
		bad("probe: required, a job must not start without the network guard")
	}
	if c.Slots < 0 {
		bad("slots: negative")
	}
	if m := c.Memory; m != nil && (!filepath.IsAbs(m.Cgroup) || m.Reserve < 0 || c.Slots == 0) {
		bad("memory: cgroup is an absolute path, reserve is not negative, and slots are required with it")
	}
	for _, e := range c.Express {
		if e != "issue_comment" && e != "pull_request_target" {
			bad("express: %q runs code that is not on the default branch, or is not known to", e)
		}
	}
	for name, r := range c.Roles {
		if !image(r.Image) {
			bad("roles.%s: image %q", name, r.Image)
		}
		if r.Max < 0 {
			bad("roles.%s: max is negative", name)
		}
		if r.Weight < 0 {
			bad("roles.%s: weight is negative", name)
		}
		if err := c.checkRun(r.Run); err != nil {
			bad("roles.%s: %w", name, err)
		}
		parts := map[string]bool{partJob: true, partVolume: true}
		for _, s := range r.Sidecars {
			if !nameRE.MatchString(s.Name) || !image(s.Image) || parts[s.Name] {
				bad("roles.%s: a sidecar needs an image and a name of its own, not %q", name, s.Name)
			}
			parts[s.Name] = true
			if err := c.checkRun(s.Run); err != nil {
				bad("roles.%s.%s: %w", name, s.Name, err)
			}
		}
		for v, opts := range r.Volumes {
			if !nameRE.MatchString(v) {
				bad("roles.%s: volume %q is not a name", name, v)
			}
			if err := checkVolume(opts); err != nil {
				bad("roles.%s.%s: %w", name, v, err)
			}
		}
	}
	seen := map[string]bool{}
	for _, s := range c.Sets {
		if !nameRE.MatchString(s.Repo) || !nameRE.MatchString(s.Label) {
			bad("sets: %q is not a repository and a label", s)
		}
		if _, ok := c.Roles[s.Role]; !ok {
			bad("sets: %s: no role %q", s, s.Role)
		}
		if seen[s.String()] {
			bad("sets: %s is listed twice", s)
		}
		seen[s.String()] = true
	}
	return errors.Join(errs...)
}

// allowed are the options of docker run a role may use, each with a value. A list of what is allowed and not of what is
// not: a job runs the code of a pull request, and docker has more ways to hand it the host than a list would name.
var allowed = map[string]bool{
	"--cpus": true, "--memory": true, "--pids-limit": true, "--shm-size": true, "--cgroup-parent": true,
	"--network": true, "--dns": true, "--tmpfs": true, "-v": true, "-e": true, "--group-add": true, "--security-opt": true,
}

// image tells an image from an option: docker would read a leading dash as one.
func image(ref string) bool { return ref != "" && ref[0] != '-' }

func (c *Config) checkRun(run []string) error {
	guarded := false
	for i := 0; i < len(run); i++ {
		name, value, eq := strings.Cut(run[i], "=")
		if !allowed[name] {
			return fmt.Errorf("option %q is not allowed", run[i])
		}
		if !eq {
			if i++; i == len(run) {
				return fmt.Errorf("option %s has no value", name)
			}
			value = run[i]
		}
		switch name {
		case "--network":
			if !slices.Contains(c.Networks, value) && !strings.HasPrefix(value, "container:{job}-") {
				return fmt.Errorf("network %q: neither one of networks nor that of the job's own sidecar", value)
			}
			guarded = true
		case "--security-opt":
			if !slices.Contains([]string{"seccomp=unconfined", "apparmor=unconfined", "no-new-privileges"}, value) {
				return fmt.Errorf("--security-opt %s is not allowed", value)
			}
		case "--cgroup-parent":
			if !nameRE.MatchString(value) || !strings.HasSuffix(value, ".slice") {
				return fmt.Errorf("--cgroup-parent %s is not a slice", value)
			}
		case "-e":
			// Without a value docker takes it from the environment of the dispatcher.
			if !strings.Contains(value, "=") {
				return fmt.Errorf("-e %s: no value", value)
			}
		case "-v":
			src, _, _ := strings.Cut(strings.TrimPrefix(value, "{job}-"), ":")
			if !nameRE.MatchString(src) && !(slices.Contains(c.Mounts, src) && strings.HasSuffix(value, ":ro")) {
				return fmt.Errorf("mount %q: neither a named volume nor a path of mounts with :ro", value)
			}
		}
	}
	if !guarded { // docker would take its default bridge, which the guard does not watch
		return errors.New("--network is required")
	}
	return nil
}

// checkVolume takes a plain volume or one in memory; the local driver can also bind a path of the host.
func checkVolume(opts []string) error {
	for i, o := range opts {
		if i%2 == 0 && o == "--opt" && i+1 < len(opts) {
			continue
		}
		if i%2 == 1 && (o == "type=tmpfs" || o == "device=tmpfs" || strings.HasPrefix(o, "o=") && !strings.Contains(o, "bind")) {
			continue
		}
		return fmt.Errorf("volume option %q is not allowed", o)
	}
	if len(opts) > 0 && !slices.Contains(opts, "type=tmpfs") {
		return errors.New("a volume with options is one of type=tmpfs")
	}
	return nil
}
