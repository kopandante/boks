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
	Probe  []string        `yaml:"probe"`
	Images []Image         `yaml:"images"`
	Roles  map[string]Role `yaml:"roles"`
	Sets   []Set           `yaml:"sets"`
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
	// Max is how many jobs of one set run at once; 1 when absent.
	Max int `yaml:"max"`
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
	for name, r := range c.Roles {
		if r.Image == "" {
			bad("roles.%s: image is required", name)
		}
		if r.Max < 0 {
			bad("roles.%s: max is negative", name)
		}
		if err := forbidden(r.Run); err != nil {
			bad("roles.%s: %w", name, err)
		}
		for _, s := range r.Sidecars {
			if !nameRE.MatchString(s.Name) || s.Image == "" {
				bad("roles.%s: a sidecar needs a name and an image", name)
			}
			if err := forbidden(s.Run); err != nil {
				bad("roles.%s.%s: %w", name, s.Name, err)
			}
		}
		for v := range r.Volumes {
			if !nameRE.MatchString(v) {
				bad("roles.%s: volume %q is not a name", name, v)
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

// forbidden refuses the options that would hand a job the host: a job runs the code of a pull request.
func forbidden(run []string) error {
	for i, a := range run {
		name, value, eq := strings.Cut(a, "=")
		if !eq && i+1 < len(run) {
			value = run[i+1]
		}
		switch {
		case name == "--privileged":
			return errors.New("--privileged gives a job the host")
		case strings.Contains(a, "docker.sock"):
			return errors.New("docker.sock gives a job the host")
		case slices.Contains([]string{"--network", "--net", "--pid", "--ipc", "--userns", "--uts"}, name) && value == "host":
			return fmt.Errorf("%s host gives a job the host", name)
		}
	}
	return nil
}
