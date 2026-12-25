package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/kopandante/boks/internal/hostname"
	"golang.org/x/net/idna"
	"gopkg.in/yaml.v3"
)

const (
	// DefaultProxyImage is pinned by digest: a proxy that changes under a moving tag changes every app's
	// routing. It is boks's own build (proxy/Dockerfile): Caddy 2.11.7 — the newest on Docker Hub on
	// 2026-10-06, and the one boks-lab was measured with — the forward proxy a server's egress needs, the
	// ban handler (proxy/ban) a server's ban needs and the gate (proxy/gate) a server's gate needs.
	DefaultProxyImage = "ghcr.io/kopandante/boks-caddy:2.11.7-fp0aab84d-ban9-gate4-go1.27.3@sha256:30f5f15024947950fa823ec3bd311c5ecd1fe6433eb3d2a531d7379150e53253"
	DefaultKeep       = 3
	// MaxAppLen keeps a copy's name (app-tag-time) one DNS label.
	MaxAppLen            = 51
	DefaultDeployTimeout = "60s"
	// DefaultDrainTimeout is kamal-proxy's: how long the previous copy may go on finishing the requests
	// it holds once the routes have moved, before it is stopped.
	DefaultDrainTimeout = "30s"
	// DefaultHealthInterval is shorter than docker's 30s on purpose: docker runs the first check only
	// after one interval, and a deploy without routes waits on that answer — at 30s a 60s deploy_timeout
	// would see two checks at most.
	DefaultHealthInterval = "5s"

	// ReplaceOverlap starts the new copy beside the old one and moves the routes once it is healthy:
	// no downtime, but for a moment two copies run, on the same volumes.
	ReplaceOverlap = "overlap"
	// ReplaceStopFirst stops the old copy before the new one starts, for storage that takes one
	// writer at a time (SQLite): two copies on one volume could corrupt it. The app is down for the
	// length of the swap.
	ReplaceStopFirst = "stop-first"
)

var (
	nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	// memoryRe is docker's own format narrowed to what cannot be misread: a whole number and a unit.
	// Docker takes a bare number as bytes, so `memory: 512` would be a 512-byte limit no container
	// survives; fractions and suffixes like `MB` or `GiB` are left out because they read as one thing
	// and mean another depending on who parses them.
	memoryRe = regexp.MustCompile(`^([1-9][0-9]*)([bkmgBKMG])$`)
	// cpusRe is a CPU count as docker takes it, down to its precision of a hundredth.
	cpusRe = regexp.MustCompile(`^(0|[1-9][0-9]{0,2})(\.[0-9]{1,2})?$`)
	// registryHostRe is a registry as docker names it in an image reference: a lowercase DNS name with
	// at least one dot, or an IPv4 address, and an optional port. No scheme and no path — the
	// repository belongs in image.
	registryHostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+(:[0-9]{1,5})?$`)
	envNameRe      = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
	// signalRe is a signal as docker names it, written the one way that cannot be misread.
	signalRe = regexp.MustCompile(`^SIG[A-Z0-9]+$`)
	// pathRe is a route prefix: absolute, segments of URL-safe characters, no trailing slash.
	pathRe = regexp.MustCompile(`^(/[A-Za-z0-9._~!$&'()+,;=:@%-]+)+$`)
	// headerRe is a header field name as HTTP defines a token, narrowed to what headers are written with.
	headerRe       = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	registryUserRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@+-]*$`)
)

// DefaultRegistryUser is the user name Depot's registry takes with a token as the password.
const DefaultRegistryUser = "x-token"

// DefaultPidsLimit is the pids limit of an app whose config sets none. The busiest containers on the
// servers boks runs peaked at 89 tasks (grafana; Convex, Postgres and Next.js stay under 60,
// measured 2026-10-12), so it leaves them several times their peak and still stops a fork bomb.
const DefaultPidsLimit = 512

// minMemory is the smallest limit docker accepts; below it `docker run` refuses, and it is better
// to hear that from the config than from a half-done deploy.
const minMemory = 6 << 20

// Port is one published port of the app, routed by the proxy under its own host.
// The json tags are load-bearing, not decoration: a deploy stores this spec verbatim in the
// container's `boks.ports` label and in the release snapshot a rollback reads back, so the
// field names must survive a rename of the Go fields.
type Port struct {
	Name string `yaml:"name" json:"name"`
	Port int    `yaml:"port" json:"port"`
	// Host is the domain the port is served on; `*.example.com` serves every name one label below it,
	// and needs a `cert:` covering it, since HTTP-01 cannot issue a wildcard.
	Host       string `yaml:"host" json:"host"`
	HealthPath string `yaml:"health_path" json:"health_path"`
	HealthPort int    `yaml:"health_port" json:"health_port"`
	// Path serves only requests under this prefix — the path itself and anything below it — so ports,
	// and apps, can share a host on different paths; empty is the whole host.
	Path string `yaml:"path" json:"path,omitempty"`
	// StripPath removes Path from the request before it reaches the app; PathRewrite puts another
	// prefix in its place (`/api/cn/images` → `/img`). At most one of them.
	StripPath   bool   `yaml:"strip_path" json:"strip_path,omitempty"`
	PathRewrite string `yaml:"path_rewrite" json:"path_rewrite,omitempty"`
	// Headers are set on the request to the app and on the response to the visitor; an empty value
	// removes the header.
	Headers *Headers `yaml:"headers" json:"headers,omitempty"`
}

// Headers changes headers on a port's way to the app and back.
type Headers struct {
	Request  map[string]string `yaml:"request" json:"request,omitempty"`
	Response map[string]string `yaml:"response" json:"response,omitempty"`
}

// Network is a Docker network a container of the app joins, with the aliases it answers to there.
// The json tags are load-bearing: a release snapshot stores the networks verbatim, and a rollback
// reads them back to put the container where that release had it.
type Network struct {
	Name    string   `json:"name"`
	Aliases []string `json:"aliases,omitempty"`
}

// Listen publishes a port of the container on one private address of the host — `docker run -p
// address:host_port:port` — for clients on another server, over a private network such as WireGuard:
// Postgres or Redis on one server, the apps that use them on another. Only a private address is
// taken (CheckListen), because Docker's DNAT goes around the host's own INPUT rules: a port published
// on a public address, or on all of them, is open to the internet whatever the firewall says. The
// json tags are load-bearing: a release snapshot stores the publications verbatim, and a rollback
// publishes them again.
type Listen struct {
	// Port is the container's port, TCP.
	Port int `yaml:"port" json:"port"`
	// Address is the host's address the port is published on; it must be on one of its interfaces.
	Address string `yaml:"address" json:"address"`
	// HostPort is the port on the host; 0 is Port.
	HostPort int `yaml:"host_port" json:"host_port,omitempty"`
}

// Published is the host's port of l.
func (l Listen) Published() int {
	if l.HostPort == 0 {
		return l.Port
	}
	return l.HostPort
}

// Bind is the host side of `docker run -p`: the address, in brackets when it is IPv6, and the port.
func (l Listen) Bind() string {
	return net.JoinHostPort(l.Address, strconv.Itoa(l.Published()))
}

// cgnat is 100.64.0.0/10, the shared address space of RFC 6598 that Tailscale and some VPNs number
// their peers from; netip's IsPrivate leaves it out.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// privateAddr reads an address listen may publish on: RFC 1918, 100.64.0.0/10 or an IPv6 ULA
// (fc00::/7), written plainly. An IPv4 address written as IPv6 (::ffff:10.0.0.1) and an address with
// a zone are refused rather than interpreted: what docker binds and what the host's interfaces show
// must be the same thing.
func privateAddr(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	switch {
	case s == "":
		return a, errors.New("address is required: the private address of this server to publish on, such as its WireGuard address 10.88.0.3")
	case err != nil:
		return a, fmt.Errorf("address %q is not an IP address", s)
	case a.Zone() != "" || a.Is4In6():
		return a, fmt.Errorf("address %q — write the address plainly, without a zone or an IPv4-in-IPv6 form", s)
	case a.IsUnspecified():
		return a, fmt.Errorf("address %s is every address of the server, the public one included: docker publishes past the host's firewall, "+
			"so the port would be open to the internet; give the server's private address, such as its WireGuard address", s)
	case !a.IsPrivate() && !cgnat.Contains(a):
		return a, fmt.Errorf("address %s is not private (RFC 1918, 100.64.0.0/10 or an IPv6 ULA): docker publishes past the host's firewall, "+
			"so the port would be reachable by whoever reaches that address; give the server's private address, such as its WireGuard address", s)
	}
	return a, nil
}

// ListenAddr is the address l publishes on, or why it may not.
func (l Listen) ListenAddr() (netip.Addr, error) { return privateAddr(l.Address) }

// CheckListen refuses a publication that is not on a private address, or that two copies of the app
// would both ask for. A rollback asks it too, of the release's publications with today's servers.
func (c *Config) CheckListen() error {
	if len(c.Listen) == 0 {
		return nil
	}
	seen := map[netip.AddrPort]bool{}
	for _, l := range c.Listen {
		if l.Port <= 0 || l.Port > 65535 {
			return fmt.Errorf("listen: port %d out of range", l.Port)
		}
		if l.HostPort < 0 || l.HostPort > 65535 {
			return fmt.Errorf("listen[%d]: host_port %d out of range", l.Port, l.HostPort)
		}
		a, err := l.ListenAddr()
		if err != nil {
			return fmt.Errorf("listen[%d]: %w", l.Port, err)
		}
		ap := netip.AddrPortFrom(a, uint16(l.Published()))
		if seen[ap] {
			return fmt.Errorf("listen: %s is published twice", ap)
		}
		seen[ap] = true
	}
	// One host port on one address takes one container. Overlap would start the new copy beside the
	// old one, and its `docker run` would fail on the port the old one holds.
	if c.ReplaceMode() != ReplaceStopFirst {
		return errors.New("listen: a port published on the host is held by one container at a time, so two copies cannot overlap; " +
			"add `replace: stop-first` (the app is down for the length of the swap)")
	}
	// The address is one server's: on any other, docker would have nothing to bind.
	if len(c.Servers) > 1 {
		return fmt.Errorf("listen: %s is on %d servers, and an address belongs to one of them; an app with listen lives on one server — "+
			"one app per server, each with its own address", c.App, len(c.Servers))
	}
	return nil
}

// AppNetwork is the network an app's containers are started on. The app's name is their alias in
// it, so whoever shares the network reaches the app by name across deploys, while the container's
// own name changes with every one.
func AppNetwork(app string) string { return "boks-" + app }

// Networks are the networks a container of the app joins, the one it is started on first. Attach,
// when a rollback sets it, is what the release recorded; otherwise it is the app's own network,
// with the app's name as the alias, then the network of each app it uses, without an alias: the
// container reaches them there, and none of them reaches it.
func (c *Config) Networks() []Network {
	if len(c.Attach) > 0 {
		return c.Attach
	}
	nets := []Network{{Name: AppNetwork(c.App), Aliases: []string{c.App}}}
	for _, dep := range c.Uses {
		nets = append(nets, Network{Name: AppNetwork(dep)})
	}
	return nets
}

// Healthcheck is the container's health check when the config gives one: it sets the image's
// HEALTHCHECK or replaces it, so a stock image that declares none (postgres, redis) can still run
// without routes or be used by another app. The json tags are load-bearing: a release snapshot
// stores it verbatim, and a rollback starts the restored copy with it.
type Healthcheck struct {
	// Cmd is run by `sh -c` inside the container, as docker's CMD-SHELL; exit 0 is healthy.
	Cmd      string `yaml:"cmd" json:"cmd"`
	Interval string `yaml:"interval" json:"interval"`
}

// Schedule is a shell command run on a cron schedule inside the copy of the app that serves at that
// moment — what Dokploy calls an application schedule. The json tags are load-bearing: a release
// snapshot stores the schedules verbatim, and a rollback brings back the ones that release had.
type Schedule struct {
	Name string `yaml:"name" json:"name"`
	// Cron is five fields — minute, hour, day of month, month, day of week — in the server's cron,
	// which runs in UTC on our servers.
	Cron string `yaml:"cron" json:"cron"`
	// Command is run by `sh` inside the container, as its default user and in its working directory.
	Command string `yaml:"command" json:"command"`
}

// Cert describes a certificate obtained by lego over DNS-01 — the case the proxy's automatic HTTPS
// cannot serve, because a wildcard has no HTTP-01 challenge. Hosts not covered by it keep using
// automatic HTTPS, so an app can mix both.
type Cert struct {
	Domains   []string `yaml:"domains"`
	DNS       string   `yaml:"dns"`   // lego provider name, e.g. "cloudflare"
	Email     string   `yaml:"email"` // ACME account
	Path      string   `yaml:"path"`  // local lego state, relative to boks.yml
	Staging   bool     `yaml:"staging"`
	RenewDays int      `yaml:"renew_days"` // 0 = lego's own schedule (a third of the lifetime)
}

// Config is the parsed boks.yml of one app.
type Config struct {
	Cert  *Cert  `yaml:"cert"`
	App   string `yaml:"app"`
	Image string `yaml:"image"`
	// ImageDigest is the digest boks.yml pins the image to — `image: postgres@sha256:<64 hex>` — split
	// off Image, which keeps the repository alone as every other use of it expects. With it set a deploy
	// runs only that image, whatever the tag it is given says (deploy.PinnedTag): a database's volume is
	// built under its image's glibc, and a tag such as `18` moves on Docker Hub (kopandante/todo#395).
	ImageDigest string   `yaml:"-"`
	Servers     []string `yaml:"servers"`
	// Network is read only to refuse it: every app now has its own network, AppNetwork. A key that
	// went on being accepted would keep meaning something it no longer does. A node rather than a
	// string, because only a node tells a key written with no value (`network:`) from no key at all.
	Network    yaml.Node `yaml:"network"`
	ProxyImage string    `yaml:"proxy_image"`
	// ProxyImageNamed is whether the file named proxy_image itself: ProxyImage is filled either way
	// (DefaultProxyImage when the file names none), and only this tells a proxy the file chose from the
	// one the build of boks happens to carry.
	ProxyImageNamed bool   `yaml:"-"`
	EnvFile         string `yaml:"env_file"`
	// EnvBWS names the app whose secrets `<app>__NAME` come from BWS at deploy time (envbws.go).
	EnvBWS        string            `yaml:"env_bws"`
	Env           map[string]string `yaml:"env"`
	Volumes       []string          `yaml:"volumes"`
	Ports         []Port            `yaml:"ports"`
	TLS           bool              `yaml:"tls"`
	Keep          int               `yaml:"keep"`
	DeployTimeout string            `yaml:"deploy_timeout"`
	// DrainTimeout bounds the wait for the previous copy's requests in flight after a switch.
	DrainTimeout string `yaml:"drain_timeout"`
	// Memory is the container's hard memory limit in docker's format (512m, 1g); empty means none.
	Memory string `yaml:"memory"`
	// MemoryReservation is what the container is expected to use, in the same format: the request to
	// Memory's limit. The preliminary memory check admits the copy on it, and counts what a running copy
	// may still grow into up to it rather than up to its limit, so limits set at a spike's peak do not
	// add up to the whole server. Docker passes it on as a soft limit (memory.low). It needs Memory and
	// cannot exceed it; empty means the check counts the limit.
	MemoryReservation string `yaml:"memory_reservation"`
	// CPUs caps the container's CPU time, in CPUs, as `docker run --cpus` takes it (0.5, 2); empty
	// means none. It is a quota, not a reservation: a copy over it is slowed, never refused or killed.
	CPUs string `yaml:"cpus"`
	// PidsLimit caps the processes and threads the container may hold at once; nil means
	// DefaultPidsLimit and -1 means none. A fork bomb or a leak of threads in one app otherwise takes
	// the whole server's pid space.
	PidsLimit *WholeNumber `yaml:"pids_limit"`
	// Healthcheck is the container's health check; nil leaves the image's HEALTHCHECK, if any.
	Healthcheck *Healthcheck `yaml:"healthcheck"`
	// Command replaces the image's CMD, in exec form: the program, then its arguments, passed as they
	// are. There is no shell, so `$VAR` is not expanded; an app that needs a variable writes the shell
	// itself — ["sh", "-c", "exec redis-server --requirepass \"$REDIS_PASSWORD\""], `exec` so that the
	// stop signal reaches the program rather than the shell — and the secret stays in the environment
	// file rather than in boks.yml. The image's ENTRYPOINT, if any, still runs and receives these as its
	// arguments. Empty leaves the image's CMD.
	Command []string `yaml:"command"`
	// StopSignal is what `docker stop` sends in place of the image's STOPSIGNAL (SIGTERM unless the
	// image says otherwise): self-hosted Convex shuts down cleanly on SIGINT.
	StopSignal string `yaml:"stop_signal"`
	// StopTimeout is how long `docker stop` waits after the stop signal before it kills the container,
	// a whole number of seconds such as 30s; empty leaves docker's own 10s. An app that drains its work
	// on the signal (finishes requests in flight, flushes what it holds in memory) needs longer than that,
	// or the kill cuts the drain.
	StopTimeout string `yaml:"stop_timeout"`
	// Schedules are commands cron runs inside the serving copy of the app.
	Schedules []Schedule `yaml:"schedules"`
	// Files are files of the app's repository the container reads, each `local:/container/path`,
	// the local path relative to boks.yml. Every release gets its own copy on the server, mounted
	// read-only, so a rollback reads the files it ran with.
	Files []string `yaml:"files"`
	// Replace is how a new version takes over from the old one: ReplaceOverlap or ReplaceStopFirst.
	// Empty means the default for the app's shape, which ReplaceMode tells.
	Replace string `yaml:"replace"`
	// Uses names the apps this one reaches. Its containers join their networks and reach each by the
	// app's name, its alias there. It is membership, not access control: two apps that use one
	// dependency share its network and see each other.
	Uses []string `yaml:"uses"`
	// Registry is the private registry the image is pulled from: boks logs in to it on the server for
	// each pull and logs out once the pull is over. Nil means the image is public and pulled without a
	// login, as before.
	Registry *Registry `yaml:"registry"`
	// Listen publishes ports of the container on private addresses of the host, for clients on other
	// servers; none by default, so the proxy's 80 and 443 stay the only ports open on the host.
	Listen []Listen `yaml:"listen"`
	// TagPrefix is what the tags the app's deploy key may deploy start with: deploy-hook takes from the
	// key only `<tag_prefix>-<commit>`, the commit 7 to 40 hex digits (boks#181). Empty means the app's
	// name. It is set where the app runs another's image — kiramax-premium the image of kiramax — since
	// sites share one registry, and a key that could send any tag could put any of its images on the app.
	TagPrefix string `yaml:"tag_prefix"`
	// Attach overrides Networks with what a recorded release joined; never read from boks.yml.
	Attach []Network `yaml:"-"`
	Dir    string    `yaml:"-"`
	// Path is the file Load read, as it was given: what a command boks advises names with -f.
	Path string `yaml:"-"`
}

// Registry is a private registry reached over HTTPS with a token (E2). The token itself is never in
// boks.yml: boks reads it from the environment it runs in — the operator's shell or CI — under the
// name TokenEnv, and hands it to `docker login` on stdin. For an app of server.yml, `server apply`
// keeps it on the server too, 0600, for the server's own boks to deploy with (#154, stage 2).
type Registry struct {
	Host     string `yaml:"host"`      // registry.depot.dev; the image must live on this host
	User     string `yaml:"user"`      // DefaultRegistryUser when empty
	TokenEnv string `yaml:"token_env"` // the environment variable holding the token, e.g. DEPOT_TOKEN
}

// Token reads the registry's token from the environment through lookup (os.LookupEnv outside
// tests). A token the config declares and the environment does not hold is a refusal (E6), and one
// that is set but blank is the same thing: a login without a password would fail on the server, and
// only after the deploy had begun. Whitespace around it is dropped: no token has any, and a space or
// \r pasted along with one would reach the registry, which turns it down as a wrong token.
func (r *Registry) Token(lookup func(string) (string, bool)) (string, error) {
	v, ok := lookup(r.TokenEnv)
	if !ok {
		return "", fmt.Errorf("registry.token_env: %s is not set in the environment boks runs in; "+
			"export the token of %s under that name", r.TokenEnv, r.Host)
	}
	v = strings.TrimSpace(v)
	if v == "" {
		return "", fmt.Errorf("registry.token_env: %s is set but empty; it must hold the token of %s", r.TokenEnv, r.Host)
	}
	return v, nil
}

// ImageHost is the registry an image reference names, by docker's rule: the part before the first
// slash when it has a dot or a colon in it or is localhost, and Docker Hub otherwise.
func ImageHost(ref string) string {
	first, _, ok := strings.Cut(ref, "/")
	if ok && (strings.ContainsAny(first, ".:") || first == "localhost") {
		return first
	}
	return "docker.io"
}

// Logs reports whether pulling ref goes through the login to r. A release recorded before the image
// moved to the registry names another host, and is pulled as it was then, without a login.
func (r *Registry) Logs(ref string) bool {
	return r != nil && ImageHost(ref) == r.Host
}

// ReplaceMode is how this app's versions take turns. An app without routes has no traffic to hand
// over, and two copies of a worker would drain one queue twice, so it is always stop-first; an app
// with routes overlaps unless the config says otherwise.
func (c *Config) ReplaceMode() string {
	if len(c.Ports) == 0 || c.Replace == ReplaceStopFirst {
		return ReplaceStopFirst
	}
	return ReplaceOverlap
}

// CheckMemory checks the limit and the reservation, alone and together. It is exported for a
// rollback, whose snapshot holds both and passed no validation of its own.
//
// A reservation without a limit is refused: the check would admit the copy on what it is expected to
// use while nothing stops it from growing past any amount, and an app without a limit is not checked
// at all — the reservation would only look like a promise.
func (c *Config) CheckMemory() error {
	limit, err := MemoryBytes(c.Memory)
	if err != nil {
		return fmt.Errorf("memory: %w", err)
	}
	if c.Memory != "" && limit < minMemory {
		return fmt.Errorf("memory: %q is below docker's minimum of 6m", c.Memory)
	}
	if c.MemoryReservation == "" {
		return nil
	}
	reservation, err := MemoryBytes(c.MemoryReservation)
	if err != nil {
		return fmt.Errorf("memory_reservation: %w", err)
	}
	if reservation < minMemory {
		return fmt.Errorf("memory_reservation: %q is below docker's minimum of 6m", c.MemoryReservation)
	}
	if c.Memory == "" {
		return fmt.Errorf("memory_reservation: %s needs memory, the limit it is reserved under; "+
			"a container without a limit can grow past any reservation", c.MemoryReservation)
	}
	if reservation > limit {
		return fmt.Errorf("memory_reservation: %s is above memory %s; the reservation is what the app usually uses, "+
			"the limit the peak it may reach", c.MemoryReservation, c.Memory)
	}
	return nil
}

// CheckLimits checks the CPU and pids limits. It is exported for a rollback, whose snapshot holds
// both and passed no validation of its own.
func (c *Config) CheckLimits() error {
	if c.CPUs != "" {
		if !cpusRe.MatchString(c.CPUs) {
			return fmt.Errorf("cpus: %q is not a number of CPUs such as 0.5 or 2", c.CPUs)
		}
		if n, _ := strconv.ParseFloat(c.CPUs, 64); n < 0.01 {
			return fmt.Errorf("cpus: %q is below docker's minimum of 0.01; leave the key out for no limit", c.CPUs)
		}
	}
	if p := c.PidsLimit; p != nil && *p < 1 && *p != -1 {
		// Docker reads 0 as no limit; here it would read as the default to one reader and as none to
		// another, so neither is assumed.
		return fmt.Errorf("pids_limit: %d must be a positive number, or -1 for no limit (leaving the key out means %d)",
			*p, DefaultPidsLimit)
	}
	return nil
}

// WholeNumber is an integer written as one: YAML would otherwise truncate a fraction into an int
// field, so `pids_limit: -1.5` would read as -1, no limit.
type WholeNumber int

func (n *WholeNumber) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode || node.ShortTag() != "!!int" {
		return fmt.Errorf("line %d: %q is not a whole number", node.Line, node.Value)
	}
	var v int
	if err := node.Decode(&v); err != nil {
		return err
	}
	*n = WholeNumber(v)
	return nil
}

// Pids is the pids limit the container runs with: the config's, DefaultPidsLimit when it sets
// none, -1 for none.
func (c *Config) Pids() int {
	if c.PidsLimit == nil {
		return DefaultPidsLimit
	}
	return int(*c.PidsLimit)
}

// MemoryBytes reads a limit written in the format Memory accepts. Empty is no limit, and 0.
func MemoryBytes(s string) (int64, error) {
	if s == "" {
		return 0, nil
	}
	m := memoryRe.FindStringSubmatch(s)
	if m == nil {
		return 0, fmt.Errorf("%q is not a memory size such as 512m or 1g", s)
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%q is too large", s)
	}
	shift := map[string]uint{"b": 0, "k": 10, "m": 20, "g": 30}[strings.ToLower(m[2])]
	if n > math.MaxInt64>>shift {
		return 0, fmt.Errorf("%q is too large", s)
	}
	return n << shift, nil
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	cfg.Dir, cfg.Path = filepath.Dir(path), path
	return cfg, nil
}

func Parse(data []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	// Strict about unknown keys, because the alternative is silence: a misspelled `volums:` used
	// to leave the app running with no volumes and say nothing. It matters more once two versions
	// of boks exist — an old binary would otherwise accept a config written for the new format and
	// drop every field it does not know.
	dec.KnownFields(true)
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the file is empty")
		}
		return nil, err
	}
	// A block key with nothing after it decodes to no block at all. `registry:` would then pull the
	// image without a login — which fails on the server, after the deploy began, and reads as a
	// registry outage rather than as the half-written block it is; `healthcheck:` would leave the
	// image's own check, or none, in force.
	var probe struct {
		Registry    yaml.Node `yaml:"registry"`
		Healthcheck yaml.Node `yaml:"healthcheck"`
		Command     yaml.Node `yaml:"command"`
	}
	if yaml.Unmarshal(data, &probe) == nil {
		if cfg.Registry == nil && probe.Registry.Kind != 0 {
			return nil, errors.New("registry: the block is empty; give host and token_env, or remove the key for a public image")
		}
		// A null element (`~`, or a bare `-`) decodes to nothing rather than to "": `[redis-server, --save, ~]`
		// would run without the argument and shift the ones after it. An empty argument is written "".
		// An alias (`command: *cmd`) is decoded through to the list it names, and so is checked there.
		seq := &probe.Command
		for seq.Kind == yaml.AliasNode && seq.Alias != nil {
			seq = seq.Alias
		}
		if seq.Kind == yaml.SequenceNode && len(seq.Content) != len(cfg.Command) {
			return nil, errors.New(`command: an element is null; write "" for an empty argument`)
		}
		// `command:` or `command: []` would start the image's own CMD while the config looks as if it set one.
		if len(cfg.Command) == 0 && probe.Command.Kind != 0 {
			return nil, errors.New("command: give the program and its arguments, or remove the key to keep the image's CMD")
		}
		if cfg.Healthcheck == nil && probe.Healthcheck.Kind != 0 {
			return nil, errors.New("healthcheck: the block is empty; give cmd, or remove the key to keep the image's HEALTHCHECK")
		}
	}
	if err := restIsEmpty(dec, "boks reads one app per file"); err != nil {
		return nil, err
	}
	cfg.applyDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// restIsEmpty refuses a file with a document after the first that holds anything: it would be read by
// nobody, so the file is refused rather than half of it applied. An empty document holds nothing that
// could go unread: a trailing `---` (with or without a comment after it) parsed on earlier versions and
// still does. Every document is looked at to the end of the file — an empty one hides none after it.
func restIsEmpty(dec *yaml.Decoder, why string) error {
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("YAML document after the first: %w", err)
		}
		if !isEmptyDocument(&doc) {
			return errors.New("more than one YAML document: " + why)
		}
	}
}

// isEmptyDocument reports whether a decoded YAML document carries no value: nothing at all, or
// a bare null (what `---` with nothing after it decodes to).
func isEmptyDocument(doc *yaml.Node) bool {
	for _, n := range doc.Content {
		if n.Kind != yaml.ScalarNode || n.ShortTag() != "!!null" {
			return false
		}
	}
	return true
}

// RequireProxyImage is the refusal `proxy upgrade` makes of a file that does not name proxy_image. The
// image built into boks is whatever was current when this build was cut and goes stale (the node ran
// gate16 while a build still carried gate4), so an upgrade that took it would swap a node's proxy for
// an old one on the strength of a key nobody wrote. The proxy a node runs is chosen in the open.
func (c *Config) RequireProxyImage() error {
	if c.ProxyImageNamed {
		return nil
	}
	return fmt.Errorf("proxy upgrade: no proxy_image in the config. An upgrade does not choose the image to replace a running proxy with: "+
		"the image built into this boks (%s) is only the one current when it was built. Name the image to run in "+
		"proxy_image (the one running now: `docker inspect -f '{{.Config.Image}}' boks-proxy` on the server)", DefaultProxyImage)
}

func (c *Config) applyDefaults() {
	c.ProxyImageNamed = c.ProxyImage != ""
	if c.ProxyImage == "" {
		c.ProxyImage = DefaultProxyImage
	}
	if c.Keep == 0 {
		c.Keep = DefaultKeep
	}
	if c.DeployTimeout == "" {
		c.DeployTimeout = DefaultDeployTimeout
	}
	if c.DrainTimeout == "" {
		c.DrainTimeout = DefaultDrainTimeout
	}
	if c.Registry != nil && c.Registry.User == "" {
		c.Registry.User = DefaultRegistryUser
	}
	// Filled in here rather than at `docker run`, so a release snapshot records the interval it ran
	// with and a rollback keeps it even if the default changes.
	if c.Healthcheck != nil && c.Healthcheck.Interval == "" {
		c.Healthcheck.Interval = DefaultHealthInterval
	}
}

var imageDigestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func (c *Config) validate() error {
	if !nameRe.MatchString(c.App) {
		return fmt.Errorf("app: %q must match %s", c.App, nameRe)
	}
	// ~/.boks/<app> is an app's directory on the server, and ~/.boks/bin holds the server's own boks (#154).
	if c.App == "bin" {
		return errors.New(`app: "bin" is the name of the directory of the server's boks, ~/.boks/bin; choose another`)
	}
	// A copy is named app-tag-time, its host name on the app's network: one DNS label of 63, with
	// the time's 10 digits and two dashes, leaves 51 for the app and at least nothing for the tag.
	if len(c.App) > MaxAppLen {
		return fmt.Errorf("app: %q is %d characters, more than %d: its containers' names would not resolve", c.App, len(c.App), MaxAppLen)
	}
	// With no underscore in the app and no `__` in the variable (bwsNameRe), a BWS key splits at its
	// first `__` one way only: env_bws `shop__dev` would otherwise share keys with `shop`.
	if c.EnvBWS != "" && !nameRe.MatchString(c.EnvBWS) {
		return fmt.Errorf("env_bws: %q must match %s", c.EnvBWS, nameRe)
	}
	if c.Image == "" {
		return fmt.Errorf("image is required")
	}
	if repo, digest, pinned := strings.Cut(c.Image, "@"); pinned {
		// The tag is the argument of `boks deploy`; one written here too would be a second, silent one.
		if repo == "" || strings.Contains(path.Base(repo), ":") || !imageDigestRe.MatchString(digest) {
			return fmt.Errorf("image: %q — pin it as <repository>@sha256:<64 hex digits>; the tag is given to `boks deploy`", c.Image)
		}
		c.Image, c.ImageDigest = repo, digest
	}
	// The prefix stands where an app's name would, so the tag, at most 128 characters with the commit,
	// has the same room as the app's own.
	if c.TagPrefix != "" && (!nameRe.MatchString(c.TagPrefix) || len(c.TagPrefix) > MaxAppLen) {
		return fmt.Errorf("tag_prefix: %q must match %s and be at most %d characters, as an app's name", c.TagPrefix, nameRe, MaxAppLen)
	}
	if len(c.Servers) == 0 {
		return fmt.Errorf("servers: at least one is required")
	}
	if c.Network.Kind != 0 {
		return fmt.Errorf("network: no longer set per app — each app runs on its own network %s, and the proxy joins it; "+
			"remove the key", AppNetwork(c.App))
	}
	// proxy_image named kamal-proxy's image until boks ran Caddy; one pinned then would have migrate stop
	// kamal-proxy for a container that cannot run Caddy.
	if repo, _, _ := strings.Cut(c.ProxyImage, "@"); strings.Split(path.Base(repo), ":")[0] == "kamal-proxy" {
		return fmt.Errorf("proxy_image: %s is kamal-proxy, and boks runs Caddy now: remove the key (the default is %s) or name a Caddy image",
			c.ProxyImage, DefaultProxyImage)
	}
	if c.Keep < 1 {
		return fmt.Errorf("keep: must be at least 1")
	}
	if _, err := time.ParseDuration(c.DeployTimeout); err != nil {
		return fmt.Errorf("deploy_timeout: %q is not a duration such as 60s or 2m", c.DeployTimeout)
	}
	if d, err := time.ParseDuration(c.DrainTimeout); err != nil || d < 0 {
		return fmt.Errorf("drain_timeout: %q is not a duration such as 30s", c.DrainTimeout)
	}
	if err := c.validateResources(); err != nil {
		return err
	}
	if err := c.validateHealthcheck(); err != nil {
		return err
	}
	if len(c.Command) > 0 && strings.TrimSpace(c.Command[0]) == "" {
		return errors.New("command: the first element is the program to run and cannot be empty")
	}
	if c.StopSignal != "" && !signalRe.MatchString(c.StopSignal) {
		return fmt.Errorf("stop_signal: %q must be a signal name such as SIGINT or SIGQUIT", c.StopSignal)
	}
	if err := c.ValidateStopTimeout(); err != nil {
		return err
	}
	if err := c.Cert.validate(); err != nil {
		return err
	}
	// Both serve routes, and an app without ports has none: the keys would promise what is not done.
	if len(c.Ports) == 0 && (c.TLS || c.Cert != nil) {
		return errors.New("tls and cert: they serve the hosts under `ports`, and this app has none — add the ports, or remove the keys")
	}
	if err := c.CheckWildcards(); err != nil {
		return err
	}
	if err := c.validateRegistry(); err != nil {
		return err
	}
	if err := c.CheckListen(); err != nil {
		return err
	}
	return c.validateLists()
}

func (c *Config) validateResources() error {
	if err := c.CheckMemory(); err != nil {
		return err
	}
	if err := c.CheckLimits(); err != nil {
		return err
	}
	switch c.Replace {
	case "", ReplaceStopFirst:
	case ReplaceOverlap:
		// Said explicitly, it would promise a handover that cannot happen: without a route there is
		// no traffic to move, and the old copy is always stopped first.
		if len(c.Ports) == 0 {
			return errors.New("replace: overlap needs ports; an app without routes is always replaced stop-first")
		}
	default:
		return fmt.Errorf("replace: %q must be %s or %s", c.Replace, ReplaceOverlap, ReplaceStopFirst)
	}
	return nil
}

func (c *Config) validateHealthcheck() error {
	h := c.Healthcheck
	if h == nil {
		return nil
	}
	if strings.TrimSpace(h.Cmd) == "" {
		return errors.New("healthcheck.cmd is required: a shell command run in the container, exit 0 meaning healthy, e.g. `pg_isready -U postgres`")
	}
	// Docker refuses an interval under a millisecond, and only at `docker run` — after stop-first has
	// already taken the running copy down.
	interval, err := time.ParseDuration(h.Interval)
	if err != nil || interval < time.Millisecond {
		return fmt.Errorf("healthcheck.interval: %q is not a duration of at least 1ms, such as 5s", h.Interval)
	}
	// Docker runs the first check one interval after the start, so a deploy that waits less than
	// that never sees an answer and always fails.
	if timeout, _ := time.ParseDuration(c.DeployTimeout); interval >= timeout {
		return fmt.Errorf("healthcheck.interval: %s is not shorter than deploy_timeout %s, so the deploy would end before the first check",
			h.Interval, c.DeployTimeout)
	}
	return nil
}

func (c *Config) validateRegistry() error {
	r := c.Registry
	if r == nil {
		return nil
	}
	if err := r.CheckLogin(c.Image); err != nil {
		return err
	}
	if !envNameRe.MatchString(r.TokenEnv) {
		return fmt.Errorf("registry.token_env: %q must name an environment variable (%s), e.g. DEPOT_TOKEN — the token itself never goes in boks.yml",
			r.TokenEnv, envNameRe)
	}
	// The proxy is booted by `docker run`, which pulls without the login. boks's own image is public on
	// ghcr.io, where many apps' private images are too.
	if r.Logs(c.ProxyImage) && c.ProxyImage != DefaultProxyImage {
		return fmt.Errorf("proxy_image: %s is on the private registry %s, and the proxy is pulled without a login; use a public proxy image",
			c.ProxyImage, r.Host)
	}
	return nil
}

// CheckLogin checks where a pull of image logs in and as whom. It is exported for a rollback, whose
// snapshot names both and comes from the server, which may have been tampered with.
func (r *Registry) CheckLogin(image string) error {
	switch {
	case r.Host == "":
		return errors.New("registry.host is required, e.g. registry.depot.dev")
	case strings.HasPrefix(strings.ToLower(r.Host), "http://"):
		return fmt.Errorf("registry.host: %q is plain HTTP, and HTTP registries are not supported: the token would cross the network in clear", r.Host)
	case strings.Contains(r.Host, "://"):
		return fmt.Errorf("registry.host: %q — write the host alone (registry.depot.dev); boks only speaks HTTPS to it", r.Host)
	case strings.Contains(r.Host, "/"):
		return fmt.Errorf("registry.host: %q — the host alone, without a path; the repository goes in image", r.Host)
	case !registryHostRe.MatchString(r.Host):
		return fmt.Errorf("registry.host: %q is not a registry host such as registry.depot.dev (lowercase, no scheme, optional :port)", r.Host)
	}
	// Docker talks plain HTTP to a registry on a loopback address unless told otherwise, so a token
	// sent there would cross in clear — the case E2 rules out. localhost never gets here: it has no
	// dot, and the form above refuses it.
	name, _, _ := strings.Cut(r.Host, ":")
	if ip := net.ParseIP(name); ip != nil && ip.IsLoopback() {
		return fmt.Errorf("registry.host: %q is a loopback address, which docker reaches over plain HTTP; HTTP registries are not supported", r.Host)
	}
	// Docker files a Docker Hub login under https://index.docker.io/v1/ and looks for another key on
	// `docker logout docker.io`, which then finds nothing, succeeds, and leaves the token on the
	// server. Until that is handled, Docker Hub is no private registry boks logs in to.
	switch name {
	case "docker.io", "index.docker.io", "registry-1.docker.io":
		return fmt.Errorf("registry.host: %q is Docker Hub, whose logout by host name leaves the token on the server; "+
			"boks does not log in to it — use a registry such as registry.depot.dev", r.Host)
	}
	if !registryUserRe.MatchString(r.User) {
		return fmt.Errorf("registry.user: %q must match %s", r.User, registryUserRe)
	}
	// The login is to one host; an image elsewhere would be pulled without it and fail on the server.
	if h := ImageHost(image); h != r.Host {
		return fmt.Errorf("image: %s is on %s, not on registry.host %s; boks logs in to %s only", image, h, r.Host, r.Host)
	}
	return nil
}

func (c *Cert) validate() error {
	if c == nil {
		return nil
	}
	if len(c.Domains) == 0 {
		return fmt.Errorf("cert.domains: at least one is required")
	}
	if c.DNS == "" {
		return fmt.Errorf("cert.dns: lego provider name is required (see `lego dnshelp`)")
	}
	if c.Email == "" {
		return fmt.Errorf("cert.email: required for the ACME account")
	}
	if c.RenewDays < 0 {
		return fmt.Errorf("cert.renew_days: must not be negative")
	}
	return nil
}

// Covers reports whether host is served by this certificate. A wildcard matches exactly one
// label, as in RFC 6125: `*.example.com` covers `api.example.com` but neither `example.com`
// nor `a.b.example.com`.
func (c *Cert) Covers(host string) bool {
	if c == nil {
		return false
	}
	// Names are matched as the proxy matches hosts: punycode or Unicode, any case (hostname).
	host = hostname.Canonical(host)
	for _, d := range c.Domains {
		d = hostname.Canonical(d)
		if d == host {
			return true
		}
		if suffix, ok := strings.CutPrefix(d, "*."); ok {
			if rest, found := strings.CutSuffix(host, "."+suffix); found && rest != "" &&
				!strings.Contains(rest, ".") {
				return true
			}
		}
	}
	return false
}

// Slug names the certificate files. lego writes one SAN certificate for the whole domain list,
// named after the first entry as its SanitizedName (lego v5, cmd/internal/storage) does: `:` to `-`,
// `*` to `_`, then idna.ToASCII — a domain in Unicode is a file in punycode — and only letters,
// digits and `-_.@` kept.
func (c *Cert) Slug() string {
	if c == nil || len(c.Domains) == 0 {
		return ""
	}
	name := strings.NewReplacer(":", "-", "*", "_").Replace(c.Domains[0])
	if ascii, err := idna.ToASCII(name); err == nil {
		name = ascii
	}
	return strings.Join(strings.FieldsFunc(name, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsNumber(r) && r != '-' && r != '_' && r != '.' && r != '@'
	}), "")
}

// LegoPath is the local lego state directory, resolved against the config's own directory.
func (c *Config) LegoPath() string {
	p := ".lego"
	if c.Cert != nil && c.Cert.Path != "" {
		p = c.Cert.Path
	}
	return c.resolve(p)
}

func (c *Config) validateLists() error {
	// No ports is a real shape, not an oversight: a bot or a background worker publishes nothing
	// and is judged by its container's health check — the image's HEALTHCHECK or the config's
	// healthcheck block — instead of by a route.
	seenName, seenHost := map[string]bool{}, map[string]bool{}
	for _, p := range c.Ports {
		if err := p.validate(); err != nil {
			return err
		}
		if seenName[p.Name] {
			return fmt.Errorf("ports: duplicate name %q", p.Name)
		}
		// Two ports on one host and path would be two routes for one: the proxy would send it to the
		// first and never to the second. The proxy matches hosts and paths without regard to case.
		route := hostname.Canonical(p.Host) + " " + strings.ToLower(p.Path)
		if seenHost[route] {
			return fmt.Errorf("ports: duplicate host %q", p.Host+p.Path)
		}
		seenName[p.Name], seenHost[route] = true, true
	}
	for _, v := range c.Volumes {
		if err := validateVolume(v); err != nil {
			return err
		}
	}
	// Each server's cron runs the jobs in that server's copy, so an app on several servers would run
	// every job once per server, at the same moment. Until one of them is chosen to run them, an app
	// with schedules lives on one server.
	if len(c.Schedules) > 0 && len(c.Servers) > 1 {
		return fmt.Errorf("schedules: %s is on %d servers, and the cron of each would run every job at the same moment; "+
			"an app with schedules lives on one server — split the jobs into an app of their own on one server, or run them from outside", c.App, len(c.Servers))
	}
	jobs := map[string]bool{}
	for _, s := range c.Schedules {
		if err := s.validate(); err != nil {
			return err
		}
		if jobs[s.Name] {
			return fmt.Errorf("schedules: %s is named twice", s.Name)
		}
		jobs[s.Name] = true
	}
	targets := map[string]bool{}
	for _, f := range c.Files {
		_, target, err := splitFile(f)
		if err != nil {
			return err
		}
		// Two files at one path: docker would mount both, and which one the container reads depends on
		// the order of the mounts.
		if targets[target] {
			return fmt.Errorf("files: %s is the target of two files", target)
		}
		targets[target] = true
	}
	seen := map[string]bool{}
	for _, dep := range c.Uses {
		switch {
		case !nameRe.MatchString(dep):
			return fmt.Errorf("uses: %q must be an app name matching %s", dep, nameRe)
		case dep == c.App:
			return fmt.Errorf("uses: %s is this app; an app reaches itself on its own network", dep)
		case seen[dep]:
			return fmt.Errorf("uses: %s is named twice", dep)
		}
		seen[dep] = true
	}
	return nil
}

// CheckWildcards refuses a wildcard host served with TLS outside the certificate of `cert:`: HTTP-01,
// which serves every other TLS host, cannot issue a wildcard. A rollback asks it too, for it serves
// the ports of the release with a certificate of today's config, or its own.
func (c *Config) CheckWildcards() error {
	for _, p := range c.Ports {
		if strings.HasPrefix(p.Host, "*.") && c.TLS && !c.Cert.Covers(p.Host) {
			return fmt.Errorf("ports[%s]: %s needs a cert: block whose domains include it — a wildcard cannot be issued over HTTP-01", p.Name, p.Host)
		}
	}
	return nil
}

func (p Port) validate() error {
	if !nameRe.MatchString(p.Name) {
		return fmt.Errorf("ports: name %q must match %s", p.Name, nameRe)
	}
	if p.Port <= 0 || p.Port > 65535 {
		return fmt.Errorf("ports[%s]: port %d out of range", p.Name, p.Port)
	}
	if p.Host == "" {
		return fmt.Errorf("ports[%s]: host is required", p.Name)
	}
	if rest, wild := strings.CutPrefix(p.Host, "*."); strings.Contains(rest, "*") || (!wild && strings.Contains(p.Host, "*")) || rest == "" {
		return fmt.Errorf("ports[%s]: host %q — a wildcard is `*.` before a domain, once, such as *.example.com", p.Name, p.Host)
	}
	// Caddy converts a host to punycode before it folds case, and a browser folds first: a route for
	// ПРИМЕР.РФ would never match a request for it.
	if hostname.Canonical(p.Host) != hostname.Canonical(strings.ToLower(p.Host)) {
		return fmt.Errorf("ports[%s]: host %q has capitals outside ASCII, which the proxy would never match; write it in lower case", p.Name, p.Host)
	}
	if p.Path != "" && !pathRe.MatchString(p.Path) {
		return fmt.Errorf("ports[%s]: path %q must be an absolute prefix without a trailing slash, such as /api", p.Name, p.Path)
	}
	// Caddy cleans the request's path before matching it, not the pattern: a pattern with a dot
	// segment matches nothing, and a rewrite to one lands where the app resolves it.
	for _, v := range []string{p.Path, p.PathRewrite} {
		if v != "" && (strings.Contains(v+"/", "/./") || strings.Contains(v+"/", "/../")) {
			return fmt.Errorf("ports[%s]: %q cannot hold a . or .. segment", p.Name, v)
		}
	}
	// With `%` in it Caddy compares the path escaped, segment by segment, and `/a%20b/*` no longer
	// takes everything below the prefix — only one segment.
	if strings.Contains(p.Path, "%") {
		return fmt.Errorf("ports[%s]: path %q cannot hold a %%-escape: the proxy would route only one segment below it", p.Name, p.Path)
	}
	switch {
	case (p.StripPath || p.PathRewrite != "") && p.Path == "":
		return fmt.Errorf("ports[%s]: strip_path and path_rewrite change the path, and need path", p.Name)
	case p.StripPath && p.PathRewrite != "":
		return fmt.Errorf("ports[%s]: strip_path and path_rewrite both rewrite the path; give one", p.Name)
	case p.PathRewrite != "" && !pathRe.MatchString(p.PathRewrite):
		return fmt.Errorf("ports[%s]: path_rewrite %q must be an absolute prefix without a trailing slash, such as /img", p.Name, p.PathRewrite)
	}
	if h := p.Headers; h != nil {
		for side, m := range map[string]map[string]string{"request": h.Request, "response": h.Response} {
			for name, value := range m {
				if !headerRe.MatchString(name) {
					return fmt.Errorf("ports[%s]: headers.%s: %q is not a header name", p.Name, side, name)
				}
				// A line break, the usual one being what a YAML block scalar (`|`, `>`) keeps at the end,
				// cannot go on the wire: Go refuses such a request (502 on every one) and drops such a
				// response header over HTTP/2.
				if strings.ContainsFunc(value, func(r rune) bool { return r < 0x20 && r != '\t' || r == 0x7f }) {
					return fmt.Errorf("ports[%s]: headers.%s.%s holds a control character, such as the line break a YAML block scalar ends with (use |- or >-)", p.Name, side, name)
				}
				// The proxy owns these (#48, #139): a port that set them would hand the app what the visitor claims.
				if l := strings.ToLower(name); strings.HasPrefix(l, "x-forwarded-") || l == "forwarded" || slices.ContainsFunc(ClientHeaders, func(h string) bool { return strings.EqualFold(h, name) }) {
					return fmt.Errorf("ports[%s]: headers.%s: %s is set by the proxy from the connection and cannot be changed", p.Name, side, name)
				}
			}
		}
	}
	return nil
}

// ClientHeaders are the request headers that name the client: every route sets each to the one address
// the proxy decided the client is (proxy, #136, #139), and a port may not set them.
var ClientHeaders = []string{"X-Forwarded-For", "X-Real-IP", "CF-Connecting-IP", "True-Client-IP"}

func validateVolume(v string) error {
	name, path, ok := strings.Cut(v, ":")
	if !ok || !nameRe.MatchString(name) || !strings.HasPrefix(path, "/") {
		return fmt.Errorf("volumes: %q must be name:/absolute/path", v)
	}
	return nil
}

func (s Schedule) validate() error {
	if !nameRe.MatchString(s.Name) {
		return fmt.Errorf("schedules: name %q must match %s", s.Name, nameRe)
	}
	fields := strings.Fields(s.Cron)
	if len(fields) != 5 {
		return fmt.Errorf("schedules[%s]: cron %q must have five fields: minute hour day-of-month month day-of-week", s.Name, s.Cron)
	}
	for i, f := range fields {
		if err := cronField(f, cronBounds[i]); err != nil {
			return fmt.Errorf("schedules[%s]: cron field %q (%s): %w", s.Name, f, cronBounds[i].name, err)
		}
	}
	if strings.TrimSpace(s.Command) == "" {
		return fmt.Errorf("schedules[%s]: command is required", s.Name)
	}
	return nil
}

// cronBounds are the five cron fields in order, with the values each accepts (7 is Sunday, as 0).
type cronBound struct {
	name   string
	lo, hi int
}

var cronBounds = [5]cronBound{{"minute", 0, 59}, {"hour", 0, 23}, {"day of month", 1, 31}, {"month", 1, 12}, {"day of week", 0, 7}}

// cronField checks one field in the form every cron reads alike: a list of `*`, a number or a range
// `a-b`, the star and the range optionally stepped `/n`. Names (MON, JAN) and @-shortcuts vary between
// cron implementations, so they are left out. The crontab is installed after the release already
// serves, so a field the server's cron would refuse is refused here, before anything changes.
func cronField(f string, b cronBound) error {
	num := func(v string) (int, error) {
		if v == "" || strings.Trim(v, "0123456789") != "" {
			return 0, fmt.Errorf("must use numbers, *, ranges, lists and steps only")
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < b.lo || n > b.hi {
			return 0, fmt.Errorf("%s must be within %d-%d", v, b.lo, b.hi)
		}
		return n, nil
	}
	for _, item := range strings.Split(f, ",") {
		base, step, stepped := strings.Cut(item, "/")
		if stepped {
			if strings.Trim(step, "0123456789") != "" || step == "" {
				return fmt.Errorf("must use numbers, *, ranges, lists and steps only")
			}
			if n, err := strconv.Atoi(step); err != nil || n < 1 || n > b.hi-b.lo+1 {
				return fmt.Errorf("step %s must be within 1-%d", step, b.hi-b.lo+1)
			}
		}
		if base == "*" {
			continue
		}
		lo, hi, ranged := strings.Cut(base, "-")
		if !ranged {
			if stepped {
				return fmt.Errorf("a step follows * or a range, not a single number")
			}
			if _, err := num(base); err != nil {
				return err
			}
			continue
		}
		a, err := num(lo)
		if err != nil {
			return err
		}
		z, err := num(hi)
		if err != nil {
			return err
		}
		if a > z {
			return fmt.Errorf("range %s runs backwards", base)
		}
	}
	return nil
}

// splitFile reads one `files` entry. The target goes to `docker run -v host:target:ro`, so it is a
// clean absolute path without the colon that separates the parts there.
func splitFile(v string) (source, target string, err error) {
	source, target, ok := strings.Cut(v, ":")
	switch {
	case !ok || source == "":
		return "", "", fmt.Errorf("files: %q must be local/path:/absolute/path/in/container", v)
	case !strings.HasPrefix(target, "/") || target == "/" || path.Clean(target) != target:
		return "", "", fmt.Errorf("files: %q — the container path must be a clean absolute path to a file, such as /etc/nginx/conf.d/default.conf", v)
	case strings.Contains(target, ":"):
		return "", "", fmt.Errorf("files: %q — the container path cannot contain a colon", v)
	}
	return source, target, nil
}

// FileContent is one file of `files` as it goes to the server: Name is its file name in the
// release's directory there, unique even when two sources share a base name.
type FileContent struct {
	Name   string
	Target string
	Body   []byte
}

// FileContents reads the files the config names, from the paths relative to boks.yml. A file that
// cannot be read refuses the deploy before any server is reached.
func (c *Config) FileContents() ([]FileContent, error) {
	var out []FileContent
	for i, f := range c.Files {
		source, target, err := splitFile(f)
		if err != nil {
			return nil, err
		}
		body, err := os.ReadFile(c.resolve(source))
		if err != nil {
			return nil, fmt.Errorf("files: %w", err)
		}
		out = append(out, FileContent{Name: fmt.Sprintf("%d-%s", i, filepath.Base(source)), Target: target, Body: body})
	}
	return out, nil
}

// EnvContent is the env-file body sent to the server: env_file contents (if any), then the env_bws
// secrets, then inline env entries, each group sorted by key so the output is stable. A name set by
// env_bws and by env_file or env is refused: which value wins would depend on the order of lines.
// Names are compared as docker will read the uploaded lines (envFileKeys), not as the YAML spells
// them: a key with a leading space or a value carrying a newline still lands on a docker name.
func (c *Config) EnvContent() ([]byte, error) {
	var b strings.Builder
	fileKeys := map[string]bool{}
	if c.EnvFile != "" {
		data, err := os.ReadFile(c.resolve(c.EnvFile))
		if err != nil {
			return nil, err
		}
		b.Write(data)
		if len(data) > 0 && data[len(data)-1] != '\n' {
			b.WriteByte('\n')
		}
		fileKeys = envFileKeys(data)
	}
	var inline strings.Builder
	for _, k := range slices.Sorted(maps.Keys(c.Env)) {
		fmt.Fprintf(&inline, "%s=%s\n", k, c.Env[k])
	}
	if c.EnvBWS != "" {
		secrets, err := bwsEnv(c.EnvBWS)
		if err != nil {
			return nil, err
		}
		inlineKeys := envFileKeys([]byte(inline.String()))
		for _, k := range slices.Sorted(maps.Keys(secrets)) {
			if fileKeys[k] {
				return nil, fmt.Errorf("env_bws: %s is set by env_file too; keep it in one place", k)
			}
			if inlineKeys[k] {
				return nil, fmt.Errorf("env_bws: %s is set by env too; keep it in one place", k)
			}
			fmt.Fprintf(&b, "%s=%s\n", k, secrets[k])
		}
	}
	b.WriteString(inline.String())
	return []byte(b.String()), nil
}

func (c *Config) resolve(p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(c.Dir, p)
}

// HookTag is the one form of tag the app's deploy key may send deploy-hook: TagPrefix, or the app's
// name, then a dash and the commit in hex. Hex digits and no dash after the prefix, so that one app's
// prefix that begins another's name (bravo-china, bravo-china-dev) does not take the other's tags.
func (c *Config) HookTag() *regexp.Regexp {
	prefix := c.TagPrefix
	if prefix == "" {
		prefix = c.App
	}
	return regexp.MustCompile(`^` + regexp.QuoteMeta(prefix) + `-[0-9a-f]{7,40}$`)
}

// ValidAppName says whether name is one an app may have: what `app:` takes.
func ValidAppName(name string) bool { return nameRe.MatchString(name) && name != "bin" }

// maxStopTimeout bounds stop_timeout. A stop-first deploy stops the old copies under the server's admission
// lock, which other deploys there wait for at most five minutes (deploy.defaultAdmitWait), so every second
// over docker's 10s is a second they may wait too. 45s is what the longest drain needs (mail: its worker
// takes 35s to finish an SMTP send, boks#91). A failed deploy stops two copies, the old and the new: 90s,
// which with the default deploy_timeout of 60s is half of that wait. The lock's other waits (deploy_timeout
// per port) are not bounded by boks at all (boks#53).
const maxStopTimeout = 45 * time.Second

// ValidateStopTimeout checks stop_timeout as a deploy and a rollback take it.
func (c *Config) ValidateStopTimeout() error {
	if c.StopTimeout == "" {
		return nil
	}
	d, err := time.ParseDuration(c.StopTimeout)
	if err != nil || d <= 0 || d > maxStopTimeout || d%time.Second != 0 {
		return fmt.Errorf("stop_timeout: %q must be a whole number of seconds between 1s and %s, such as 30s", c.StopTimeout, maxStopTimeout)
	}
	return nil
}

// StopSeconds is StopTimeout in the whole seconds `docker run --stop-timeout` takes; empty when unset.
func (c *Config) StopSeconds() string {
	d, err := time.ParseDuration(c.StopTimeout)
	if c.StopTimeout == "" || err != nil {
		return ""
	}
	return strconv.Itoa(int(d / time.Second))
}
