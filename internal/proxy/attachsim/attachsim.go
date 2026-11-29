// Package attachsim plays the proxy's two network scripts for the fake servers of tests. A fake answers
// docker command by command, and each script runs many of them on the server in one SSH call: Run
// makes, through the fake, the calls the script makes there — the proxy's networks and an inspect per
// container for the read, a join per network for the other — with the commands boks ran one by one
// before the scripts, so a fake goes on answering each. The scripts themselves run against a docker in
// the proxy package's tests and in CI.
package attachsim

import (
	"fmt"
	"strings"

	"github.com/kopandante/boks/internal/remote"
)

// The scripts' $0, as proxy.readName and proxy.joinName give them.
const (
	readName = "boks-read-networks"
	joinName = "boks-join-networks"
)

// Is says args are a call of one of the scripts: sh -c script name proxy [args]...
func Is(args []string) bool {
	return len(args) >= 5 && args[0] == "sh" && args[1] == "-c" && (args[3] == readName || args[3] == joinName)
}

// Run does what the script does on a server whose docker is run: the same lines out, the same failure
// on the first call that fails.
func Run(run func(args ...string) (string, error), args []string) (string, error) {
	p, rest := args[4], args[5:]
	var b strings.Builder
	if args[3] == joinName {
		for i := 0; i+2 < len(rest); i += 3 {
			n, h, c := rest[i], rest[i+1], rest[i+2]
			if _, err := run("docker", "network", "connect", n, p); err != nil {
				return "", fmt.Errorf("%sthe route of %s cannot reach %s: joining network %s: %w", b.String(), h, c, n, err)
			}
			fmt.Fprintf(&b, "joined\t%s\n", n)
		}
		return b.String(), nil
	}
	out, err := run("docker", "container", "ls", "-a", "--filter", "name=^"+p+"$", "--format", "{{.Networks}}")
	if err != nil {
		return "", fmt.Errorf("checking the proxy networks: %w", err)
	}
	fmt.Fprintf(&b, "proxy\t%s\n", strings.TrimSpace(out))
	for i := 0; i+1 < len(rest); i += 2 {
		c, h := rest[i], rest[i+1]
		out, err := run("sh", "-c", "out=$(docker container inspect --format '{{index .Config.Labels \"boks.app\"}}|{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "+
			remote.Quote(c)+" 2>&1) && echo \"$out\" || case \"$out\" in *'No such container'*|*'No such object'*) echo '<gone>';; "+
			"*) echo \"$out\" >&2; exit 1;; esac")
		if err != nil {
			return "", fmt.Errorf("the route of %s dials %s, whose networks could not be read: %w", h, c, err)
		}
		if strings.TrimSpace(out) == "<gone>" {
			fmt.Fprintf(&b, "gone\t%s\n", c)
			continue
		}
		fmt.Fprintf(&b, "on\t%s\t%s\n", c, strings.TrimSpace(out))
	}
	return b.String(), nil
}
