// Package attachsim plays the proxy's attach script for the fake servers of tests. A fake answers
// docker command by command, and the script runs a dozen of them on the server in one SSH call: Run
// makes, through the fake, the calls the script makes there — the proxy's networks, an inspect per
// container, a join per network — with the commands boks ran one by one before the script, so a fake
// goes on answering each. The script itself runs against docker in TestTheAttachScript and in CI.
package attachsim

import (
	"fmt"
	"strings"

	"github.com/kopandante/boks/internal/remote"
)

// name is the script's $0, as proxy.attachName gives it.
const name = "boks-attach"

// Is says args are the attach script's call: sh -c script name proxy own [container host]...
func Is(args []string) bool {
	return len(args) >= 6 && args[0] == "sh" && args[1] == "-c" && args[3] == name
}

// Run does what the script does on a server whose docker is run: the same lines out, the same failure
// on the first call that fails.
func Run(run func(args ...string) (string, error), args []string) (string, error) {
	p, own, rest := args[4], args[5], args[6:]
	out, err := run("docker", "container", "ls", "-a", "--filter", "name=^"+p+"$", "--format", "{{.Networks}}")
	if err != nil {
		return "", fmt.Errorf("checking the proxy networks: %w", err)
	}
	on := map[string]bool{}
	for _, n := range strings.Split(strings.TrimSpace(out), ",") {
		on[n] = true
	}
	var b strings.Builder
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
		app, list, _ := strings.Cut(strings.TrimSpace(out), "|")
		nets := strings.Fields(list)
		for _, n := range nets {
			if app != "" && n == own+app {
				nets = []string{n}
				break
			}
		}
		for _, n := range nets {
			if on[n] {
				continue
			}
			if _, err := run("docker", "network", "connect", n, p); err != nil {
				return "", fmt.Errorf("the route of %s cannot reach %s: joining network %s: %w", h, c, n, err)
			}
			on[n] = true
			fmt.Fprintf(&b, "joined\t%s\n", n)
		}
	}
	return b.String(), nil
}
