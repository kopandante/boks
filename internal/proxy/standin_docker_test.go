package proxy

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The firewall scripts on a real docker: the stand-in, which publishes nothing, gets the connections to the
// port the proxy publishes — from the server and from a container of another network, which docker keeps
// apart — and the proxy gets them back, with no rule left. A second taking down does nothing.
func TestStandInOnDocker(t *testing.T) {
	// It creates and removes boks-proxy: only on a runner of CI, never with a docker that may be a server's.
	if os.Getenv("BOKS_DOCKER") != "1" || os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("needs docker on a CI runner: BOKS_DOCKER=1 under GitHub Actions")
	}
	if out, err := exec.Command("docker", "container", "inspect", Container).CombinedOutput(); err == nil || !strings.Contains(string(out), "No such") {
		t.Fatalf("a %s is there already, or docker is not answering: %v %s", Container, err, out)
	}
	const image, port = "busybox:1.37.0", "18080"
	h := &onHost{}
	run := func(args ...string) string {
		t.Helper()
		out, err := h.Run(context.Background(), args...)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	quiet := func(args ...string) { exec.Command("docker", args...).Run() }
	t.Cleanup(func() {
		_ = standDown(context.Background(), h)
		quiet("rm", "-f", Container, "it-visitor")
		quiet("network", "rm", "it-stand", "it-app", "it-visitors")
	})
	for _, n := range []string{"it-stand", "it-app", "it-visitors"} {
		run("docker", "network", "create", n)
	}
	// Both on two networks, as a proxy is: the address to send to is the one of the default route.
	proxy := func(name string, publish ...string) {
		run(append(append([]string{"docker", "create", "--name", name, "--network", "it-stand"}, publish...),
			image, "sh", "-c", "mkdir /w && echo "+name+" >/w/index.html && exec httpd -f -p "+port+" -h /w")...)
		run("docker", "network", "connect", "it-app", name)
		run("docker", "start", name)
	}
	proxy(Container, "-p", port+":"+port)
	proxy(standInName)
	run("docker", "run", "-d", "--name", "it-visitor", "--network", "it-visitors", image, "sleep", "600")
	gw := run("docker", "network", "inspect", "-f", "{{(index .IPAM.Config 0).Gateway}}", "it-visitors")

	serves := func(want string) {
		t.Helper()
		url := "http://" + gw + ":" + port + "/"
		get := `for i in 1 2 3 4 5 6 7 8 9 10; do wget -q -T 2 -O - ` + url + ` && exit; sleep 0.3; done; exit 1`
		if got := run("sh", "-c", get); got != want {
			t.Errorf("from the server: %s serves, want %s", got, want)
		}
		if got := run("docker", "exec", "it-visitor", "sh", "-c", get); got != want {
			t.Errorf("from a container of another network: %s serves, want %s", got, want)
		}
	}
	rules := func() string { return run("sh", "-c", asRoot+"$S iptables-save | grep -i standin || true") }

	run("sh", "-c", firewallScript, firewallCall)
	serves(Container)
	run("sh", "-c", standInScript, standInCall, standInName, port)
	serves(standInName)
	for range 2 {
		if err := standDown(context.Background(), h); err != nil {
			t.Fatal(err)
		}
		serves(Container)
		if left := rules(); left != "" {
			t.Errorf("rules left:\n%s", left)
		}
	}
	if there, err := exists(context.Background(), h, standInName); err != nil || there {
		t.Errorf("the stand-in is left: %v %v", there, err)
	}
}
