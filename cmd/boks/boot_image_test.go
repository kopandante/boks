package main

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/kopandante/boks/internal/config"
)

// Both commands that boot the proxy tell it whether the config named proxy_image: a stopped proxy made
// again keeps its image under the one built into boks, and takes a newer one the file names (boks#147).
func TestTheCommandsKeepTheImageOfAStoppedProxy(t *testing.T) {
	const has, newer = "boks-caddy:2.11.7-ban10-gate9-go1.27.3", "boks-caddy:2.11.7-ban13-gate18-go1.27.3"
	for _, args := range []string{"proxy boot", "deploy v3"} {
		for key, want := range map[string]string{
			"":                             has,
			"proxy_image: " + newer + "\n": newer,
			"proxy_image: " + config.DefaultProxyImage + "\n": has,
		} {
			a := botServer("bot-v2-2", "bot-v1-1")
			for k, v := range map[string]string{
				"docker ps -a --filter name=^boks-proxy$":                "exited\tcaddy",
				"docker inspect -f {{range":                              "3128/tcp 443/tcp 80/tcp |",
				"sh -c docker inspect -f '{{.Config.Image}}' boks-proxy": has,
				"sh -c cd ": "/home/u/.boks/_proxy",
				"docker exec boks-proxy cat /proc/sys/net/ipv4/tcp_migrate_req": "1",
				"docker exec boks-proxy sh -c":                                  "\nboks-probe 200 0",
				"docker image inspect":                                          `["CMD","true"]`,
				"docker inspect --format":                                       "healthy",
				"docker inspect --type image":                                   "[]",
			} {
				a.server[k] = v
			}
			fleet(t, map[string]*recorder{"a": a}, func() time.Time { return time.Unix(1700000000, 0) })
			cfg := parseConfig(t, "app: bot\nimage: x\nservers: [a]\ndeploy_timeout: 2s\nports: [{host: b.example.com, port: 80, name: web}]\n"+key)
			// What a deploy does after the proxy is made is not asked about here.
			err := dispatch(context.Background(), cfg, strings.Fields(args), io.Discard)
			made := ""
			for _, c := range a.calls {
				if strings.HasPrefix(c, "docker create --name boks-proxy ") {
					made = c
				}
			}
			if !strings.Contains(made, " "+want+" caddy run") {
				t.Errorf("%s with %q: want the proxy made from %s, got %q (%v)", args, key, want, made, err)
			}
		}
	}
}
