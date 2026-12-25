package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kopandante/boks/internal/remote"
)

// cert-metrics needs no boks.yml and no ssh: the routes are this machine's, and so is the proxy. A host
// whose handshake fails is 0; a server whose proxy is not Caddy is refused, not reported as no hosts.
func TestCertMetrics(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	r := &recorder{server: server{"docker ps -a --filter name=^boks-proxy$": "running\tcaddy",
		"sh -c for f in '.boks/_proxy/routes'": `7 {"app":"web","routes":[{"host":"a.example.com","dial":"web-v1-1:80","tls":true}]}`}}
	wasLocal, wasTLS := local, proxyTLS
	local, proxyTLS = func(string) remote.Runner { return r }, ln.Addr().String()
	t.Cleanup(func() { local, proxyTLS = wasLocal, wasTLS })
	dir := t.TempDir()
	path := filepath.Join(dir, "boks_cert.prom")
	args := []string{"-f", filepath.Join(dir, "no-boks.yml"), "cert-metrics", path}
	var out, errw strings.Builder
	if code := run(args, &out, &errw); code != 0 || !strings.Contains(errw.String(), "a.example.com: ") {
		t.Fatalf("cert-metrics: %d %q", code, errw.String())
	}
	if got, err := os.ReadFile(path); err != nil || !strings.Contains(string(got), `{host="a.example.com"} 0`) {
		t.Errorf("got %q %v", got, err)
	}
	r.server["docker ps -a --filter name=^boks-proxy$"] = "running"
	if code := run(args, &out, &errw); code != 1 || !strings.Contains(errw.String(), "proxy migrate") {
		t.Errorf("want kamal-proxy refused: %d %q", code, errw.String())
	}
}
