package cert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/kopandante/boks/internal/proxy"
)

// fakeProxy answers handshakes on a loopback port with a certificate per server name ending when ends
// says, and refuses a name it has none for with an alert, as Caddy does.
func fakeProxy(t *testing.T, ends map[string]time.Time) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certs := map[string]*tls.Certificate{}
	for name, end := range ends {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{name}, NotBefore: end.Add(-90 * 24 * time.Hour), NotAfter: end}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		certs[name] = &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if c := certs[h.ServerName]; c != nil {
			return c, nil
		}
		return nil, errors.New("no certificate available")
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _ = c.(*tls.Conn).Handshake() }()
		}
	}()
	return ln.Addr().String()
}

func tlsRoutes(hosts ...string) []proxy.Fragment {
	f := proxy.Fragment{App: "web"}
	for _, h := range hosts {
		f.Routes = append(f.Routes, proxy.Route{Host: h, TLS: true})
	}
	return []proxy.Fragment{f}
}

func TestWriteExpiry(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tomorrow, lastWeek, later := now.Add(24*time.Hour), now.Add(-7*24*time.Hour), now.Add(60*24*time.Hour)
	addr := fakeProxy(t, map[string]time.Time{"tomorrow.example.com": tomorrow, "expired.example.com": lastWeek,
		"boks-cert-check.wild.example.com": later, "xn--e1afmkfd.xn--p1ai": later})
	path := filepath.Join(t.TempDir(), "boks_cert.prom")
	fs := tlsRoutes("tomorrow.example.com", "expired.example.com", "missing.example.com", "*.wild.example.com", "пример.рф")
	// Another path of a host is the same host, and a host without TLS has no certificate.
	fs = append(fs, proxy.Fragment{App: "api", Routes: []proxy.Route{{Host: "Tomorrow.example.com", Path: "/api", TLS: true}, {Host: "plain.example.com"}}})
	var log strings.Builder
	if err := WriteExpiry(context.Background(), nil, &log, fs, addr, path, now); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf(`# HELP boks_cert_expiry_timestamp_seconds When the certificate the proxy serves for a host ends; 0 when it serves none.
# TYPE boks_cert_expiry_timestamp_seconds gauge
boks_cert_expiry_timestamp_seconds{host="*.wild.example.com"} %[1]d
boks_cert_expiry_timestamp_seconds{host="expired.example.com"} %[2]d
boks_cert_expiry_timestamp_seconds{host="missing.example.com"} 0
boks_cert_expiry_timestamp_seconds{host="tomorrow.example.com"} %[3]d
boks_cert_expiry_timestamp_seconds{host="xn--e1afmkfd.xn--p1ai"} %[1]d
# HELP boks_cert_check_timestamp_seconds When boks last asked the proxy for the certificates of all its hosts.
# TYPE boks_cert_check_timestamp_seconds gauge
boks_cert_check_timestamp_seconds %[4]d
`, later.Unix(), lastWeek.Unix(), tomorrow.Unix(), now.Unix())
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("got\n%swant\n%s", got, want)
	}
	if !strings.HasPrefix(log.String(), "missing.example.com: ") || strings.Count(log.String(), "\n") != 1 {
		t.Errorf("want the host without a certificate named, and it alone: %q", log.String())
	}
	// node-exporter runs as another user.
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm()&0o044 != 0o044 {
		t.Errorf("want the file readable by all: %v %v", fi.Mode(), err)
	}

	// A host that was removed takes its series with it.
	if err := WriteExpiry(context.Background(), nil, io.Discard, tlsRoutes("tomorrow.example.com"), addr, path, now); err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(path)
	if n := strings.Count(string(got), "{host="); n != 1 || strings.Contains(string(got), "expired") {
		t.Errorf("want the series of the one host left:\n%s", got)
	}
}

// A proxy that is down or hangs says nothing of its certificates: the last file stays, and grows old.
// Behind docker-proxy the connection is accepted all the same, then ended, reset or left silent.
func TestWriteExpiryKeepsTheFileWhenTheProxyDoesNotAnswer(t *testing.T) {
	for name, serve := range map[string]func(*net.TCPConn){
		"refused": nil,
		"closed":  func(c *net.TCPConn) { _, _ = c.Read(make([]byte, 4096)); c.Close() },
		"reset":   func(c *net.TCPConn) { _, _ = c.Read(make([]byte, 4096)); _ = c.SetLinger(0); c.Close() },
		"silent":  func(c *net.TCPConn) { _, _ = io.Copy(io.Discard, c); c.Close() },
	} {
		t.Run(name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			if serve == nil {
				ln.Close()
			}
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					go serve(c.(*net.TCPConn))
				}
			}()
			path := filepath.Join(t.TempDir(), "boks_cert.prom")
			if err := os.WriteFile(path, []byte("before\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			if err := WriteExpiry(ctx, nil, io.Discard, tlsRoutes("a.example.com"), ln.Addr().String(), path, time.Now()); err == nil {
				t.Error("want an error")
			}
			if got, _ := os.ReadFile(path); string(got) != "before\n" {
				t.Errorf("the file was replaced: %q", got)
			}
		})
	}
}

// admin answers the question of Caddy's admin endpoint with err.
type admin struct{ err error }

func (a admin) Run(_ context.Context, args ...string) (string, error) {
	if !strings.HasPrefix(strings.Join(args, " "), "docker exec boks-proxy wget ") {
		return "", fmt.Errorf("unexpected: %v", args)
	}
	return "", a.err
}

func (a admin) Pipe(ctx context.Context, _ []byte, args ...string) (string, error) {
	return a.Run(ctx, args...)
}

// Without TLS hosts nothing listens on 443; the check is still fresh only when the proxy answers.
func TestWriteExpiryWithoutTLSHostsAsksTheProxy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "boks_cert.prom")
	fs := []proxy.Fragment{{App: "web", Routes: []proxy.Route{{Host: "plain.example.com"}}}}
	if err := WriteExpiry(context.Background(), admin{errors.New("down")}, io.Discard, fs, "", path, time.Now()); err == nil {
		t.Error("want an error")
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("a file was written for a proxy that is down")
	}
	if err := WriteExpiry(context.Background(), admin{}, io.Discard, fs, "", path, time.Unix(1_800_000_000, 0)); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); !strings.Contains(string(got), "boks_cert_check_timestamp_seconds 1800000000\n") || strings.Contains(string(got), "{host=") {
		t.Errorf("want the check's time alone:\n%s", got)
	}
}

// Runs beside each other do not share a temporary file, none is left behind, and a strict umask does
// not hide the result from node-exporter.
func TestReplaceFile(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0o077))
	dir := t.TempDir()
	path, content := filepath.Join(dir, "boks_cert.prom"), strings.Repeat("x", 1<<16)
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if err := replaceFile(path, content); err != nil {
				t.Error(err)
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != content {
				t.Errorf("read %d bytes of %d: %v", len(got), len(content), err)
			}
		})
	}
	wg.Wait()
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("want mode 0644: %v %v", fi, err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 1 {
		t.Errorf("temporary files left: %v", left)
	}
}
