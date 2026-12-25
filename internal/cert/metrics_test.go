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
	if err := WriteExpiry(context.Background(), &log, fs, addr, path, now); err != nil {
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
	if err := WriteExpiry(context.Background(), io.Discard, tlsRoutes("tomorrow.example.com"), addr, path, now); err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(path)
	if n := strings.Count(string(got), "{host="); n != 1 || strings.Contains(string(got), "expired") {
		t.Errorf("want the series of the one host left:\n%s", got)
	}
}

// A proxy that is down says nothing of its certificates: the last file stays, and grows old.
func TestWriteExpiryKeepsTheFileWhenTheProxyIsDown(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	path := filepath.Join(t.TempDir(), "boks_cert.prom")
	if err := os.WriteFile(path, []byte("before\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteExpiry(context.Background(), io.Discard, tlsRoutes("a.example.com"), addr, path, time.Now()); err == nil {
		t.Error("want an error")
	}
	if got, _ := os.ReadFile(path); string(got) != "before\n" {
		t.Errorf("the file was replaced: %q", got)
	}
}
