package cert

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/kopandante/boks/internal/hostname"
	"github.com/kopandante/boks/internal/proxy"
)

// handshakeWait bounds one host's connection and handshake.
const handshakeWait = 5 * time.Second

// WriteExpiry writes to path, in the text format of node-exporter's textfile collector, when the
// certificate of each TLS host of fs ends. The proxy at addr is asked for it by a handshake, not its
// files: a renewal on disk that was never loaded is one the visitors do not get, and Caddy, which has
// no such metric (2.11.7), keeps its own certificates elsewhere than boks does its `cert:` ones.
//
// A host the proxy gives no certificate for is written as 0, long expired, and named in log: left out
// it would look like a host that was removed. A proxy that does not accept connections is an error, and
// path keeps the previous run's file, whose boks_cert_check_timestamp_seconds then grows old.
func WriteExpiry(ctx context.Context, log io.Writer, fs []proxy.Fragment, addr, path string, now time.Time) error {
	var hosts []string
	for _, f := range fs {
		for _, rt := range f.Routes {
			if rt.TLS {
				hosts = append(hosts, hostname.Canonical(rt.Host))
			}
		}
	}
	slices.Sort(hosts)
	var b strings.Builder
	b.WriteString("# HELP boks_cert_expiry_timestamp_seconds When the certificate the proxy serves for a host ends; 0 when it serves none.\n" +
		"# TYPE boks_cert_expiry_timestamp_seconds gauge\n")
	for _, h := range slices.Compact(hosts) { // a host routed on several paths is one host
		end, err := servedUntil(ctx, log, addr, h)
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "boks_cert_expiry_timestamp_seconds{host=%q} %d\n", h, end)
	}
	fmt.Fprintf(&b, "# HELP boks_cert_check_timestamp_seconds When boks last asked the proxy for the certificates of all its hosts.\n"+
		"# TYPE boks_cert_check_timestamp_seconds gauge\nboks_cert_check_timestamp_seconds %d\n", now.Unix())
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".tmp")
	if err := os.WriteFile(tmp, []byte(b.String()), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// servedUntil is when the certificate the proxy at addr serves for host ends, in Unix seconds, and 0
// when the handshake brings none.
func servedUntil(ctx context.Context, log io.Writer, addr, host string) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, handshakeWait)
	defer cancel()
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return 0, fmt.Errorf("the proxy does not accept connections: %w", err)
	}
	defer raw.Close()
	name := host
	if rest, ok := strings.CutPrefix(host, "*."); ok {
		name = "boks-cert-check." + rest // a visitor asks for a name under the wildcard, never for it
	}
	// Not verified: an expired certificate is what this looks for, and nothing is sent over the connection.
	c := tls.Client(raw, &tls.Config{ServerName: name, InsecureSkipVerify: true})
	if err := c.HandshakeContext(ctx); err != nil {
		fmt.Fprintf(log, "%s: the proxy gave no certificate: %v\n", host, err)
		return 0, nil
	}
	return c.ConnectionState().PeerCertificates[0].NotAfter.Unix(), nil
}
