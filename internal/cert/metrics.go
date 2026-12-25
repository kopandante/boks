package cert

import (
	"context"
	"crypto/tls"
	"errors"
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
	"github.com/kopandante/boks/internal/remote"
)

// handshakeWait bounds one host's connection and handshake.
const handshakeWait = 5 * time.Second

// WriteExpiry writes to path, in the text format of node-exporter's textfile collector, when the
// certificate of each TLS host of fs ends. The proxy at addr is asked for it by a handshake, not its
// files: a renewal on disk that was never loaded is one the visitors do not get, and Caddy, which has
// no such metric (2.11.7), keeps its own certificates elsewhere than boks does its `cert:` ones.
//
// A host the proxy gives no certificate for is written as 0, long expired, and named in log: left out
// it would look like a host that was removed. A proxy that does not answer is an error, and path keeps
// the previous run's file, whose boks_cert_check_timestamp_seconds then grows old. Without TLS hosts
// Caddy does not listen on 443 at all (proxy.Config), so it is asked through r whether it answers.
func WriteExpiry(ctx context.Context, r remote.Runner, log io.Writer, fs []proxy.Fragment, addr, path string, now time.Time) error {
	var hosts []string
	for _, f := range fs {
		for _, rt := range f.Routes {
			if rt.TLS {
				hosts = append(hosts, hostname.Canonical(rt.Host))
			}
		}
	}
	if len(hosts) == 0 {
		if err := proxy.Answers(ctx, r); err != nil {
			return err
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
	return replaceFile(path, b.String())
}

// replaceFile puts content at path by a rename, readable by all whatever the umask: node-exporter runs
// as another user. The temporary name is each run's own, or a run could publish what another, started
// beside it, has half written.
func replaceFile(path, content string) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	_, err = f.WriteString(content)
	err = errors.Join(err, f.Chmod(0o644), f.Close())
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// servedUntil is when the certificate the proxy at addr serves for host ends, in Unix seconds, and 0
// when Caddy refuses the handshake with a TLS alert, its answer for a name it has no certificate for.
// Any other failure is an error: docker-proxy accepts the connection for a Caddy that hangs or does not
// listen, and an end of the connection or a timeout says nothing of the certificate.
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
		// crypto/tls marks an alert the other side sent with this Op alone; its own are "local error".
		if op, ok := errors.AsType[*net.OpError](err); ok && op.Op == "remote error" {
			fmt.Fprintf(log, "%s: the proxy gave no certificate: %v\n", host, err)
			return 0, nil
		}
		return 0, fmt.Errorf("%s: the proxy did not answer the handshake: %w", host, err)
	}
	return c.ConnectionState().PeerCertificates[0].NotAfter.Unix(), nil
}
