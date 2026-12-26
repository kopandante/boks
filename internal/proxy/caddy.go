package proxy

// The proxy's config: assembled from a route fragment per app, applied by reload, and the
// container that runs it.

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/kopandante/boks/internal/config"
	"github.com/kopandante/boks/internal/hostname"
	"github.com/kopandante/boks/internal/remote"
)

const (
	// DataVolume is Caddy's /data: the ACME account and the certificates Caddy obtained itself. Losing
	// it means issuing them all again, against Let's Encrypt's rate limits.
	DataVolume = "boks-proxy-data"
	// Kind is the boks.proxy label of the Caddy container. A boks-proxy without it is the kamal-proxy
	// an earlier boks ran.
	Kind = "caddy"

	// Dir holds the proxy's state on the server: a routes fragment per app and the config assembled
	// from them. Not `.boks/proxy`: that is where the releases of an app named proxy would live, and
	// the directory is mounted into the proxy — an underscore keeps it out of every app's namespace.
	Dir = ".boks/_proxy"
	// mountDir is Dir as the proxy sees it. A directory, not the config file alone: a file bind mount
	// keeps the inode it was given, and an atomic write replaces the inode, so the proxy would go on
	// reading the old file.
	mountDir = "/etc/boks"

	// streamCloseDelay keeps WebSockets and other streams open when a reload unloads the config they
	// came through. Caddy closes them at once by default, and every deploy reloads the config of every
	// app: each deploy would cut the WebSockets of all the other apps on the server, which kamal-proxy,
	// changing one service at a time, never touched (measured, boks-lab2, 2.11.7: a reload that changed
	// only another host closed the stream at once, and with the delay kept it). The streams of the copy
	// a deploy replaces end anyway when it is retired after the drain.
	streamCloseDelay = "24h"
	// responseHeaderTimeout is kamal-proxy's response timeout (30s by default, its ResponseHeaderTimeout):
	// a copy that takes a request and sends no headers gets a 504 instead of holding it forever, which is
	// Caddy's default.
	responseHeaderTimeout = "30s"
)

// Route is one host the proxy serves for an app: requests for Host go to Dial, the `container:port`
// of the copy that serves it — a deploy moves the route by reloading with the new copy's. The json tags are load-bearing: the fragment on the
// server is the record of what the proxy serves.
type Route struct {
	Host string `json:"host"`
	// Path narrows the route to requests under a prefix — the path itself and anything below it; empty
	// is the whole host. Routes of one host, from one app or several, differ by path.
	Path string `json:"path,omitempty"`
	// StripPath removes Path before the request reaches the app; PathRewrite puts another prefix in
	// its place. At most one of them is set.
	StripPath   bool   `json:"strip_path,omitempty"`
	PathRewrite string `json:"path_rewrite,omitempty"`
	Dial        string `json:"dial"`
	TLS         bool   `json:"tls"`
	// Cert is the certificate file pair of a host under `cert:`; nil leaves a TLS host to Caddy's ACME.
	Cert *CertFiles `json:"cert,omitempty"`
	// Headers are set on the request to the app and the response to the visitor; "" removes one.
	Headers *Headers `json:"headers,omitempty"`
}

// Headers changes headers on the way to the app (Request) and back to the visitor (Response); an
// empty value removes the header.
type Headers struct {
	Request  map[string]string `json:"request,omitempty"`
	Response map[string]string `json:"response,omitempty"`
}

// CertFiles are the paths of a certificate and its key as the proxy sees them.
type CertFiles struct {
	Certificate string `json:"certificate"`
	Key         string `json:"key"`
}

// Fragment is one app's routes, kept on the server in a file of its own.
type Fragment struct {
	App    string  `json:"app"`
	Routes []Route `json:"routes"`
}

// FragmentFormat opens every fragment file boks writes, a number on its own line before the routes. The
// boks of C1 reads the fragments as one stream of route objects and stops at the number with an error:
// it would otherwise drop the paths, rewrites and header rules it does not know and reload the proxy
// without them. A boks that finds a format newer than its own refuses the same way.
//
// Format 3 is the server's policy (C5): a boks of format 2 would assemble the config without it and
// drop the bot filter on its next reload. `boks server apply` puts a file holding the format alone
// among the fragments (policyMarker), so a server with a policy refuses that boks even before any app
// is deployed again.
//
// Format 4 is the egress proxy: a boks of format 3 would assemble the config without its server, and
// create the proxy without its port on a boot or an upgrade.
//
// Format 5 is the trusted proxies: a boks of format 4 would assemble the config without them, and
// every app would be handed the proxy's address in place of the visitor's without a word.
//
// Format 6 is the ban: a boks of format 5 would assemble the config without it, and the next deploy
// from it would lift every ban and stop counting without a word.
//
// Format 7 is the ban's rules and heuristics: a boks of format 6 would assemble the handler with its
// one limit, from fields the policy no longer holds, and the next deploy from it would drop the rules.
//
// Format 8 is the gate: a boks of format 7 would assemble the config without it, and the next deploy
// from it would stop checking the sites' tokens. Unlike the formats before it, 8 is written only where
// it is needed: in the marker, by `boks server apply` of a policy with a gate (policyFormat). The
// fragments go on being written as 7 — no route of an app holds the gate — so a server without a gate
// stays open to the boks of format 7 every app's CI pins until its pin is raised, and a rollback to a
// revision without the gate opens it again at once, without every app deploying anew.
//
// Format 9 is the ban's deny_ranges: a boks of format 8 would read the policy without them, assemble
// the config with no deny, and the next deploy from it would let the denied addresses in without a
// word. Like 8, it is written only in the marker, by `boks server apply` of a policy with a deny: a
// server without one stays open to the boks of format 8.
//
// Format 10 is the keys: a bots.allow by a header or by domains, and the partners of the gate's groups
// spared by the ban and the blocks (spare_bearer). A boks of format 9 would read an allow by a header
// without the header, and one by domains without them — an allow of the whole host or of every host,
// from the blocks and the ban — and assemble the config without
// the partners' exemptions, so the next deploy from it would ban the partners again, without a word.
// Like 8 and 9, it is written only in the marker, by `boks server apply` of a policy that has either.
//
// Format 11 is the origin pull: the trusted proxies' CA (trusted_proxies_ca). A boks of format 10 would
// read the policy without it and assemble the config that trusts the headers of every connection from
// the proxies' addresses again — a Worker of anyone's Cloudflare account picking the address a ban
// judges — without a word. Like 8 to 10, it is written only in the marker, by `boks server apply` of a
// policy that has one: a server without stays open to the boks of format 10, and of 9 below it.
//
// Format 12 is the origin pull again, now with the app's X-Forwarded-For the one client Caddy decided
// ({http.vars.client_ip}, #136). A boks of format 11 (a8c7bc2) would assemble the config of a policy
// with the CA without it, handing the app the chain the visitor wrote before the proxy's entries, and
// the next deploy from it would do so without a word. Format 11 is still read: a8c7bc2 wrote it, and no
// server ever took it. A policy without the CA keeps its marker, so its window of older boks stays.
const FragmentFormat = 7

// GateFormat is the format of a server whose policy has a gate.
const GateFormat = 8

// DenyFormat is the format of a server whose policy has a deny.
const DenyFormat = 9

// KeyFormat is the format of a server whose policy has a key — an allow by a header or by domains, or
// spare_bearer.
const KeyFormat = 10

// OriginPullFormat is the format of a server whose policy has the trusted proxies' CA; 11, the CA's
// first, is read too.
const OriginPullFormat = 12

// TrapFormat is the format of a server whose policy has a trap — a ban rule whose first request bans
// and which leaves out a browser's request from another site's page.
// A boks of format 12 would read the rule without the trap: a limit of 0 its proxy refuses, or, put
// back by hand, a rule that bans the visitors of any page embedding the path. Like 8 to 12, it is
// written only in the marker, by `boks server apply` of a policy that has one.
const TrapFormat = 13

// RedactFormat is the format of a server whose policy hides paths in the access log (log_redact,
// boks#196). A boks of format 13 would assemble the config without the
// filter, and the next deploy from it would write the secrets into the log again without a word. Like
// 8 to 13, it is written only in the marker, by `boks server apply` of a policy that has it.
const RedactFormat = 14

// KeysFormat is the format of a server whose policy has keys of its own (server.yml `keys:`, boks#188).
// A boks of format 14 would assemble the config without them, and the next
// deploy from it would ban a client with a valid key again without a word. Like 8 to 14, it is written
// only in the marker, by `boks server apply` of a policy that has them.
const KeysFormat = 15

// BodyFormat is the format of a server whose policy limits request bodies (server.yml `body:`, boks#269), and
// the newest this boks reads. A boks of format 15 would assemble the config without the limit, and the next
// deploy from it would let unfinished bodies fill the apps' memory again without a word. Like 8 to 15, it is
// written only in the marker, by `boks server apply` of a policy that has it.
const BodyFormat = 16

// RoutesPath is the file of app's routes on the server, there while the app has any.
func RoutesPath(app string) string { return fragmentPath(app) }

func fragmentPath(app string) string { return path.Join(Dir, "routes", app+".json") }

// appliedPath is the config the proxy runs: written only once Caddy has taken it, and loaded by a
// proxy that starts.
func appliedPath() string { return path.Join(Dir, "caddy.json") }

// nextPath is a config on its way in. Caddy reads it for the reload, and only once it has taken it
// does it become appliedPath: a config Caddy refused must not be what it loads on its next start.
func nextPath() string { return path.Join(Dir, "caddy.next.json") }

// Config assembles Caddy's JSON config from the server's policy and the fragments of every app, in a stable order so that the
// same routes always make the same bytes: comparing bytes is how a run tells whether the proxy has to
// be reloaded at all. A host claimed twice is refused: Caddy would send it to the first route and
// silently drop the second.
//
// Hosts with TLS go to a server on 443, where Caddy's automatic HTTPS obtains their certificates by
// HTTP-01; a host under `cert:` is served with its file instead and left out of ACME. Hosts without
// TLS go to a server on 80, as kamal-proxy served them, where boks's own route redirects plain HTTP
// for the TLS hosts (Caddy's redirects are off) and a 404 answers any host no route names.
//
// Without the policy's trusted proxies Caddy trusts no one: it sets X-Forwarded-For to the address of
// the connection and drops what the visitor sent (#48) — its default. With them, the servers on 80 and
// 443 trust those ranges (see trustProxies); the egress server never does.
func Config(p Policy, fragments []Fragment) ([]byte, error) {
	type entry struct {
		app string
		r   Route
	}
	var all []entry
	// Caddy matches hosts and paths without regard to case, so the same host and path in other letters
	// is the same route.
	owner := map[string]string{}
	// A host is served with TLS or without it, whichever app names it: a path without TLS on a host
	// whose other paths have it would be routed on 80 only, and its HTTPS requests would go to the
	// host's other routes.
	type mode struct {
		app string
		tls bool
	}
	modes := map[string]mode{}
	for _, f := range fragments {
		for _, r := range f.Routes {
			host := hostname.Canonical(r.Host)
			key := host + " " + strings.ToLower(r.Path)
			if o, ok := owner[key]; ok {
				return nil, fmt.Errorf("host %s%s is routed by both %s and %s", r.Host, r.Path, o, f.App)
			}
			owner[key] = f.App
			if m, ok := modes[host]; ok && m.tls != r.TLS {
				with, without := m.app, f.App
				if r.TLS {
					with, without = f.App, m.app
				}
				return nil, fmt.Errorf("host %s is served with TLS by %s and without it by %s: one host is one or the other", r.Host, with, without)
			}
			modes[host] = mode{f.App, r.TLS}
			all = append(all, entry{f.App, r})
		}
	}
	// Caddy takes the first route that matches, so the order is the routing rule: exact hosts before
	// wildcards (`*` sorts before letters, and `*.example.com` would otherwise take `api.example.com`
	// from the app that names it), and on one host the longer path before the shorter, the bare host
	// last. Host and path are unique together, so the order is total whatever order the fragments came in.
	sort.Slice(all, func(i, j int) bool {
		a, b := all[i].r, all[j].r
		if wa, wb := strings.HasPrefix(a.Host, "*."), strings.HasPrefix(b.Host, "*."); wa != wb {
			return wb
		}
		// In one case, or a bare host in capitals would sort before, and take, a path of the same host.
		if ha, hb := hostname.Canonical(a.Host), hostname.Canonical(b.Host); ha != hb {
			return ha < hb
		}
		if len(a.Path) != len(b.Path) {
			return len(a.Path) > len(b.Path)
		}
		return a.Path < b.Path
	})

	// A wildcard and an exact host it covers can sit on different servers, one with TLS and one
	// without, where the exact host comes before the wildcard no more: the wildcard would take plain
	// HTTP for an exact host with TLS (the redirect on :80 comes after the routes), or HTTPS for
	// an exact host without it. kamal-proxy gave an exact host to its own app in either case; so does
	// this, by keeping the exact hosts of the other mode out of the wildcard's match.
	exact := map[bool][]string{}
	for _, e := range all {
		if !strings.HasPrefix(e.r.Host, "*") {
			exact[e.r.TLS] = addHost(exact[e.r.TLS], e.r.Host)
		}
	}

	servers := map[string]*server{}
	var files []loadFile
	var skip []string
	for _, e := range all {
		name, listen := "http", ":80"
		if e.r.TLS {
			name, listen = "https", ":443"
		}
		s := servers[name]
		if s == nil {
			// Logs on: every request in `docker logs boks-proxy`, as kamal-proxy wrote them. Caddy logs none
			// by default.
			s = &server{Listen: []string{listen}, Logs: &struct{}{}}
			if e.r.TLS {
				// No HTTP/3: 443/udp is not published, and a client sent there by Alt-Svc would wait out
				// a timeout before falling back. kamal-proxy spoke HTTP/1.1 and HTTP/2 too.
				s.Protocols = []string{"h1", "h2"}
			}
			servers[name] = s
		}
		m := routeMatch(e.r)
		if suffix, ok := strings.CutPrefix(hostname.Canonical(e.r.Host), "*"); ok {
			var covered []string
			for _, h := range exact[!e.r.TLS] {
				// Caddy's wildcard stands for one label.
				if label, ok := strings.CutSuffix(hostname.Canonical(h), suffix); ok && label != "" && !strings.Contains(label, ".") {
					covered = append(covered, h)
				}
			}
			if len(covered) > 0 {
				m.Not = []match{{Host: covered}}
			}
		}
		s.Routes = append(s.Routes, caddyRoute{Match: []match{m}, Handle: p.Body.limit(e.app, routeHandle(e.r)), Terminal: true})
		if e.r.TLS && e.r.Cert != nil && !hasHost(skip, e.r.Host) {
			// Left out of ACME by name rather than by Caddy noticing the loaded certificate covers it:
			// what Caddy counts as covered is its rule, and an attempt at HTTP-01 for a host behind a
			// wildcard is a failure in the log every few minutes, or a rate limit spent.
			skip = append(skip, e.r.Host)
			lf := loadFile{Certificate: e.r.Cert.Certificate, Key: e.r.Cert.Key}
			if !slices.Contains(files, lf) {
				files = append(files, lf)
			}
		}
	}
	// Plain HTTP for a TLS host is redirected to HTTPS, as kamal-proxy did, by boks's own route on 80
	// rather than Caddy's: Caddy inserts its redirects where its own rules put them — only while it
	// manages some certificate, or into a server of its own on 80 that knows nothing of the routes
	// before it — and a 404 or a filter ahead of them would change what they do. So Caddy's are off,
	// and 80 always exists beside 443: the TLS hosts' redirect, then the 404. ACME's HTTP-01
	// challenges are answered before any route (server.go, HandleHTTPChallenge).
	var tlsHosts []string
	for _, e := range all {
		if e.r.TLS {
			tlsHosts = addHost(tlsHosts, e.r.Host)
		}
	}
	if len(tlsHosts) > 0 {
		s := servers["http"]
		if s == nil {
			s = &server{Listen: []string{":80"}, Logs: &struct{}{}}
			servers["http"] = s
		}
		// A host without TLS under a TLS wildcard keeps its own 404 for paths it does not route: it is
		// not served over HTTPS, where the wildcard leaves it out.
		redirect := match{Host: tlsHosts}
		if len(exact[false]) > 0 {
			redirect.Not = []match{{Host: exact[false]}}
		}
		s.Routes = append(s.Routes, caddyRoute{Match: []match{redirect}, Handle: []handler{{Handler: "static_response",
			StatusCode: 308, Headers: map[string][]string{"Location": {"https://{http.request.host}{http.request.uri}"}}}}, Terminal: true})
		https := servers["https"]
		if https.AutoHTTPS == nil {
			https.AutoHTTPS = &autoHTTPS{}
		}
		https.AutoHTTPS.DisableRedirects = true
	}
	if len(skip) > 0 {
		servers["https"].AutoHTTPS.SkipCertificates = skip
	}
	hs, err := policyGate(p)
	if err != nil {
		return nil, err
	}
	for name, s := range servers {
		if err := policyRoutes(p, hs, fragments, s, name == "https"); err != nil {
			return nil, err
		}
		if p.Body != nil {
			s.ReadIdleTimeout, s.ReadMinRate = bodyIdle, bodyMinRate
		}
		s.Routes = append([]caddyRoute{oddHostRoute()}, s.Routes...)
		// Before the odd Host's 400, which is logged: an odd Host with /%61uth/<secret> must not be.
		if r := redactOddPathRoute(p.LogRedact); r != nil {
			s.Routes = append([]caddyRoute{*r}, s.Routes...)
		}
	}
	// A host no route names gets 404, as it did from kamal-proxy: Caddy alone answers it with an
	// empty 200, which reads as a working site that lost its content.
	for _, s := range servers {
		s.Routes = append(s.Routes, caddyRoute{Handle: []handler{{Handler: "static_response", StatusCode: 404}}, Terminal: true})
	}
	// The apps' servers only: the egress server, which joins them below, has its clients connect to it
	// directly.
	if len(p.TrustedProxies) > 0 {
		for name, s := range servers {
			switch {
			case len(p.TrustedProxiesCA) == 0:
				trustProxies(s, p.TrustedProxies)
			case name == "https":
				trustProxies(s, p.TrustedProxies)
				originPull(s, p)
			}
		}
	}
	if p.Egress != nil {
		s, err := egressServer(*p.Egress)
		if err != nil {
			return nil, err
		}
		servers["egress"] = s
	}
	c := caddyConfig{Admin: admin{Listen: "localhost:2019"}, Logging: accessLog(p), Apps: apps{HTTP: httpApp{Servers: servers}}}
	if len(files) > 0 {
		c.Apps.TLS = &tlsApp{Certificates: certificates{LoadFiles: files}}
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// keyHeaders are the request headers that carry a client's key or session, kept out of the access
// log: whoever reads `docker logs boks-proxy`, or where it is shipped, would otherwise hold every
// client's working key (kopandante/todo#471: X-Cars-Key in the clear). Caddy redacts Authorization and
// Cookie of its own accord; deleting them too keeps that from hanging on its default.
var keyHeaders = []string{"Authorization", "Proxy-Authorization", "Cookie", "X-Api-Token", "X-Cars-Key", "X-Admin-Key"}

// accessLog is Caddy's default log, JSON to stderr as without it, with the key headers deleted from
// every entry — keyHeaders, the header of each allow by key in p, an API sold by key, and of each of its keys — and the rest
// of a path under a prefix of p's log_redact hidden.
func accessLog(p Policy) *logging {
	fields := map[string]logFilter{}
	del := func(h string) { fields["request>headers>"+http.CanonicalHeaderKey(h)] = logFilter{Filter: "delete"} }
	for _, h := range keyHeaders {
		del(h)
	}
	for _, a := range p.Allow {
		if a.Header != "" {
			del(a.Header)
		}
	}
	for _, k := range p.Keys {
		del(k.Header)
	}
	for k, f := range redactFields(p.LogRedact) {
		fields[k] = f
	}
	return &logging{Logs: map[string]logConfig{"default": {
		Writer:  logWriter{Output: "stderr"},
		Encoder: logEncoder{Format: "filter", Wrap: &logEncoder{Format: "json"}, Fields: fields},
	}}}
}

// Redacted is what the log writes in place of the rest of a path under a prefix of log_redact.
const Redacted = "[скрыто]"

// redactPattern finds a prefix of log_redact in any segment of a path, a URL or a relative reference,
// in letters of any case: a path that is not clean (//auth/, /./auth/, /x/../auth/) reaches the route of
// /auth/ too. ${1} is all before the secret.
func redactPattern(prefixes []string) string {
	quoted := make([]string, len(prefixes))
	for i, p := range prefixes {
		quoted[i] = regexp.QuoteMeta(strings.TrimPrefix(p, "/"))
	}
	return `(?i)^((?:[^?]*?/)?(?:` + strings.Join(quoted, "|") + `)/)`
}

// redactFields are the access log's filters that hide the rest of a path under a prefix of log_redact
// (boks#196), none without any. The fields are the access log's that carry a path — the URI as sent,
// the Referer from such a page, a redirect's Location — and the path that proxy/ban and proxy/gate log.
// The query stays; a fragment is hidden too, as Go keeps a # in the path of a request and Caddy routes
// /auth/#<secret> under /auth/.
func redactFields(prefixes []string) map[string]logFilter {
	if len(prefixes) == 0 {
		return nil
	}
	f := logFilter{Filter: "regexp", Regexp: redactPattern(prefixes) + `[^?]+`, Value: "${1}" + Redacted}
	// proxy/ban and proxy/gate log the decoded path, which has no query: a ? or a newline in it, before the
	// prefix or after, was a %3F or a %0A of the request.
	decoded := logFilter{Filter: "regexp", Regexp: strings.Replace(redactPattern(prefixes), `(?i)^((?:[^?]*?/)?`, `(?is)^((?:.*?/)?`, 1) + `.+`, Value: "${1}" + Redacted}
	return map[string]logFilter{"request>uri": f, "request>headers>Referer": f, "resp_headers>Location": f, "path": decoded}
}

// plainPrefix is a request URI whose path reaches a prefix spelled as Caddy routes it: past an absolute
// form's scheme and host, segments — none empty, . or .. — without a #, a backslash or an escape of a
// byte that could spell a prefix, a slash, a backslash or a dot, then the prefix and a slash. Any other
// escape — Cyrillic, a space, an @ a browser or an app encodes — leaves the prefix where it was, so the
// path stays served. What comes after the prefix the log's filter hides whatever its spelling.
func plainPrefix(prefixes []string) string {
	spells := map[byte]bool{'/': true, '\\': true, '.': true}
	quoted := make([]string, len(prefixes))
	for i, p := range prefixes {
		quoted[i] = regexp.QuoteMeta(p)
		for _, c := range []byte(strings.ToLower(p) + strings.ToUpper(p)) {
			spells[c] = true
		}
	}
	var esc []string
	for hi := 0; hi < 16; hi++ {
		lo := ""
		for l := 0; l < 16; l++ {
			if !spells[byte(hi<<4|l)] {
				lo += fmt.Sprintf("%x", l)
			}
		}
		if lo != "" {
			esc = append(esc, fmt.Sprintf("%x[%s]", hi, lo))
		}
	}
	unit := `(?:[^/?#%\\]|%(?:` + strings.Join(esc, "|") + `))`
	first := `(?:[^/?#%\\.]|%(?:` + strings.Join(esc, "|") + `))`
	seg := first + unit + `*|\.` + first + unit + `*|\.\.` + unit + `+`
	return `(?i)^(?:[a-z][a-z0-9+.-]*://[^/?#]*)?(?:/(?:` + seg + `))*?(?:` + strings.Join(quoted, "|") + `)/`
}

// redactOddPathRoute answers 400, and leaves out of the log, a request whose decoded, cleaned path has a
// prefix of log_redact as a segment anywhere — where Caddy, or an app mounted under a path with
// strip_path, takes it for the prefix — while its URI as sent does not reach the prefix as plainPrefix:
// /%61uth/<secret>, //auth/<secret>, /reports/%61uth/<secret>. Caddy routes the decoded path while the
// logs write the URI as it came, so the log's filter finds the prefix only where it is spelled as
// routed; no pattern over the URI tells every other spelling. Answered here, the request reaches no
// app, so no 5xx of it writes the URI into Caddy's error log either. No browser sends such a path; one
// with another escape — /ru/%D0%BA/auth/x, /auth/<token>%3D — is served, its rest hidden.
// First on the server, before the ban and any handler. Nil without prefixes.
func redactOddPathRoute(prefixes []string) *caddyRoute {
	if len(prefixes) == 0 {
		return nil
	}
	paths := make([]string, len(prefixes))
	for i, p := range prefixes {
		paths[i] = "*" + p + "/*"
	}
	return &caddyRoute{Match: []match{{Path: paths, Not: []match{{VarsRegexp: map[string]regexpMatch{
		"{http.request.orig_uri}": {Pattern: plainPrefix(prefixes)}}}}}},
		Handle: []handler{{Handler: "vars", LogSkip: true}, {Handler: "static_response", StatusCode: 400}}, Terminal: true}
}

// policyGate are the handlers of p's gate, none without one.
func policyGate(p Policy) ([]gateHandler, error) {
	if len(p.Gate) == 0 {
		return nil, nil
	}
	return gateHandlers(p)
}

// canonicalHost is a Host that Caddy routes by the name the app sees too: the bytes Go's own Host check
// allows (httpguts validHostByte) without a colon or a bracket — by HTTP/2 Go does not check :authority,
// routes `a/b.shchr.ru` by the wildcard *.shchr.ru and then hands the app an empty Host — or an IPv6 literal — hex digits and colons, or ::ffff: and an IPv4 address: Caddy
// takes the brackets off before it matches, and `[bad.de]` would be routed as bad.de, `[de:ad.be.ef]`
// by the wildcard *.be.ef — then a port of digits if any. Caddy routes `host:` and `host:abc` as host,
// and by HTTP/2 `ſ` as `s` and the Kelvin sign as `k` (strings.EqualFold), while Go rewrites a name
// that is not ASCII to punycode before the app: an app that decides by Host — a stand's password on
// its -dev host — took the request for another host's (boks#198). Labels `xn--` stay: a route may name
// one (chatwoot.xn--80aqxgn.com on hb-sites).
const canonicalHost = `^(?:\[(?:[0-9A-Fa-f]*:[0-9A-Fa-f:]*|::[Ff]{4}:[0-9]{1,3}(?:\.[0-9]{1,3}){3})\]|[A-Za-z0-9!$%&'()*+,;=._~-]*)(?::[0-9]+)?$`

// oddHostRoute answers 400 to a request whose Host is not canonicalHost, before the policy and the
// routes: no app gets a request routed by a name other than the one it is handed. A request with no Host
// at all (HTTP/1.0) gets the 400 too, where it got the 404.
func oddHostRoute() caddyRoute {
	return caddyRoute{Match: []match{{Not: []match{{HeaderRegexp: map[string]regexpMatch{"Host": {Pattern: canonicalHost}}}}}},
		Handle: []handler{{Handler: "static_response", StatusCode: 400}}, Terminal: true}
}

// policyRoutes put the policy's routes before the apps' routes, the redirect and the 404 of one server:
// the ban, then the blocks, then the gate. The ban first: a banned address is refused on any host before
// anything else is asked of its request, and a blocked bot's requests count toward a ban like anyone's.
// The gate after the blocks: a refused bot is no request to check a token of. With check_keys a request
// with a valid key passes by all of it, deny_ranges included, straight to what checks the key (keyMatches,
// boks#188). With spare_bearer alone the
// gate's partners are spared by the ban, which checks their key, and by the blocks (bearerAllows); a
// policy without either — applied by an older boks — is assembled as that boks assembled it, so a proxy
// whose ban knows no keys still takes the config.
func policyRoutes(p Policy, hs []gateHandler, fragments []Fragment, s *server, tls bool) error {
	gate, err := gateRoutes(hs, fragments, tls)
	if err != nil {
		return err
	}
	var keyed, partners []match // what every filter leaves out, and what the blocks alone do
	var bearers []banBearer
	switch {
	case p.CheckKeys:
		if keyed, err = keyMatches(p, hs, fragments, tls); err != nil {
			return err
		}
	case p.SpareBearer:
		if partners, err = bearerAllows(hs, fragments, tls); err != nil {
			return err
		}
		bearers = banBearers(hs, fragments)
	}
	s.Routes = slices.Concat(botRoutes(p, slices.Concat(partners, keyed)), gate, s.Routes)
	if p.Ban != nil {
		s.Routes = append([]caddyRoute{banRoute(plainBan(*p.Ban, p, tls), p, keyed, bearers)}, s.Routes...)
	}
	return nil
}

// plainBan is the ban of the server on 80, b with the trusted proxies left uncounted when they have a
// CA: there their headers are not trusted (originPull), the client is the proxy's node, and a ban of it
// would refuse every visitor it carries over plain HTTP.
func plainBan(b Ban, p Policy, tls bool) Ban {
	if tls || len(p.TrustedProxiesCA) == 0 {
		return b
	}
	b.ExemptRanges = slices.Concat(b.ExemptRanges, p.TrustedProxies)
	return b
}

// TrustedString is the line `boks server status` and apply print of p's trusted proxies, "" without.
func TrustedString(p Policy) string {
	if len(p.TrustedProxies) == 0 {
		return ""
	}
	s := "X-Forwarded-For trusted from " + strings.Join(p.TrustedProxies, ", ")
	if len(p.TrustedProxiesCA) == 0 {
		return s
	}
	var names []string
	for _, der := range p.TrustedProxiesCA {
		name := "an unreadable certificate"
		if c, err := x509.ParseCertificate(der); err == nil {
			name = c.Subject.String()
		}
		names = append(names, name)
	}
	return s + " over TLS only, with a client certificate of " + strings.Join(names, ", ") + "; the rest refused at the handshake"
}

// The shape of Caddy's JSON config, as far as boks writes it.
type (
	caddyConfig struct {
		Admin   admin    `json:"admin"`
		Logging *logging `json:"logging,omitempty"`
		Apps    apps     `json:"apps"`
	}
	logging struct {
		Logs map[string]logConfig `json:"logs"`
	}
	logConfig struct {
		Writer  logWriter  `json:"writer"`
		Encoder logEncoder `json:"encoder"`
	}
	logWriter struct {
		Output string `json:"output"`
	}
	logEncoder struct {
		Format string               `json:"format"`
		Wrap   *logEncoder          `json:"wrap,omitempty"`
		Fields map[string]logFilter `json:"fields,omitempty"`
	}
	logFilter struct {
		Filter string `json:"filter"`
		Regexp string `json:"regexp,omitempty"`
		Value  string `json:"value,omitempty"`
	}
	admin struct {
		Listen string `json:"listen"`
		// Config.Persist is false: the file on the server is the config, and an autosaved copy in the
		// container would be a second one to disagree with it.
		Config struct {
			Persist bool `json:"persist"`
		} `json:"config"`
	}
	apps struct {
		HTTP httpApp `json:"http"`
		TLS  *tlsApp `json:"tls,omitempty"`
	}
	httpApp struct {
		Servers map[string]*server `json:"servers"`
	}
	server struct {
		Listen    []string     `json:"listen"`
		Routes    []caddyRoute `json:"routes"`
		Protocols []string     `json:"protocols,omitempty"`
		AutoHTTPS *autoHTTPS   `json:"automatic_https,omitempty"`
		Logs      *struct{}    `json:"logs,omitempty"`
		// ReadIdleTimeout and ReadMinRate bound the time a request's body takes (Body).
		ReadIdleTimeout string `json:"read_idle_timeout,omitempty"`
		ReadMinRate     int    `json:"read_min_rate,omitempty"`
		// Errors are the routes for an error a handler returned rather than a response it wrote.
		Errors *serverErrors `json:"errors,omitempty"`
		// TrustedProxies are the connections whose forwarded headers Caddy keeps; ClientIPHeaders, read
		// right to left when TrustedProxiesStrict is set, are where it finds the client behind them.
		TrustedProxies       *ipSource `json:"trusted_proxies,omitempty"`
		ClientIPHeaders      []string  `json:"client_ip_headers,omitempty"`
		TrustedProxiesStrict int       `json:"trusted_proxies_strict,omitempty"`
		// TLSConnPolicies, the first whose match takes the handshake, are set with the trusted proxies'
		// CA alone (originPull); Caddy adds its default one without.
		TLSConnPolicies []tlsConnPolicy `json:"tls_connection_policies,omitempty"`
		StrictSNIHost   *bool           `json:"strict_sni_host,omitempty"`
	}
	tlsConnPolicy struct {
		Match                *handshakeMatch `json:"match,omitempty"`
		ClientAuthentication *clientAuth     `json:"client_authentication,omitempty"`
	}
	// handshakeMatch is Caddy's tls.handshake_match: RemoteIP the address of the connection.
	handshakeMatch struct {
		RemoteIP *remoteIP `json:"remote_ip,omitempty"`
	}
	clientAuth struct {
		CA   *caPool `json:"ca"`
		Mode string  `json:"mode"`
	}
	// caPool is Caddy's tls.ca_pool.source.inline: DER certificates, base64 in JSON.
	caPool struct {
		Provider       string   `json:"provider"`
		TrustedCACerts [][]byte `json:"trusted_ca_certs"`
	}
	// ipSource is Caddy's static source of IP ranges (http.ip_sources.static).
	ipSource struct {
		Source string   `json:"source"`
		Ranges []string `json:"ranges"`
	}
	serverErrors struct {
		Routes []caddyRoute `json:"routes"`
	}
	autoHTTPS struct {
		Disable          bool     `json:"disable,omitempty"`
		SkipCertificates []string `json:"skip_certificates,omitempty"`
		DisableRedirects bool     `json:"disable_redirects,omitempty"`
	}
	caddyRoute struct {
		// Group: of the routes of one group in a subroute, only the first that matches runs.
		Group    string    `json:"group,omitempty"`
		Match    []match   `json:"match,omitempty"`
		Handle   []handler `json:"handle"`
		Terminal bool      `json:"terminal"`
	}
	match struct {
		Host []string `json:"host,omitempty"`
		Path []string `json:"path,omitempty"`
		// PathRegexp matches the cleaned path by pattern; Method the request's method.
		PathRegexp *regexpMatch           `json:"path_regexp,omitempty"`
		Method     []string               `json:"method,omitempty"`
		VarsRegexp map[string]regexpMatch `json:"vars_regexp,omitempty"`
		// HeaderRegexp matches header values by pattern; Host is the request's host.
		HeaderRegexp map[string]regexpMatch `json:"header_regexp,omitempty"`
		// Not refuses the request when any one of its matcher sets matches it.
		Not []match `json:"not,omitempty"`
		// RemoteIP matches the address of the connection — the client's, past Docker's DNAT.
		RemoteIP *remoteIP `json:"remote_ip,omitempty"`
		// ClientIP matches the client's address as Caddy decided it past the trusted proxies, the one
		// the ban judges.
		ClientIP *remoteIP `json:"client_ip,omitempty"`
		// Key matches a request that brings a valid API key (proxy/key).
		Key *keyMatch `json:"boks_key,omitempty"`
		// Expression is a CEL expression over the request and its placeholders.
		Expression string `json:"expression,omitempty"`
	}
	// keyMatch is Header with Digests, or Bearer, a gate group's as its handler has it.
	keyMatch struct {
		Header  string          `json:"header,omitempty"`
		Digests []string        `json:"digests,omitempty"`
		Bearer  json.RawMessage `json:"bearer,omitempty"`
	}
	remoteIP struct {
		Ranges []string `json:"ranges"`
	}
	regexpMatch struct {
		Pattern string `json:"pattern"`
	}
	handler struct {
		Handler string `json:"handler"`
		// vars: the access log leaves the request out
		LogSkip bool `json:"log_skip,omitempty"`
		// reverse_proxy
		Upstreams        []upstream `json:"upstreams,omitempty"`
		StreamCloseDelay string     `json:"stream_close_delay,omitempty"`
		Transport        *transport `json:"transport,omitempty"`
		RequestBuffers   int64      `json:"request_buffers,omitempty"`
		// request_body
		MaxSize int64 `json:"max_size,omitempty"`
		// Headers is *proxyHeaders for reverse_proxy and the response's headers for static_response:
		// Caddy names both "headers".
		Headers any `json:"headers,omitempty"`
		// rewrite
		URI             string          `json:"uri,omitempty"`
		StripPathPrefix string          `json:"strip_path_prefix,omitempty"`
		PathRegexp      []regexpReplace `json:"path_regexp,omitempty"`
		// static_response
		StatusCode int    `json:"status_code,omitempty"`
		Body       string `json:"body,omitempty"`
		// headers
		Response *responseOps `json:"response,omitempty"`
		// subroute
		Routes []caddyRoute `json:"routes,omitempty"`
		// forward_proxy (github.com/caddyserver/forwardproxy)
		HideIP       bool  `json:"hide_ip,omitempty"`
		HideVia      bool  `json:"hide_via,omitempty"`
		AllowedPorts []int `json:"allowed_ports,omitempty"`
		// AuthCredentials hold base64 of user:password each, as the plugin compares them with the
		// header; JSON writes the bytes in base64 once more.
		AuthCredentials [][]byte `json:"auth_credentials,omitempty"`
		// boks_ban (proxy/ban). Limit and Window are a ban of format 6, written as that boks wrote it:
		// the handler of ban3 knows no rules, and the config — compared byte for byte with the applied
		// one — stays what the proxy runs.
		Limit        int            `json:"limit,omitempty"`
		Window       string         `json:"window,omitempty"`
		Rules        []BanRule      `json:"rules,omitempty"`
		Heuristics   *BanHeuristics `json:"heuristics,omitempty"`
		Duration     string         `json:"duration,omitempty"`
		ExemptPaths  []string       `json:"exempt_paths,omitempty"`
		ExemptRanges []string       `json:"exempt_ranges,omitempty"`
		DenyRanges   []string       `json:"deny_ranges,omitempty"`
		Bearer       []banBearer    `json:"bearer,omitempty"`
		// raw is a handler boks passes as written — the gate's (gate.go) — and replaces every field above.
		raw json.RawMessage
	}
	proxyHeaders struct {
		Request *headerOps `json:"request,omitempty"`
	}
	// responseOps are a headers handler's changes to the response; Deferred applies them as it is
	// written, to whatever the handlers after it answer.
	responseOps struct {
		headerOps
		Deferred bool `json:"deferred,omitempty"`
	}
	headerOps struct {
		Set    map[string][]string `json:"set,omitempty"`
		Delete []string            `json:"delete,omitempty"`
	}
	transport struct {
		Protocol              string `json:"protocol"`
		ResponseHeaderTimeout string `json:"response_header_timeout,omitempty"`
	}
	regexpReplace struct {
		Find    string `json:"find"`
		Replace string `json:"replace"`
	}
	upstream struct {
		Dial string `json:"dial"`
	}
	tlsApp struct {
		Certificates certificates `json:"certificates"`
	}
	certificates struct {
		LoadFiles []loadFile `json:"load_files"`
	}
	loadFile struct {
		Certificate string `json:"certificate"`
		Key         string `json:"key"`
	}
)

// MarshalJSON writes a handler boks passes as written as it is, and any other by its fields.
func (h handler) MarshalJSON() ([]byte, error) {
	if h.raw != nil {
		return h.raw, nil
	}
	type fields handler
	return json.Marshal(fields(h))
}

// egressServer is the forward proxy: only the clients e allows reach it, and any other connection gets
// 403, as tinyproxy's Allow refused it. The plugin's own ACL is about where a client may go, not who
// the client is: it keeps its default, which refuses private and loopback targets — the proxy must not
// be a way into the server's own networks. hide_ip and hide_via keep the client's address and the
// proxy's name out of what it sends on. No logs: a log line per tunnel would carry every target the
// services reach, and the login, when given, travels in a header a log could keep.
func egressServer(e Egress) (*server, error) {
	// The plugin takes no ports for every port: none here is a policy that lost them, not that.
	if len(e.Ports) == 0 {
		return nil, errors.New("egress: no ports to let clients reach")
	}
	fp := handler{Handler: "forward_proxy", HideIP: true, HideVia: true, AllowedPorts: e.Ports}
	if e.User != "" {
		if e.Password == "" {
			return nil, fmt.Errorf("egress: the login %s has no password on this server; apply the server's policy again", e.User)
		}
		fp.AuthCredentials = [][]byte{[]byte(base64.StdEncoding.EncodeToString([]byte(e.User + ":" + e.Password)))}
	}
	return &server{
		Listen:    []string{":" + strconv.Itoa(e.Port)},
		AutoHTTPS: &autoHTTPS{Disable: true},
		Routes: []caddyRoute{
			{Match: []match{{RemoteIP: &remoteIP{Ranges: e.Allow}}}, Handle: []handler{fp}, Terminal: true},
			{Handle: []handler{{Handler: "static_response", StatusCode: 403}}, Terminal: true},
		},
		// A target none of whose addresses answered is a 403 error from the plugin — the code of its
		// refusals of a port or a host, and of this server's refusal of a client. Clients read a 403
		// from their proxy as "the way out is closed to us" and alert on it; tinyproxy answered 5xx.
		// So that one error, told by its message, is answered 502; the refusals of a port, a host and a
		// client stay 403. A private or loopback target ends in the same error — the plugin skips those
		// addresses rather than refusing them — so it is 502 too, and still never reached.
		// With an errors route Caddy logs every error it handles at debug, this one or not: the 5xx a
		// failed lookup logged as an error, with its target, is gone, as "No logs" above wants.
		Errors: &serverErrors{Routes: []caddyRoute{{
			Match:    []match{{Expression: `{http.error.status_code} == 403 && {http.error.message}.startsWith('no allowed IP addresses')`}},
			Handle:   []handler{{Handler: "static_response", StatusCode: 502, Body: "egress: no address of the target answered\n"}},
			Terminal: true,
		}}},
	}, nil
}

// trustProxies has s read the client of a request whose connection comes from ranges from its
// X-Forwarded-For, and keep the proxy's X-Forwarded-Proto and -Host (2.11.7, reverseproxy.go,
// addForwardedHeaders). Strict, Caddy's idea of the client — client_ip, its logs, the ban and the gate —
// is read from the right, the first address outside ranges: from the left it would be whatever the
// visitor wrote before the proxy added to it. The chain itself goes no further: every route hands the
// app that one address as X-Forwarded-For (routeHandle, #136). A connection from anywhere else is its
// own client.
func trustProxies(s *server, ranges []string) {
	s.TrustedProxies = &ipSource{Source: "static", Ranges: ranges}
	s.ClientIPHeaders = []string{"X-Forwarded-For"}
	s.TrustedProxiesStrict = 1
}

// originPull has s ask a connection from the trusted proxies for a client certificate of their CA —
// Cloudflare's Authenticated Origin Pulls — and refuse the handshake without one; a connection from any
// other address is asked for none. Refused rather than let in with its headers untrusted: the client of
// such a request would be the proxy's node, and the ban, which judges the client, would refuse every
// visitor behind it. A connection from the proxies' addresses without the certificate is a request
// someone else sent through them — a Worker of another account — or a zone not set up yet, and is
// refused either way. Plain HTTP carries no certificate: the server on 80 trusts no one with a CA
// (Config), and its ban leaves the proxies' addresses out (policyRoutes).
//
// Caddy turns on strict_sni_host by itself when a policy asks for a client certificate, answering 421 to
// a request whose Host is not its SNI; it stays off, as without the CA: the certificate proves the
// proxy, not a host, and a visitor connecting without SNI kept being served.
func originPull(s *server, p Policy) {
	s.TLSConnPolicies = []tlsConnPolicy{
		{Match: &handshakeMatch{RemoteIP: &remoteIP{Ranges: p.TrustedProxies}},
			ClientAuthentication: &clientAuth{CA: &caPool{Provider: "inline", TrustedCACerts: p.TrustedProxiesCA}, Mode: "require_and_verify"}},
		{},
	}
	s.StrictSNIHost = new(bool)
}

// hasHost tells whether hosts names h in any case: Caddy matches hosts without regard to case, and
// refuses a host matcher that names one twice.
func hasHost(hosts []string, h string) bool {
	return slices.ContainsFunc(hosts, func(x string) bool { return hostname.Same(x, h) })
}

// addHost adds h to hosts unless they name it already: a host routed on several paths is one host.
func addHost(hosts []string, h string) []string {
	if hasHost(hosts, h) {
		return hosts
	}
	return append(hosts, h)
}

// uncleanPath finds, in a decoded path, what makes the matcher and the strip disagree: what cleaning
// would change — a `.` or `..` segment, or an empty one — and the two characters that Go's lowercasing,
// which the matcher applies to the whole path, turns into ASCII letters (İ → i, Kelvin K → k), while
// the strip folds case byte by byte. TestUncleanPathFoldsLikeTheMatcher holds the list complete.
const uncleanPath = `(^|/)\.\.?(/|$)|//|[\x{130}\x{212A}]`

// routeMatch is the host and, for a route under a path, the path itself and everything below it —
// not every path that merely starts with the same letters (`/img` must not take `/images`).
func routeMatch(r Route) match {
	m := match{Host: []string{r.Host}}
	if r.Path != "" {
		m.Path = []string{r.Path, r.Path + "/*"}
	}
	return m
}

// routeHandle rewrites the path if the route asks, then proxies with its header changes.
func routeHandle(r Route) []handler {
	var hs []handler
	if r.StripPath || r.PathRewrite != "" {
		// The rewrite must take exactly the requests the path matcher lets in. Caddy matches the decoded
		// path cleaned of dot and empty segments, lowercased; strip_path_prefix compares the same way,
		// but cleans the escaped path, where `%2e%2e` is no dot segment and `%2F/` no double slash, and
		// folds case byte by byte. On a clean path without the two characters lowercasing turns into
		// ASCII they agree letter for letter — so only such a path is rewritten, and any other is
		// refused (400) rather than passed on with its prefix unstripped, where the app would resolve
		// it outside the new one. Browsers send clean paths.
		routes := []caddyRoute{{Group: "path", Match: []match{{VarsRegexp: map[string]regexpMatch{"{http.request.uri.path}": {Pattern: uncleanPath}}}},
			Handle: []handler{{Handler: "static_response", StatusCode: 400}}}}
		if r.StripPath {
			routes = append(routes, caddyRoute{Group: "path", Handle: []handler{{Handler: "rewrite", StripPathPrefix: r.Path}}})
		} else {
			// The path itself is replaced whole, so `/api` becomes `/img`, not `/img/`; below it the
			// prefix is stripped (`/API/x` and `/%61pi/x` too, as the matcher takes them) and the new
			// one put in front. In the replacement `$` is literal, not a regexp group.
			routes = append(routes,
				caddyRoute{Group: "path", Match: []match{{Path: []string{r.Path}}}, Handle: []handler{{Handler: "rewrite", URI: r.PathRewrite}}},
				caddyRoute{Group: "path", Handle: []handler{{Handler: "rewrite", StripPathPrefix: r.Path,
					PathRegexp: []regexpReplace{{Find: "^/", Replace: strings.ReplaceAll(r.PathRewrite, "$", "$$") + "/"}}}}})
		}
		hs = append(hs, handler{Handler: "subroute", Routes: routes})
	}
	// RFC 7239 Forwarded is the visitor's to forge, and Caddy, unlike kamal-proxy, passes it on; the
	// port's own header changes come after.
	req := &headerOps{}
	if r.Headers != nil {
		if o := ops(r.Headers.Request); o != nil {
			req = o
		}
		// The response's changes go to a headers handler, applied when the response is written:
		// reverse_proxy's own skips the 101 of a WebSocket handshake, which would keep a Set-Cookie
		// the port removes (boks-lab2).
		if o := ops(r.Headers.Response); o != nil {
			hs = append(hs, handler{Handler: "headers", Response: &responseOps{headerOps: *o, Deferred: true}})
		}
	}
	req.Delete = append([]string{"Forwarded"}, req.Delete...)
	// X-Forwarded-For is the one address Caddy decided the client is, past the trusted proxies (#136).
	// Behind them Caddy passes the chain as the visitor sent it with the proxy's address after it, and
	// an app that takes the first entry — most do — takes what the visitor wrote. From anywhere else
	// client_ip is the connection's address, which Caddy writes there itself. The header ops of the
	// handler run after Caddy's own forwarded headers (reverseproxy.go: prepareRequest, then the
	// loop's userOps), and an app's port may not set an X-Forwarded- header (config), so this is the
	// value the app gets.
	if req.Set == nil {
		req.Set = map[string][]string{}
	}
	// X-Real-IP, CF-Connecting-IP and True-Client-IP are other names for the client that apps read
	// before X-Forwarded-For, and Caddy passes the visitor's as written (#139). They get the same
	// address; an app's port may not set them either (config).
	for _, h := range config.ClientHeaders {
		req.Set[h] = []string{"{http.vars.client_ip}"}
	}
	rp := handler{Handler: "reverse_proxy", Upstreams: []upstream{{Dial: r.Dial}}, StreamCloseDelay: streamCloseDelay,
		Transport: &transport{Protocol: "http", ResponseHeaderTimeout: responseHeaderTimeout},
		Headers:   &proxyHeaders{Request: req}}
	return append(hs, rp)
}

// ops turns name→value into Caddy's set and delete lists, in a stable order: "" deletes.
func ops(h map[string]string) *headerOps {
	if len(h) == 0 {
		return nil
	}
	o := &headerOps{}
	names := make([]string, 0, len(h))
	for n := range h {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if h[n] == "" {
			o.Delete = append(o.Delete, n)
			continue
		}
		if o.Set == nil {
			o.Set = map[string][]string{}
		}
		o.Set[n] = []string{h[n]}
	}
	return o
}

// Fragments reads the routes of every app from the server, sorted by app. A server without any has
// none, which is an answer; a failed read is an error, not an empty proxy.
func Fragments(ctx context.Context, r remote.Runner) ([]Fragment, error) {
	dir := remote.Quote(path.Join(Dir, "routes"))
	out, err := r.Run(ctx, "sh", "-c", "for f in "+dir+"/*.json; do [ -f \"$f\" ] && cat \"$f\"; done; true")
	if err != nil {
		return nil, fmt.Errorf("reading the proxy's routes: %w", err)
	}
	var fs []Fragment
	d := json.NewDecoder(strings.NewReader(out))
	for {
		var v json.RawMessage
		if err := d.Decode(&v); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("reading the proxy's routes: %w", err)
		}
		// The format a fragment opens with; one written before it was introduced has none.
		var format int
		if json.Unmarshal(v, &format) == nil {
			if format > BodyFormat {
				return nil, fmt.Errorf("reading the proxy's routes: a route file has format %d, newer than this boks (%d) knows; "+
					"update boks before changing this server", format, BodyFormat)
			}
			continue
		}
		var f Fragment
		if err := json.Unmarshal(v, &f); err != nil {
			return nil, fmt.Errorf("reading the proxy's routes: %w", err)
		}
		fs = append(fs, f)
	}
	sort.Slice(fs, func(i, j int) bool { return fs[i].App < fs[j].App })
	return fs, nil
}

// CheckHosts refuses routes whose host another app's fragment already holds, before anything changes:
// found only when the config is assembled, it would stop a run whose new copy already serves.
// The server's policy p adds the gate's refusal of a host a gated app would share with another app.
func CheckHosts(p Policy, fragments []Fragment, app string, routes []Route) error {
	next := withRoutes(fragments, app, routes)
	if _, err := Config(Policy{}, next); err != nil {
		return err
	}
	return checkGateHosts(p, next)
}

// Of is app's routes among fragments; none when it has no fragment.
func Of(fragments []Fragment, app string) []Route {
	for _, f := range fragments {
		if f.App == app {
			return f.Routes
		}
	}
	return nil
}

// withRoutes is fragments with app's routes set to routes; none removes the app's fragment.
func withRoutes(fragments []Fragment, app string, routes []Route) []Fragment {
	var out []Fragment
	for _, f := range fragments {
		if f.App != app {
			out = append(out, f)
		}
	}
	if len(routes) > 0 {
		out = append(out, Fragment{App: app, Routes: routes})
	}
	return out
}

// SetRoutes makes app's routes those given — none removes them — and reports whether the proxy may
// now run them, or will once it loads its files: true after a reload, and after any failure from the
// moment the fragment is written, since a failed call's answer can be lost after the server or Caddy
// acted (RestoreRoutes puts the previous routes back for certain). The proxy reloads only when the
// assembled config differs from the one it runs; the fragment alone is rewritten when only it lags.
//
// The fragment is written before the reload, and the applied config after it. A run cut anywhere in
// between leaves a fragment that the applied config does not match yet, and the next run of any app
// assembles the config again and reloads with it: the routes this run moved stay moved. Written after
// the reload, a fragment cut off by the run would match the applied config it never replaced, and the
// next run of another app would quietly reload this app's routes back onto the copies it left — a
// stopped one, in stop-first. A config Caddy refuses leaves the fragment until the caller puts the
// routes back, which it does for any failure here.
//
// The caller holds the server's admission lock: the config is every app's, and two runs assembling it
// at once would each apply a config without the other's change.
//
// A proxy that is not running is not reloaded: the files are what it loads when it starts.
func SetRoutes(ctx context.Context, r remote.Runner, log io.Writer, app string, routes []Route) (bool, error) {
	return setRoutes(ctx, r, log, app, routes, false)
}

// RestoreRoutes is SetRoutes for a run whose reload failed, which does not tell whether Caddy took the
// config: the answer can be lost after Caddy acted. So it reloads even when the files say the proxy
// already runs these routes — they said so before the failed reload too.
func RestoreRoutes(ctx context.Context, r remote.Runner, log io.Writer, app string, routes []Route) error {
	_, err := setRoutes(ctx, r, log, app, routes, true)
	return err
}

func setRoutes(ctx context.Context, r remote.Runner, log io.Writer, app string, routes []Route, force bool) (bool, error) {
	fs, err := Fragments(ctx, r)
	if err != nil {
		return false, err
	}
	next := withRoutes(fs, app, routes)
	if _, err := Config(Policy{}, next); err != nil {
		return false, err
	}
	if !force {
		// The gate's host rule as well, here under the admission lock: the deploy's check before it may
		// be stale by now — another app took a host meanwhile — and a fragment written past the rule
		// would leave every later config refused. Putting routes back is not refused: they passed.
		pol, err := ReadPolicy(ctx, r)
		if err != nil {
			return false, err
		}
		if err := checkGateHosts(pol, next); err != nil {
			return false, err
		}
	}
	record := func() error {
		if !force && sameRoutes(Of(fs, app), routes) {
			return nil
		}
		var err error
		if len(routes) == 0 {
			_, err = r.Run(ctx, "rm", "-f", fragmentPath(app))
		} else {
			var frag []byte
			if frag, err = json.MarshalIndent(Fragment{App: app, Routes: routes}, "", "  "); err == nil {
				err = remote.UploadAtomic(ctx, r, append(fmt.Appendf(nil, "%d\n", FragmentFormat), append(frag, '\n')...), fragmentPath(app))
			}
		}
		if err != nil {
			return fmt.Errorf("recording the routes of %s: %w", app, err)
		}
		return nil
	}
	// The fragment always names copies that are alive if the run is cut there. Moving the routes to a
	// new copy, the new copy is up and has passed its health check: the fragment goes first. Putting
	// them back, the copies they go back to may be stopped until the caller revives them, while the
	// copy they leave stays until the caller removes it once this returns: the fragment goes last, so a
	// put-back that fails leaves it naming the copy that is kept.
	if !force {
		if err := record(); err != nil {
			// The write may have gone through with its answer lost: the routes are put back either way.
			return true, err
		}
	}
	reloaded, err := converge(ctx, r, log, next, force, "the routes of "+app)
	if err != nil {
		return true, err
	}
	if force {
		if err := record(); err != nil {
			return true, err
		}
	}
	return reloaded, nil
}

// Validate asks the proxy whether it would take the config with app's routes set to routes, changing
// nothing: Caddy loads every certificate file a config names, so a file another run left broken fails
// here rather than in the reload. A stop-first deploy asks before it stops anything — after the stop,
// a refused reload would leave its app with no copy running. The caller holds the server's admission
// lock, so the fragments do not change between this and the reload.
func Validate(ctx context.Context, r remote.Runner, app string, routes []Route) error {
	fs, err := Fragments(ctx, r)
	if err != nil {
		return err
	}
	body, err := assemble(ctx, r, withRoutes(fs, app, routes))
	if err != nil {
		return err
	}
	if err := remote.UploadAtomic(ctx, r, body, checkPath()); err != nil {
		return err
	}
	out, err := r.Run(ctx, "docker", "exec", Container, "caddy", "validate", "--config", inProxy(checkPath()))
	_, _ = r.Run(context.WithoutCancel(ctx), "rm", "-f", checkPath())
	if err != nil {
		return fmt.Errorf("the proxy would refuse the routes of %s: %w %s", app, err, strings.TrimSpace(out))
	}
	return nil
}

// checkPath is a config Validate asks about; nothing loads it.
func checkPath() string { return path.Join(Dir, "caddy.check.json") }

// Lags says whether an applied config is there and differs from the one the fragments fs assemble:
// a run was cut after writing its fragment, and the proxy has not caught up.
func Lags(ctx context.Context, r remote.Runner, fs []Fragment) (bool, error) {
	body, err := assemble(ctx, r, fs)
	if err != nil {
		return false, err
	}
	applied, present, err := readFile(ctx, r, appliedPath())
	return present && applied != string(body), err
}

// converge makes the proxy run the config the fragments fs and the server's recorded policy assemble,
// and records it as applied: a
// reload when the applied config differs (or force, for a reload whose answer was lost), and for a
// proxy that is not running, the applied config alone — what it loads when it starts. Every way
// boks makes the proxy load a config goes through here, so none of them loads caddy.json as it lies:
// a run cut after writing its fragment leaves caddy.json behind the fragments, and loading it would
// send that run's routes back to the copies it left. The caller holds the server's admission lock.
func converge(ctx context.Context, r remote.Runner, log io.Writer, fs []Fragment, force bool, what string) (bool, error) {
	return reconverge(ctx, r, log, fs, force, true, what)
}

// reconverge is converge; confirm says whether a reload whose answer was lost may be confirmed by
// asking Caddy which config it runs — right when the question is which routes run, wrong when it is
// whether Caddy read certificate files again under unchanged paths (Reload), which no config shows.
func reconverge(ctx context.Context, r remote.Runner, log io.Writer, fs []Fragment, force, confirm bool, what string) (bool, error) {
	body, err := assemble(ctx, r, fs)
	if err != nil {
		return false, err
	}
	applied, present, err := readFile(ctx, r, appliedPath())
	if err != nil {
		return false, err
	}
	if present && applied == string(body) && !force {
		return false, nil
	}
	running, err := caddyRunning(ctx, r)
	if err != nil {
		return false, err
	}
	if !running {
		if err := remote.UploadAtomic(ctx, r, body, appliedPath()); err != nil {
			return false, fmt.Errorf("recording the proxy's config: %w", err)
		}
		return false, nil
	}
	if err := remote.UploadAtomic(ctx, r, body, nextPath()); err != nil {
		return false, err
	}
	fmt.Fprintf(log, "proxy: reloading with %s\n", what)
	reloadArgs := []string{"docker", "exec", Container, "caddy", "reload", "--config", inProxy(nextPath())}
	if force {
		// Unchanged in Caddy's eyes when a lost reload did go through, or when only the files behind
		// its certificate paths are new; without --force it would do nothing.
		reloadArgs = append(reloadArgs, "--force")
	}
	if _, err := r.Run(ctx, reloadArgs...); err != nil {
		// Caddy checks a config before it lets go of the running one, so a refused reload leaves the
		// proxy serving what it served. A failed call is not a refusal, though: its answer can be lost
		// after Caddy took the config. So Caddy is asked which config it runs: this one, and the reload
		// went through — a routes switch or a put-back goes on as if the answer had come; the one it
		// had, and it did not — unless that one is this one too, as for Reload, and then the config
		// tells nothing. Asking can fail too; then the message claims neither.
		live, liveErr := runningConfig(ctx, r)
		switch {
		case confirm && liveErr == nil && sameJSON(live, body):
			fmt.Fprintf(log, "proxy: the reload's answer was lost, but Caddy runs %s\n", what)
		case liveErr == nil && present && !sameJSON(live, body) && sameJSON(live, []byte(applied)):
			return false, fmt.Errorf("reloading the proxy with %s failed, and Caddy still runs the config it had: %w", what, err)
		default:
			return false, fmt.Errorf("reloading the proxy with %s failed: if Caddy refused the config it still runs the one it had, "+
				"but the answer may have been lost after it took the new one: %w", what, err)
		}
	}
	if _, err := r.Run(ctx, "mv", nextPath(), appliedPath()); err != nil {
		return true, fmt.Errorf("recording the proxy's config: %w", err)
	}
	return true, nil
}

// runningConfig is the config Caddy runs, from its admin API inside the container: not published, so
// nothing outside the server can read or change it.
func runningConfig(ctx context.Context, r remote.Runner) ([]byte, error) {
	out, err := r.Run(ctx, "docker", "exec", Container, "wget", "-q", "-O", "-", adminURL+"/config/")
	return []byte(out), err
}

// sameJSON says whether two configs are one: Caddy answers with the config it loaded, re-encoded,
// so the bytes differ from the file and the meaning does not (measured, 2.11.7-alpine). Arrays keep
// their order — the order of routes is the routing.
func sameJSON(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	return reflect.DeepEqual(x, y)
}

// sameRoutes compares two route lists field by field; nil and empty are the same: no routes. Every
// field counts: a fragment that differs only in a path or a header would otherwise stay behind the
// applied config, and the next run of any app would assemble the old routes from it.
func sameRoutes(a, b []Route) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	return reflect.DeepEqual(a, b)
}

// Reload makes the proxy load its config again although it has not changed — what a certificate
// renewal needs: the paths stay, the files behind them are new, and Caddy reads them only when it
// loads a config. Forced: without --force Caddy sees an unchanged config and does nothing. The caller
// holds the server's admission lock.
func Reload(ctx context.Context, r remote.Runner) error {
	fs, err := Fragments(ctx, r)
	if err != nil {
		return err
	}
	_, err = reconverge(ctx, r, io.Discard, fs, true, false, "the certificate files")
	return err
}

// inProxy is a file of Dir as the proxy sees it.
func inProxy(p string) string { return path.Join(mountDir, strings.TrimPrefix(p, Dir+"/")) }

// readFile reads a file of the proxy's state on the server and says whether it is there. Only the
// server's answer that it is not counts as absence; a failed call is an error.
func readFile(ctx context.Context, r remote.Runner, p string) (string, bool, error) {
	q := remote.Quote(p)
	out, err := r.Run(ctx, "sh", "-c", "if [ -f "+q+" ]; then echo present; cat "+q+"; else echo absent; fi")
	if err != nil {
		return "", false, fmt.Errorf("reading %s: %w", p, err)
	}
	mark, body, _ := strings.Cut(out, "\n")
	if mark != "present" {
		return "", false, nil
	}
	// The runner trims what a command prints, and every file boks writes here ends in one newline.
	return body + "\n", true, nil
}

// caddyRunning says whether the proxy container is running and is the Caddy boks runs.
func caddyRunning(ctx context.Context, r remote.Runner) (bool, error) {
	state, kind, err := State(ctx, r)
	return state == "running" && kind == Kind, err
}

// CreateArgs create the Caddy proxy container, not started, with the state directory at abs — an
// absolute path, since docker takes nothing else as a bind source. Caddy loads the applied config
// when it starts; the certificate volume is the one kamal-proxy used, so files installed for it are
// where Caddy looks. The sysctl is per network namespace, so it is the container's own. Caddy logs
// every request, and Docker rotates no log by default: the proxy's log is capped at 5 × 10 MB, with
// the driver named so the caps apply whatever the daemon's default driver is. s adds what the server's
// policy needs: the egress port and the hosts file.
func CreateArgs(image, abs string, s Shape) []string {
	args := []string{"docker", "create", "--name", Container, "--restart", "unless-stopped", "--label", "boks.proxy=" + Kind,
		"--log-driver", "json-file", "--log-opt", "max-size=10m", "--log-opt", "max-file=5",
		"--sysctl", migrateReq + "=1", "--network", Network, "-p", "80:80", "-p", "443:443"}
	args = append(args, s.args()...)
	return append(args, "-v", DataVolume+":/data", "-v", CertsVolume+":/certs", "-v", abs+":"+mountDir+":ro",
		image, "caddy", "run", "--config", inProxy(appliedPath()))
}
