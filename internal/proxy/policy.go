package proxy

// The server's policy: what the proxy applies to every app's traffic rather than to one app's routes —
// the bot filter and the ban by request rate. Applied by `boks server apply`, read by every run that assembles the config.

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kopandante/boks/internal/config"
	"github.com/kopandante/boks/internal/remote"
)

// ServerDir holds the server's own state: the applied policy, its history and the journal of the runs
// that changed it. An underscore for the reason Dir has one: `server` could be an app's name.
const ServerDir = ".boks/_server"

// acmeChallenge is the path HTTP-01 validation asks for. Caddy answers it before any route, so a rule
// would not reach it anyway; the exception keeps that so if Caddy ever moved it into the routes.
const acmeChallenge = "/.well-known/acme-challenge/*"

// Policy is the server's policy as applied. Revision is the one the policy came with; Floor is the
// highest revision the server ever applied, which a rollback does not lower: the next edit is Floor+1.
type Policy struct {
	Revision int        `json:"revision"`
	Floor    int        `json:"floor"`
	Allow    []BotAllow `json:"allow,omitempty"`
	Block    []BotBlock `json:"block,omitempty"`
	Egress   *Egress    `json:"egress,omitempty"`
	// TrustedProxies are the CIDR ranges of the proxies in front of boks whose X-Forwarded-For the
	// servers on 80 and 443 read the client from — the one on 443 alone, with TrustedProxiesCA; none
	// trusts no one.
	TrustedProxies []string `json:"trusted_proxies,omitempty"`
	// TrustedProxiesCA are the DER certificates of the CA a trusted proxy's client certificate must
	// chain to — Cloudflare's Authenticated Origin Pulls (originPull). A policy with them needs
	// OriginPullFormat.
	TrustedProxiesCA [][]byte `json:"trusted_proxies_ca,omitempty"`
	// LogRedact are the path prefixes whose rest the access log hides (config.Server.LogRedact). A
	// policy with them needs RedactFormat.
	LogRedact []string `json:"log_redact,omitempty"`
	Ban       *Ban     `json:"ban,omitempty"`
	// Gate is the gate as server.yml writes it, the proxy's check of the sites' API token (gate.go).
	Gate json.RawMessage `json:"gate,omitempty"`
	// SpareBearer, set by the apply of a boks that knows it whenever a group of the gate that is not off
	// has a bearer, spares the groups' partners — a read with a valid key — from the ban, and from the
	// blocks those of a group in enforce (policyRoutes, bearerAllows).
	// A policy an older boks applied has it unset, and its config stays what that boks assembled: the
	// proxy's ban of that time refuses the keys' field. A policy with it needs KeyFormat.
	SpareBearer bool `json:"spare_bearer,omitempty"`
	// Keys are the API keys the apps check themselves, on the domains they open (server.yml `keys:`). A
	// policy with them needs KeysFormat.
	Keys []Key `json:"keys,omitempty"`
	// CheckKeys, set by the apply of a boks that knows it whenever the policy has a key — of Keys or a
	// gate group's bearer — has a request with a valid one pass by every filter: the ban with its
	// deny_ranges, and the blocks (keyMatches). Without it the config stays what an older boks assembled: the
	// proxy's image of that time has no http.matchers.boks_key. A boks older than the field drops it and
	// assembles as with SpareBearer alone, so it raises no format of its own.
	CheckKeys bool `json:"check_keys,omitempty"`
	// Body limits the requests' bodies (body.go). A policy with it needs BodyFormat.
	Body *Body `json:"body,omitempty"`
	// GateSecrets are the gate's secrets by the variable they came from, never recorded in the policy:
	// they sit in gateSecretPath, read when the config is assembled.
	GateSecrets map[string][]string `json:"-"`
}

// Ban refuses, on every host the proxy serves, an address that went past one of its Rules: for
// Duration it gets 403 and reaches no app. boks's own Caddy handler (proxy/ban) counts and keeps the
// bans in the proxy's memory: a reload keeps them, a restart of the proxy loses them. Windows and
// Duration are written as Go durations without zero units (1m, 24h, 1h30m).
type Ban struct {
	Rules []BanRule `json:"rules,omitempty"`
	// Limit and Window are a ban as a boks of format 6 recorded it, one limit over every request: a
	// revision of the history a rollback puts back. It runs as the rule default of class all.
	Limit    int    `json:"limit,omitempty"`
	Window   string `json:"window,omitempty"`
	Duration string `json:"duration"`
	// Heuristics are nil when off.
	Heuristics *BanHeuristics `json:"heuristics,omitempty"`
	// ExemptPaths are patterns on the cleaned path never counted, beside the handler's own: /_next/ and,
	// for the rules of class all and page, a page's subresources by Sec-Fetch-Dest answered with a file. ACME's challenge
	// the ban route leaves out by its matcher.
	ExemptPaths []string `json:"exempt_paths,omitempty"`
	// ExemptRanges are CIDR ranges never counted, beside loopback and the private networks.
	ExemptRanges []string `json:"exempt_ranges,omitempty"`
	// DenyRanges are CIDR ranges refused whatever they send, before the allows, the exemptions, the
	// rules and the gate. A policy with them needs DenyFormat.
	DenyRanges []string `json:"deny_ranges,omitempty"`
}

// BanRule counts an address's requests of Class — all, page or api — on a path one of Paths matches,
// when there are any; more than Limit within Window bans the address.
type BanRule struct {
	Name   string   `json:"name"`
	Limit  int      `json:"limit"`
	Window string   `json:"window"`
	Class  string   `json:"class"`
	Paths  []string `json:"paths,omitempty"`
	// Trap bans on the first request to Paths, Limit 0, and leaves out a request a browser made from
	// another site's page (Sec-Fetch-Site: cross-site). A policy with one needs TrapFormat.
	Trap bool `json:"trap,omitempty"`
}

// BanHeuristics flag a request whose Fetch Metadata no browser sends, and in Mode ban refuse the
// fingerprint a cluster of addresses sends them with.
type BanHeuristics struct {
	Mode    string     `json:"mode"`
	Cluster BanCluster `json:"cluster"`
}

// BanCluster is more than Limit flagged requests of one fingerprint within Window, from at least
// MinAddresses addresses.
type BanCluster struct {
	Limit        int    `json:"limit"`
	Window       string `json:"window"`
	MinAddresses int    `json:"min_addresses"`
}

// rules are the ban's rules, a ban of format 6 its one limit as the rule default.
func (b *Ban) rules() []BanRule {
	if len(b.Rules) > 0 || b.Limit == 0 {
		return b.Rules
	}
	return []BanRule{{Name: "default", Limit: b.Limit, Window: b.Window, Class: "all"}}
}

func (b *Ban) String() string {
	var rs []string
	for _, r := range b.rules() {
		what := map[string]string{"page": " page requests", "api": " api requests"}[r.Class]
		switch n := len(r.Paths); {
		case n == 1:
			what += " on 1 path"
		case n > 1:
			what += fmt.Sprintf(" on %d paths", n)
		}
		if r.Trap {
			rs = append(rs, fmt.Sprintf("%s: a trap%s, the first request bans", r.Name, what))
			continue
		}
		rs = append(rs, fmt.Sprintf("%s: %d%s in %s", r.Name, r.Limit, what, r.Window))
	}
	s := fmt.Sprintf("ban: an address past a rule is refused for %s — %s", b.Duration, strings.Join(rs, "; "))
	if h := b.Heuristics; h != nil {
		s += fmt.Sprintf("; heuristics %s, cluster of %d in %s from %d addresses", h.Mode, h.Cluster.Limit, h.Cluster.Window, h.Cluster.MinAddresses)
	}
	if len(b.DenyRanges) > 0 {
		s += "; denied: " + strings.Join(b.DenyRanges, ", ")
	}
	return s
}

// Egress is the forward proxy Caddy runs beside the apps' servers, on a port of its own, for the
// outgoing requests of services that leave from this server's address. Password is never recorded
// in the policy or its history: it sits in a file of its own (egressSecretPath), read when the config
// is assembled.
type Egress struct {
	Port      int      `json:"port"`
	Allow     []string `json:"allow"`
	User      string   `json:"user,omitempty"`
	Ports     []int    `json:"ports"`
	HostsFile string   `json:"hosts_file,omitempty"`
	Password  string   `json:"-"`
}

// BotBlock answers 403 to a User-Agent matching UserAgent on Domains — each and every host under it —
// or on every host when there are none, unless an allow matches the request.
type BotBlock struct {
	Name      string   `json:"name"`
	Domains   []string `json:"domains,omitempty"`
	UserAgent string   `json:"user_agent"`
}

// Key is an API key's header on Domains, each and every host under it; DigestsEnv names the variable its
// digests came from, kept as the gate's secrets are.
type Key struct {
	Name       string   `json:"name"`
	Header     string   `json:"header"`
	Domains    []string `json:"domains"`
	DigestsEnv string   `json:"digests_env"`
}

// BotAllow is a request no block refuses: every field given must match. Domains are matched as a
// block's are, each and every host under it. An allow without Header is an allow from the ban too; one
// with Header — a request that brings that header, an API by key — is an allow from the blocks alone.
type BotAllow struct {
	Host      string   `json:"host,omitempty"`
	Domains   []string `json:"domains,omitempty"`
	Paths     []string `json:"paths,omitempty"`
	UserAgent string   `json:"user_agent,omitempty"`
	Header    string   `json:"header,omitempty"`
}

// keyed says whether p needs the keys' format: an allow by a header or by domains, or the gate's
// partners spared. An allow by domains came with the keys, and a boks of format 9 reads it without them:
// `{domains: [x]}` as an allow of nothing to match — every request, from every block and the ban — and
// one with paths or a User-Agent beside as that allow on every host.
func (p Policy) keyed() bool {
	return p.SpareBearer || slices.ContainsFunc(p.Allow, func(a BotAllow) bool { return a.Header != "" || len(a.Domains) > 0 })
}

// CheckCATerm refuses p holding Cloudflare's shared origin-pull CA (config.CheckOwnCA), and p when no certificate of the trusted proxies' CA is in force at now: applied, the
// proxy would refuse the handshake of every connection of the proxies in front, and every site behind
// them with it. One out of force beside one in force — a CA being changed — is taken: Caddy verifies a
// client's certificate against any of the pool. Asked by apply and rollback alone, so status and a
// rollback away from it still run.
func CheckCATerm(p Policy, now time.Time) error {
	// The shared CA first, on every certificate: one in force beside it would end the term's loop.
	for i, der := range p.TrustedProxiesCA {
		if err := config.CheckOwnCA(der); err != nil {
			return fmt.Errorf("trusted_proxies_ca: certificate %d: %w", i+1, err)
		}
	}
	var out []string
	for i, der := range p.TrustedProxiesCA {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("trusted_proxies_ca: certificate %d: %w", i+1, err)
		}
		if !now.After(c.NotAfter) && !now.Before(c.NotBefore) {
			return nil
		}
		out = append(out, fmt.Sprintf("certificate %d (%s) is valid from %s to %s only", i+1, c.Subject, c.NotBefore.Format(time.DateOnly), c.NotAfter.Format(time.DateOnly)))
	}
	if len(out) == 0 {
		return nil
	}
	return fmt.Errorf("trusted_proxies_ca: %s; the proxies in front would be refused at the handshake", strings.Join(out, ", "))
}

// policyFormat is the format a policy needs boks to know: that of the body's limit with one, of keys with them, the redaction's with log_redact, the trap's
// with a trap, the origin pull's with a CA of the trusted
// proxies, the keys' with a key, the deny's with a deny, the gate's with a gate, the fragments' with none.
func policyFormat(p Policy) int {
	if p.Body != nil {
		return BodyFormat
	}
	if len(p.Keys) > 0 {
		return KeysFormat
	}
	if len(p.LogRedact) > 0 {
		return RedactFormat
	}
	if p.Ban != nil && slices.ContainsFunc(p.Ban.Rules, func(r BanRule) bool { return r.Trap }) {
		return TrapFormat
	}
	if len(p.TrustedProxiesCA) > 0 {
		return OriginPullFormat
	}
	if p.keyed() {
		return KeyFormat
	}
	if p.Ban != nil && len(p.Ban.DenyRanges) > 0 {
		return DenyFormat
	}
	if len(p.Gate) > 0 {
		return GateFormat
	}
	return FragmentFormat
}

// policyMarker sits among the fragments and holds the policy's format alone: an older boks reading the
// fragments stops at it rather than reload the proxy without the policy. No app's name starts with an
// underscore.
func policyMarker() string { return path.Join(Dir, "routes", "_server.json") }

func policyPath() string         { return path.Join(ServerDir, "policy.json") }
func egressSecretPath() string   { return path.Join(ServerDir, "egress.secret") }
func historyPath(rev int) string { return path.Join(ServerDir, "history", strconv.Itoa(rev)+".json") }

// SamePolicy says whether two policies filter alike, whatever their revisions.
// A ban of format 6 is compared as its one rule: the same server.yml validates to that rule today.
func SamePolicy(a, b Policy) bool {
	a.Revision, a.Floor, b.Revision, b.Floor = 0, 0, 0, 0
	return bytes.Equal(marshal(asRules(a)), marshal(asRules(b)))
}

// asRules is p with a ban of format 6 written as its rule default.
func asRules(p Policy) Policy {
	if b := p.Ban; b != nil && len(b.Rules) == 0 && b.Limit != 0 {
		r := *b
		r.Rules, r.Limit, r.Window = r.rules(), 0, ""
		p.Ban = &r
	}
	return p
}

func marshal(p Policy) []byte {
	b, _ := json.MarshalIndent(p, "", "  ")
	return append(b, '\n')
}

// ReadPolicy is the policy the server applies; a server that never had one applies none, which is an
// answer; a failed read is an error, not an empty policy — that would drop the filter on the next reload.
func ReadPolicy(ctx context.Context, r remote.Runner) (Policy, error) {
	return readPolicy(ctx, r, policyPath())
}

// appliedPolicy is the server's policy as the config is assembled from it: with the egress login's
// password and the gate's secrets, which the policy never records.
func appliedPolicy(ctx context.Context, r remote.Runner) (Policy, error) {
	p, err := ReadPolicy(ctx, r)
	if err != nil {
		return p, err
	}
	return p, loadSecrets(ctx, r, &p)
}

// loadSecrets gives p every secret the policy never records: the egress login's password and the
// gate's secrets — those p brings, and for the rest those the server keeps. Every path that assembles
// the config from a policy goes through it: one that skipped a secret would assemble a proxy that
// refuses its clients, or fail where the server has all it needs.
func loadSecrets(ctx context.Context, r remote.Runner, p *Policy) error {
	if err := loadSecret(ctx, r, p); err != nil {
		return err
	}
	return loadGateSecrets(ctx, r, p)
}

// loadSecret gives p's egress login the password the server keeps for it. A server whose secret is
// missing or belongs to another user is an error: the config assembled without it would refuse every
// client of the proxy.
func loadSecret(ctx context.Context, r remote.Runner, p *Policy) error {
	e := p.Egress
	if e == nil || e.User == "" || e.Password != "" {
		return nil
	}
	body, present, err := readFile(ctx, r, egressSecretPath())
	if err != nil {
		return err
	}
	user, pass, ok := strings.Cut(strings.TrimSuffix(body, "\n"), ":")
	if !present || !ok || user != e.User || pass == "" {
		return fmt.Errorf("the server keeps no password for the egress login %s; apply the policy again with its password_env set", e.User)
	}
	// A copy: the caller's policy shares the pointer, and must not come back holding the password.
	withPass := *e
	withPass.Password = pass
	p.Egress = &withPass
	return nil
}

// History is the policy a revision applied, and whether the server has it.
func History(ctx context.Context, r remote.Runner, rev int) (Policy, bool, error) {
	_, present, err := readFile(ctx, r, historyPath(rev))
	if err != nil || !present {
		return Policy{}, false, err
	}
	p, err := readPolicy(ctx, r, historyPath(rev))
	return p, true, err
}

func readPolicy(ctx context.Context, r remote.Runner, p string) (Policy, error) {
	body, present, err := readFile(ctx, r, p)
	if err != nil || !present {
		return Policy{}, err
	}
	var pol Policy
	if err := json.Unmarshal([]byte(body), &pol); err != nil {
		return Policy{}, fmt.Errorf("reading %s: %w", p, err)
	}
	return pol, nil
}

// botRoutes are the policy's blocks as Caddy routes, to go before every app's: a route that matched
// first would serve the bot. The domains are matched by a pattern on Host rather than by Caddy's host
// matcher: that one covers a single label under `*.`, and every host it names on 443 is a name Caddy
// sets out to obtain a certificate for. The allows sit in `not`, which Caddy's certificate discovery
// does not look into, so their host matcher stays a matcher. Beside the allows, keys are the
// requests with a valid key (keyMatches) or the gate's partners on this server (bearerAllows), and so are the
// allows by a header — what the ban counts still.
func botRoutes(p Policy, keys []match) []caddyRoute {
	exempt := slices.Concat(allowed(p), headerAllows(p), keys)
	var rs []caddyRoute
	for _, b := range p.Block {
		h := map[string]regexpMatch{"User-Agent": {Pattern: b.UserAgent}}
		if len(b.Domains) > 0 {
			h["Host"] = regexpMatch{Pattern: domainsPattern(b.Domains)}
		}
		rs = append(rs, caddyRoute{Match: []match{{HeaderRegexp: h, Not: exempt}},
			Handle: []handler{{Handler: "static_response", StatusCode: 403}}, Terminal: true})
	}
	return rs
}

// allowed are the matcher sets of what no filter of the policy refuses: ACME's challenge and the
// policy's allows without a header — search engines and monitoring, which neither a block nor the ban
// may touch.
func allowed(p Policy) []match {
	exempt := []match{{Path: []string{acmeChallenge}}}
	for _, a := range p.Allow {
		if a.Header == "" {
			exempt = append(exempt, allowMatch(a))
		}
	}
	return exempt
}

// headerAllows are the matcher sets of the allows by a header: an API sold by key on the hosts they
// name, whose client — a server, a bot — is most often an HTTP library a block refuses by name. The
// header's presence is enough, a value of anything but blanks: the app behind checks the key itself
// and answers 401 without a valid one, so a scraper writing the header gets past the blocks to a
// refusal still. The ban is not spared by them — it would be spared by any client writing the header
// — and keeps counting these requests as anyone's.
func headerAllows(p Policy) []match {
	var out []match
	for _, a := range p.Allow {
		if a.Header != "" {
			out = append(out, allowMatch(a))
		}
	}
	return out
}

// allowMatch is an allow's matcher set: every field it gives.
func allowMatch(a BotAllow) match {
	var m match
	if a.Host != "" {
		m.Host = []string{a.Host}
	}
	for _, p := range a.Paths {
		m.Path = append(m.Path, p, p+"/*")
	}
	m.HeaderRegexp = allowHeaders(a)
	return m
}

// allowHeaders are the patterns an allow asks of the headers — its User-Agent, its domains on Host, the
// presence of its header — none when it asks none.
func allowHeaders(a BotAllow) map[string]regexpMatch {
	h := map[string]regexpMatch{}
	if a.UserAgent != "" {
		h["User-Agent"] = regexpMatch{Pattern: a.UserAgent}
	}
	if len(a.Domains) > 0 {
		h["Host"] = regexpMatch{Pattern: domainsPattern(a.Domains)}
	}
	if a.Header != "" {
		h[http.CanonicalHeaderKey(a.Header)] = regexpMatch{Pattern: `\S`}
	}
	if len(h) == 0 {
		return nil
	}
	return h
}

// banRoute is the policy's ban as a Caddy route, to go first on the servers on 80 and 443: on every
// host, a host no app routes included, before a block or an app's route can answer. Not terminal —
// the handler passes what it does not refuse on to the routes after it. The policy's allows sit in
// `not`, as they do for the blocks, so the ban counts and refuses none of what they let through; the
// handler leaves out the rest (private networks, /_next/, subresources, the exempt paths). A denied
// range is a matcher set of its own beside them — Caddy runs a route when any one set matches — so
// a denied address reaches the handler, which refuses it first, with what the allows let through too.
// Keyed are the requests with a valid key (keyMatches), which neither set takes: the owner's rule is that a
// ban of any kind is for a client without one (boks#188). Bearers are the gate's partners of a policy
// without check_keys: the handler spares a read whose key it checks, after the deny.
func banRoute(b Ban, p Policy, keyed []match, bearers []banBearer) caddyRoute {
	m := []match{{Not: slices.Concat(allowed(p), keyed)}}
	if len(b.DenyRanges) > 0 {
		m = append(m, match{ClientIP: &remoteIP{Ranges: b.DenyRanges}, Not: keyed})
	}
	// A ban of format 6 goes to the handler in its own form, which ban3 and every later handler take:
	// as rules, it would be refused by the ban3 a server runs until its proxy is upgraded — every
	// deploy's reload, and the upgrade's own.
	return caddyRoute{Match: m, Handle: []handler{{Handler: "boks_ban", Limit: b.Limit, Window: b.Window, Rules: b.Rules,
		Heuristics: b.Heuristics, Duration: b.Duration, ExemptPaths: b.ExemptPaths, ExemptRanges: b.ExemptRanges, DenyRanges: b.DenyRanges,
		Bearer: bearers}}}
}

// domainsPattern matches a Host that is one of domains or under one at any depth, with or without a
// port and the root's trailing dot.
func domainsPattern(domains []string) string {
	q := make([]string, len(domains))
	for i, d := range domains {
		q[i] = regexp.QuoteMeta(d)
	}
	return `(?i)^([^.:/]+\.)*(` + strings.Join(q, "|") + `)\.?(:[0-9]+)?$`
}

// SetPolicy makes p the server's policy and has the proxy run it. Like a fragment, the policy is
// recorded before the reload: a run cut after Caddy took the config would otherwise leave the old
// policy on disk, and the next run of any app would assemble from it and drop the filter without a
// word. Recorded first, a cut run leaves the policy the proxy is moving to, and the next converge of
// any run takes it there. The reload is forced. A failed write or reload puts the previous policy
// back and reloads it by force too — the answer may have been lost after the file was replaced or
// Caddy took the new config. The history is written last: it holds only revisions that were applied,
// and the replaced one, kept before anything changes. The caller holds the server's admission lock.
func SetPolicy(ctx context.Context, r remote.Runner, log io.Writer, p Policy) error {
	prevBody, prevPresent, err := readFile(ctx, r, policyPath())
	if err != nil {
		return err
	}
	// The policy being replaced goes into the history first if it is not there: a run whose history
	// write failed after Caddy took its policy left none, and once replaced, that revision could not
	// be rolled back to, nor applied again past the floor.
	var prev Policy
	if prevPresent {
		if err := json.Unmarshal([]byte(prevBody), &prev); err != nil {
			return fmt.Errorf("reading %s: %w", policyPath(), err)
		}
		if _, kept, err := readFile(ctx, r, historyPath(prev.Revision)); err != nil {
			return err
		} else if !kept {
			if err := recordHistory(ctx, r, prev); err != nil {
				return err
			}
		}
	}
	fs, err := Fragments(ctx, r)
	if err != nil {
		return err
	}
	// The login's password: the one p brings, or — a rollback, a policy applied again without it — the
	// one the server keeps, if it is that user's.
	if err := loadSecrets(ctx, r, &p); err != nil {
		return err
	}
	if _, err := assembleOf(ctx, r, p, fs); err != nil {
		return err
	}
	// The policy, the secrets it needs and the marker of its format change together, and go back
	// together (replaceTogether): a secret ahead of its policy would be taken by the next deploy's
	// reload, and clients on the old password refused. Everything to put back is read before
	// anything is written. A marker going down — the gate removed — goes last instead, once Caddy runs
	// the policy without the gate: a run cut before that would leave the gate in place behind a 7, for
	// a boks of format 7 to drop with its next deploy.
	prevMarker, markerPresent, err := readFile(ctx, r, policyMarker())
	if err != nil {
		return err
	}
	prevSecret, secretPresent, err := readFile(ctx, r, egressSecretPath())
	if err != nil {
		return err
	}
	prevGate, gatePresent, err := readFile(ctx, r, gateSecretPath())
	if err != nil {
		return err
	}
	marker := fmt.Sprintf("%d\n", policyFormat(p))
	was, err := strconv.Atoi(strings.TrimSpace(prevMarker))
	down := markerPresent && err == nil && was > policyFormat(p)
	var next, prior []stateFile
	change := func(path, body, prevBody string, present bool) {
		next = append(next, stateFile{path, body, true})
		prior = append(prior, stateFile{path, prevBody, present})
	}
	if !down {
		change(policyMarker(), marker, prevMarker, markerPresent)
	}
	if e := p.Egress; e != nil && e.User != "" && prevSecret != e.User+":"+e.Password+"\n" {
		change(egressSecretPath(), e.User+":"+e.Password+"\n", prevSecret, secretPresent)
	}
	// The gate's secrets: every one the server was given, those p brings replacing theirs.
	if len(p.GateSecrets) > 0 {
		if file := string(gateSecretFile(p.GateSecrets)); file != prevGate {
			change(gateSecretPath(), file, prevGate, gatePresent)
		}
	}
	change(policyPath(), string(marshal(p)), prevBody, prevPresent)
	// A failed write is put back as a failed reload is: its answer can be lost after the files were
	// replaced, and left there the next run of any app would load the policy this run reported failed.
	err = replaceTogether(ctx, r, next)
	if err != nil {
		err = fmt.Errorf("recording the server's policy: %w", err)
	} else {
		// By force, every time: caddy.json records what Caddy runs only until a run is cut after a reload,
		// and a policy that matches the record — a rollback, a repeat, the retry of either — would
		// otherwise leave Caddy on whatever the cut run gave it. A server's policy changes rarely, and
		// a reload loses nothing.
		_, err = converge(ctx, r, log, fs, true, fmt.Sprintf("the server's policy, revision %d", p.Revision))
	}
	if err != nil {
		back := context.WithoutCancel(ctx)
		undo := replaceTogether(back, r, prior)
		_, backErr := converge(back, r, log, fs, true, "the previous policy")
		if undo != nil || backErr != nil {
			return fmt.Errorf("the policy was not applied, and putting the previous one back failed too, so the proxy may run either; "+
				"apply again: %w", errors.Join(err, undo, backErr))
		}
		return fmt.Errorf("the policy was not applied; the previous one is back: %w", err)
	}
	// The proxy runs the policy: an interrupt no longer undoes it, and only its record is left.
	ctx = context.WithoutCancel(ctx)
	if err := recordHistory(ctx, r, p); err != nil {
		return err
	}
	if down {
		if err := remote.UploadAtomic(ctx, r, []byte(marker), policyMarker()); err != nil {
			// The policy runs; the marker left above it only turns an older boks away until the next apply.
			return fmt.Errorf("the policy is applied, but marking the server's routes for an older boks again failed (apply again): %w", err)
		}
	}
	return nil
}

// stateFile is a file of the server's state and what it is to hold; not present, it is to be gone.
type stateFile struct {
	path, body string
	present    bool
}

// replaceTogether replaces files as one step a run cut anywhere does not split: each is written whole
// beside its place, where nothing reads it, and one command on the server renames them all. That
// command neither reads from the connection nor writes to it, so boks gone meanwhile does not stop it
// (boks#83). Only the server itself going down between two renames could.
func replaceTogether(ctx context.Context, r remote.Runner, files []stateFile) error {
	var steps, staged []string
	for _, f := range files {
		if !f.present {
			steps = append(steps, "rm -f "+remote.Quote(f.path))
			continue
		}
		next := f.path + ".next"
		staged = append(staged, next)
		if err := remote.UploadAtomic(ctx, r, []byte(f.body), next); err != nil {
			_, _ = r.Run(context.WithoutCancel(ctx), append([]string{"rm", "-f"}, staged...)...)
			return err
		}
		steps = append(steps, "mv "+remote.Quote(next)+" "+remote.Quote(f.path))
	}
	_, err := r.Run(ctx, "sh", "-c", strings.Join(steps, " && "))
	return err
}

// recordHistory keeps the policy of p's revision, without the server's floor: it is what a rollback puts back.
func recordHistory(ctx context.Context, r remote.Runner, p Policy) error {
	p.Floor = 0
	if err := remote.UploadAtomic(ctx, r, marshal(p), historyPath(p.Revision)); err != nil {
		return fmt.Errorf("recording revision %d in the history: %w", p.Revision, err)
	}
	return nil
}
