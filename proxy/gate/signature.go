package gate

// Signatures (plan docs/plans/20261030-gate-signatures.md): the shapes of headers no browser of the
// group's visitors sends, written per group from the access log of a client that does — the scraper of
// cars.dbauto.kr sends Accept-Encoding "br, gzip, deflate" under Chrome's User-Agent, which no Chrome
// does. A signature matches a request when each header it names matches its pattern: the header's
// first value, "" when it is absent, so a signature names what a client sends and no browser does as
// well as what every browser sends and the client leaves out — unless a header it names in unless matches
// that exception's pattern: a browser's own that the shape would take for a bot. It is asked of every request on the
// group's hosts — pages, the token's issue and the exemptions too, as a scraper takes what it can.
//
// In log a match goes into the access log as gate_signature and nothing else changes; in enforce the
// request is refused, and with signature_ban so is its client — its address together with its User-Agent —
// on every request of the group for that long, gate_reason signature_ban. Not the address alone: homes and
// offices share one, and a bot behind it closed the site to its neighbours for a day (kopandante/todo#505).
// Nor the address with the signature: a request that matches again is refused without a ban, and the bot's
// other requests, whose headers are clean, would pass. So a bot that changes its User-Agent leaves its ban,
// not the signature; and a neighbour whose User-Agent is the bot's to the letter shares its ban. An enforced signature that matches is the verdict whatever
// signature in log matches too. The bans are asked while the group has signature_ban and one signature
// at least in enforce: a reload that moves them all to log or off, or drops signature_ban, lifts the
// bans, and one that brings both back brings back those not yet over. A ban does not know the signature
// that made it, so a wrong pattern corrected in enforce keeps the clients it banned: lift them first.
// The bans are kept by the process — every deploy on the server reloads the proxy, which keeps
// them — and lost on its restart. Google's and Yandex's crawlers, the checks' exempt_ranges and a
// partner's read with a valid Bearer are never matched nor banned.

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"sync"
	"time"

	"go.uber.org/zap"
)

// Signature is one shape of headers, off — the default — log or enforce.
type Signature struct {
	Name string `json:"name"`
	Mode string `json:"mode,omitempty"`
	// Path, when set, is the RE2 pattern the request's path matches too: the cleaned path, as the gate's
	// other rules and Caddy's path matcher see it, so that dot segments do not take a file past it.
	Path    string          `json:"path,omitempty"`
	Headers []HeaderPattern `json:"headers"`
	// Unless are the exceptions: a request one of whose headers matches its pattern here is not the
	// signature's, whatever Headers say. Headers can only name what a client sends; this names a client
	// the shape would take for a bot though it is a browser's own — Opera Mobile and Samsung Internet send no
	// zstd under Chrome's name (todo#419, 19.11). Like Headers, the pattern is asked of the header's first
	// value. A pattern that matches an absent header is refused: it would spare every request without it.
	Unless []HeaderPattern `json:"unless,omitempty"`
	// Ranges, when set, names the group's range set the client's address must be in too (#140): the
	// address as the ban and the token judge it, past the trusted proxies.
	Ranges string `json:"ranges,omitempty"`

	compiled []*regexp.Regexp
	unless   []*regexp.Regexp
	path     *regexp.Regexp
	ranges   []netip.Prefix
}

// HeaderPattern is a header's name and the RE2 pattern its first value matches, "" when absent.
type HeaderPattern struct {
	Name    string `json:"name"`
	Pattern string `json:"pattern"`
}

const (
	maxSignatures = 32
	// minSignatureBan and maxSignatureBan bound signature_ban: a ban shorter than a minute is the
	// request's own refusal, one longer than a week outlives the address a home line is given.
	minSignatureBan = time.Minute
	maxSignatureBan = 7 * 24 * time.Hour
	// maxBanned bounds the clients banned at once over every group: a day of the scraper is about
	// 1 500 addresses, and an entry is a few hundred bytes at most.
	maxBanned = 200_000
	// maxAddrBanned bounds those of one address in a group: a script that makes up a User-Agent per request
	// would otherwise fill the store alone, and no other bot would be banned. Past it a match is refused still.
	maxAddrBanned = 64
)

var signatureName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// compile compiles the patterns of s and finds its range set among sets.
func (s *Signature) compile(sets map[string][]netip.Prefix) error {
	s.ranges = nil
	if s.Ranges != "" {
		rs, ok := sets[s.Ranges]
		if !ok || len(rs) == 0 {
			return fmt.Errorf("signatures[%s]: ranges: the group has no range set %q", s.Name, s.Ranges)
		}
		s.ranges = rs
	}
	s.path = nil
	if s.Path != "" {
		re, err := regexp.Compile(s.Path)
		if err != nil {
			return fmt.Errorf("signatures[%s]: path: %w", s.Name, err)
		}
		s.path = re
	}
	s.compiled = s.compiled[:0]
	for _, hp := range s.Headers {
		re, err := regexp.Compile(hp.Pattern)
		if err != nil {
			return fmt.Errorf("signatures[%s]: headers[%s]: %w", s.Name, hp.Name, err)
		}
		s.compiled = append(s.compiled, re)
	}
	s.unless = s.unless[:0]
	for _, hp := range s.Unless {
		re, err := regexp.Compile(hp.Pattern)
		if err != nil {
			return fmt.Errorf("signatures[%s]: unless[%s]: %w", s.Name, hp.Name, err)
		}
		s.unless = append(s.unless, re)
	}
	return nil
}

// validate refuses a signature that is not named, has no header, or would match every request
// without its headers: one pattern at least must refuse an absent header. It refuses an exception
// without a header's name, and one whose pattern takes an absent header. It reads the patterns
// compile made, as Caddy provisions a handler before it validates it.
func (s *Signature) validate(groupMode string) error {
	switch {
	case !signatureName.MatchString(s.Name):
		return fmt.Errorf("signatures: name %q must match %s", s.Name, signatureName)
	case s.Mode != "" && s.Mode != "off" && s.Mode != "log" && s.Mode != "enforce":
		return fmt.Errorf("signatures[%s]: mode %q must be off, log or enforce", s.Name, s.Mode)
	case s.Mode == "enforce" && groupMode != "enforce":
		return fmt.Errorf("signatures[%s]: enforce goes with the group's mode enforce", s.Name)
	case len(s.Headers) == 0:
		return fmt.Errorf("signatures[%s]: headers: at least one", s.Name)
	}
	for _, hp := range s.Headers {
		if hp.Name == "" {
			return fmt.Errorf("signatures[%s]: a header without a name", s.Name)
		}
	}
	for i, hp := range s.Unless {
		switch {
		case hp.Name == "":
			return fmt.Errorf("signatures[%s]: an unless without a header name", s.Name)
		case i < len(s.unless) && s.unless[i].MatchString(""):
			return fmt.Errorf("signatures[%s]: unless[%s]: the pattern matches an absent header, so it would spare every request without it", s.Name, hp.Name)
		}
	}
	for _, re := range s.compiled {
		if !re.MatchString("") {
			return nil
		}
	}
	return fmt.Errorf("signatures[%s]: every pattern matches an absent header, so it would match a request with none of them", s.Name)
}

// matches says whether the cleaned path p of r matches s's, when it has one, every header its pattern,
// no header of Unless its exception, and the client's address a its range set, when it has one. The set last: thousands of ranges are
// walked only for a request whose headers already match.
func (s *Signature) matches(r *http.Request, p string, a netip.Addr) bool {
	if s.path != nil && !s.path.MatchString(p) {
		return false
	}
	for i, hp := range s.Headers {
		if !s.compiled[i].MatchString(r.Header.Get(hp.Name)) {
			return false
		}
	}
	for i, hp := range s.Unless {
		if s.unless[i].MatchString(r.Header.Get(hp.Name)) {
			return false
		}
	}
	return s.ranges == nil || inRanges(s.ranges, a)
}

func (s *Signature) on() bool { return s.Mode == "log" || s.Mode == "enforce" }

// validateSignatures checks the group's signatures and their ban.
func (h *Handler) validateSignatures() error {
	if len(h.Signatures) > maxSignatures {
		return fmt.Errorf("signatures: %d of them, more than %d", len(h.Signatures), maxSignatures)
	}
	if h.SignatureBan != 0 && len(h.Signatures) == 0 {
		return errors.New("signature_ban goes with signatures")
	}
	names := map[string]bool{}
	for i := range h.Signatures {
		s := &h.Signatures[i]
		if names[s.Name] {
			return fmt.Errorf("signatures[%s]: the name is used twice", s.Name)
		}
		names[s.Name] = true
		if err := s.validate(h.Mode); err != nil {
			return err
		}
	}
	if b := time.Duration(h.SignatureBan); b != 0 && (b < minSignatureBan || b > maxSignatureBan) {
		return fmt.Errorf("signature_ban %s must be from %s to %s", b, minSignatureBan, maxSignatureBan)
	}
	return nil
}

// signed is the signatures' verdict on r from ip, and whether they have one: a banned client, and a
// request an enforced signature matches, are refused; a match in log is written and passed on to the
// rest of the gate. The signature written is the one that decides: the first enforced one that matches,
// the first in log when none does. A ban is asked only with signature_ban and a signature in enforce.
func (h *Handler) signed(r *http.Request, p, ip string) (decision, bool) {
	if len(h.Signatures) == 0 {
		return decision{}, false
	}
	a, err := netip.ParseAddr(ip)
	if err != nil || h.spared(r, a) {
		return decision{}, false
	}
	now, noBan := h.now(), h.noBan(a)
	if h.SignatureBan != 0 && !noBan && h.enforces() && h.banStore().banned(h.Name, a, r.UserAgent(), now) {
		return deny("signature_ban", forbidden), true
	}
	s := h.matching(r, p, a)
	if s == nil {
		return decision{}, false
	}
	setField(r, zap.String("gate_signature", s.Name))
	if s.Mode != "enforce" {
		return decision{}, false
	}
	if !noBan {
		h.banClient(r, a, s, now)
	}
	return deny("signature", forbidden), true
}

// noBan says whether a is in checks.no_ban_ranges: refused by an enforced signature, banned by none, asked
// no check, page_first or static_rhythm (#160).
func (h *Handler) noBan(a netip.Addr) bool { return inRanges(h.checksNoBan, a) }

// matching is the signature on that matches r — the first enforced one, the first in log when no
// enforced one does — nil when none does: a signature in log never shadows an enforced one after it.
func (h *Handler) matching(r *http.Request, p string, a netip.Addr) *Signature {
	var logged *Signature
	for i := range h.Signatures {
		s := &h.Signatures[i]
		if !s.on() || (logged != nil && s.Mode != "enforce") || !s.matches(r, p, a) {
			continue
		}
		if s.Mode == "enforce" {
			return s
		}
		logged = s
	}
	return logged
}

// enforces says whether a signature of the group is in enforce.
func (h *Handler) enforces() bool {
	for i := range h.Signatures {
		if h.Signatures[i].Mode == "enforce" {
			return true
		}
	}
	return false
}

// spared says whether r from a is never matched: an exempt address of the checks, Google's crawlers' —
// Googlebot's and its special crawlers', AdsBot among them, todo#506 — (not Google's user-triggered
// fetchers: their users program them, and a scraper there would be spared page_first, the rhythm and every
// signature — #151; they stay exempt of fetch_meta and alpn alone), Yandex's robots, and a partner's read
// with a valid Bearer from wherever it comes. The partner's server sends what its HTTP library sends — the
// very shapes a signature is written against — and a match would refuse a read the owner sold and ban the
// partner's server with it; its ban, the read too.
func (h *Handler) spared(r *http.Request, a netip.Addr) bool {
	return inRanges(h.checksExempt, a) || isGoogleCrawler(a) || h.yandexRobot(r, a) || h.keyed(r)
}

// banClient bans r's client — a with r's User-Agent — for the group's signature_ban, when it has one, and
// writes the ban's start.
func (h *Handler) banClient(r *http.Request, a netip.Addr, s *Signature, now time.Time) {
	if h.SignatureBan == 0 {
		return
	}
	until := now.Add(time.Duration(h.SignatureBan))
	if !h.banStore().ban(h.Name, a, r.UserAgent(), until, now) {
		h.logger.Error("too many clients banned by signature; this one is refused without a ban",
			zap.String("group", h.Name), zap.String("ip", a.String()), zap.Int("max", maxBanned), zap.Int("max_per_address", maxAddrBanned))
		return
	}
	h.logger.Info("address banned by signature", zap.String("group", h.Name), zap.String("signature", s.Name),
		zap.String("ip", a.String()), zap.String("host", r.Host), zap.String("path", r.URL.Path),
		zap.String("user_agent", sample(r.UserAgent())), zap.String("until", until.UTC().Format(time.RFC3339)))
}

func (h *Handler) banStore() *banStore {
	if h.bans != nil {
		return h.bans
	}
	return sharedBans
}

// sample is a User-Agent as the journal has it: its first 160 bytes.
func sample(ua string) string {
	if len(ua) > 160 {
		return ua[:160]
	}
	return ua
}

// sharedBans are the bans of every handler the process provisions: a reload's handler of a group finds
// the clients the one it replaced banned.
var sharedBans = newBanStore()

type banKey struct {
	group string
	addr  netip.Addr
}

// agent is a User-Agent as the store keeps it: its SHA-256, as a client writes one of any length.
type agent [sha256.Size]byte

// banStore is the clients banned by signature — an address of a group, and its User-Agents — with each
// ban's end.
type banStore struct {
	mu    sync.Mutex
	until map[banKey]map[agent]time.Time
	size  int // the bans of every address
	max   int
}

func newBanStore() *banStore {
	return &banStore{until: map[banKey]map[agent]time.Time{}, max: maxBanned}
}

// banned says whether the client of a with User-Agent ua is banned in group at now.
func (s *banStore) banned(group string, a netip.Addr, ua string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	uas := s.until[banKey{group, a}]
	if len(uas) == 0 {
		return false
	}
	t, ok := uas[sha256.Sum256([]byte(ua))]
	return ok && now.Before(t)
}

// ban bans the client of a with User-Agent ua in group until then, and says whether it could: when the
// store, or the address's share of it, is full of bans not yet over, the client is not kept.
func (s *banStore) ban(group string, a netip.Addr, ua string, until, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, g := banKey{group, a}, agent(sha256.Sum256([]byte(ua)))
	if _, ok := s.until[k][g]; ok {
		s.until[k][g] = until
		return true
	}
	if len(s.until[k]) >= maxAddrBanned {
		s.sweepAddr(k, now)
	}
	if s.size >= s.max {
		s.sweep(now)
	}
	if len(s.until[k]) >= maxAddrBanned || s.size >= s.max {
		return false
	}
	if s.until[k] == nil {
		s.until[k] = map[agent]time.Time{}
	}
	s.until[k][g] = until
	s.size++
	return true
}

// sweep removes the bans that are over.
func (s *banStore) sweep(now time.Time) {
	for k := range s.until {
		s.sweepAddr(k, now)
	}
}

// sweepAddr removes the bans of k that are over.
func (s *banStore) sweepAddr(k banKey, now time.Time) {
	for g, t := range s.until[k] {
		if !now.Before(t) {
			delete(s.until[k], g)
			s.size--
		}
	}
	if len(s.until[k]) == 0 {
		delete(s.until, k)
	}
}
