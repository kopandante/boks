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
// not the signature; and a neighbour whose User-Agent is the bot's to the letter shares its ban. An IPv6
// address is its /64 here, as page_first's and static_rhythm's: a line is given the whole of it, so a bot
// left its ban by taking the next address (boks#217). An address
// that matched under more than maxAgents User-Agents is a bot making them up, and is banned whole. An
// enforced signature that matches is the verdict whatever signature in log matches too. The bans are asked while the group has signature_ban and one signature
// at least in enforce: a reload that moves them all to log or off, or drops signature_ban, lifts the
// bans, and one that brings both back brings back those not yet over. A ban does not know the signature
// that made it, so a wrong pattern corrected in enforce keeps the clients it banned: lift them first.
// The bans are kept by the process — every deploy on the server reloads the proxy, which keeps
// them — and lost on its restart. Google's and Yandex's crawlers, the checks' exempt_ranges and a
// partner's read with a valid Bearer are never matched nor banned.

import (
	"container/heap"
	"container/list"
	"errors"
	"fmt"
	"hash/maphash"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"sync"
	"sync/atomic"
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
	// maxBanned bounds the addresses with a ban at once over every group: a day of the scraper is about
	// 1 500 addresses, and an entry is under a kilobyte at most.
	maxBanned = 200_000
	// maxAgents is how many User-Agents of an address, or of an IPv6 /64, are banned one by one; the next
	// to match bans the address whole. Only requests an enforced signature matches count, which no browser of the visitors
	// sends: a bot that makes up its User-Agent gets there in as many requests, and the neighbours of an
	// operator's address do not, were a signature to take a browser of theirs by mistake, until so many
	// different ones of them matched within one signature_ban. A bot with fewer names has each of them banned.
	maxAgents = 16
	// banReportEvery is the least time between two lines about a store that is full.
	banReportEvery = time.Minute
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
	if h.SignatureBan != 0 && h.enforces() {
		h.tellEvicted(now)
		if !noBan && h.banStore().banned(h.Name, a, r.UserAgent(), now) {
			return deny("signature_ban", forbidden), true
		}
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
		h.banMatched(r, a, s, now)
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

// banMatched bans r's client — a with r's User-Agent — for the group's signature_ban, when it has one, and
// writes the ban's start, and that the whole address is banned when the store says so.
func (h *Handler) banMatched(r *http.Request, a netip.Addr, s *Signature, now time.Time) {
	if h.SignatureBan == 0 {
		return
	}
	until := now.Add(time.Duration(h.SignatureBan))
	var msg string
	switch h.banStore().ban(h.Name, a, r.UserAgent(), until, now) {
	case banClient:
		msg = "client banned by signature: this User-Agent from this address"
	case banAddress:
		msg = "address banned by signature: every User-Agent, too many of them matched"
	default:
		return
	}
	net := zap.Skip()
	if k := pageKey(h.Name, a).addr; k.Is6() {
		// All the ban closes: a neighbour refused by it is at another address of the /64 (boks#221).
		net = zap.String("net", netip.PrefixFrom(k, 64).String())
	}
	h.logger.Info(msg, zap.String("group", h.Name), zap.String("signature", s.Name),
		zap.String("ip", a.String()), net, zap.String("host", r.Host), zap.String("path", r.URL.Path),
		zap.String("user_agent", sample(r.UserAgent())), zap.String("until", until.UTC().Format(time.RFC3339)))
}

// tellEvicted writes how many bans the full store gave up, once a banReportEvery at most. It is asked on
// every request, not on a ban alone: the last of a burst are told by whoever comes after it.
func (h *Handler) tellEvicted(now time.Time) {
	if n := h.banStore().untold(now); n > 0 {
		h.logger.Error("too many addresses banned by signature: the bans made longest ago are lifted before their end",
			zap.Int64("evicted", n), zap.Int("max", maxBanned))
	}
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

// agentBan is the ban of one User-Agent of an address: the User-Agent's hash, and the ban's end.
type agentBan struct {
	agent uint64
	until int64 // Unix nanoseconds
}

// addrBans are the bans of one address in a group: of its User-Agents, no more than maxAgents, and of the
// whole address until all.
type addrBans struct {
	key    banKey
	agents []agentBan
	all    int64
	end    int64         // when the last of them is over
	at     int           // its place in the store's byEnd
	made   *list.Element // its place in the store's made
}

// byEnd is a heap of the addresses, the one whose bans are over first at its root.
type byEnd []*addrBans

func (h byEnd) Len() int           { return len(h) }
func (h byEnd) Less(i, j int) bool { return h[i].end < h[j].end }
func (h byEnd) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].at, h[j].at = i, j
}

func (h *byEnd) Push(x any) {
	b := x.(*addrBans)
	b.at = len(*h)
	*h = append(*h, b)
}

func (h *byEnd) Pop() any {
	last := len(*h) - 1
	b := (*h)[last]
	(*h)[last] = nil
	*h = (*h)[:last]
	return b
}

// banStore is the clients banned by signature. No call walks it, however full it is: its mutex is also
// every visitor's, on every site of the server (boks#216). The addresses are a heap by the end of their bans,
// as the groups' signature_ban may differ (boks#218), and a list by when each was last given one. A full store
// gives up one whose bans are over while there is any, then the live one whose last ban was made longest ago —
// a bot let go that way is banned again by its next match, while a new bot refused for want of room would go
// free on every request that does not. By the ban's making, not by its end: a group of short bans among long
// ones would have each new ban lift the one before it, and hold one bot at a time (boks#221). So a long ban
// may go before a short one made after it; with one signature_ban for all, the two orders are the same.
type banStore struct {
	mu    sync.Mutex
	seed  maphash.Seed // the hashes', drawn by the process: no client can write a User-Agent that has another's
	of    map[banKey]*addrBans
	order byEnd
	made  *list.List // of *addrBans, the one whose last ban is the oldest first
	max   int
	// evicted is how many addresses lost a ban not yet over since reported, when that was last told. It is
	// written under mu, and read without it by every request.
	evicted  atomic.Int64
	reported time.Time
}

func newBanStore() *banStore {
	return &banStore{seed: maphash.MakeSeed(), of: map[banKey]*addrBans{}, made: list.New(), max: maxBanned}
}

// banned says whether the client of a with User-Agent ua is banned in group at now.
func (s *banStore) banned(group string, a netip.Addr, ua string, now time.Time) bool {
	k, g, n := pageKey(group, a), maphash.String(s.seed, ua), now.UnixNano()
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.of[k]
	if b == nil {
		return false
	}
	return b.all > n || slices.ContainsFunc(b.agents, func(x agentBan) bool { return x.agent == g && x.until > n })
}

// banResult is what a ban did.
type banResult int

const (
	banKnown   banResult = iota // the client was banned already
	banClient                   // the address's User-Agent is banned
	banAddress                  // the whole address is: this User-Agent was one more than maxAgents
)

// ban bans the client of a with User-Agent ua in group until then, and the whole address when maxAgents
// others of it are banned already. It ends no ban of the address before its time: until may be nearer than
// theirs, a reload having made signature_ban shorter.
func (s *banStore) ban(group string, a netip.Addr, ua string, until, now time.Time) banResult {
	k, g, n, end := pageKey(group, a), maphash.String(s.seed, ua), now.UnixNano(), until.UnixNano()
	s.mu.Lock()
	defer s.mu.Unlock()
	// Two whose bans are over go with each ban: more than a ban adds, so they do not pile up.
	for range 2 {
		if len(s.order) > 0 && s.order[0].end <= n {
			s.drop(s.order[0])
		}
	}
	b := s.of[k]
	if b == nil {
		if len(s.of) >= s.max {
			s.drop(s.made.Front().Value.(*addrBans))
			s.evicted.Add(1)
		}
		b = &addrBans{key: k, agents: []agentBan{{g, end}}, end: end}
		s.of[k] = b
		b.made = s.made.PushBack(b)
		heap.Push(&s.order, b)
		return banClient
	}
	if b.all > n {
		return banKnown
	}
	s.made.MoveToBack(b.made)
	if end > b.end {
		b.end = end
		heap.Fix(&s.order, b.at)
	}
	b.agents = slices.DeleteFunc(b.agents, func(x agentBan) bool { return x.until <= n })
	if i := slices.IndexFunc(b.agents, func(x agentBan) bool { return x.agent == g }); i >= 0 {
		b.agents[i].until = max(b.agents[i].until, end)
		return banKnown
	}
	if len(b.agents) >= maxAgents {
		b.all = end
		// Those the address's ban does not outlast stay, for the rest of their time after it.
		b.agents = slices.DeleteFunc(b.agents, func(x agentBan) bool { return x.until <= end })
		if len(b.agents) == 0 {
			b.agents = nil
		}
		return banAddress
	}
	b.agents = append(b.agents, agentBan{g, end})
	return banClient
}

// untold is how many addresses the full store gave up before their time since it last said so, 0 within
// banReportEvery of that.
func (s *banStore) untold(now time.Time) int64 {
	if s.evicted.Load() == 0 {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if now.Sub(s.reported) < banReportEvery {
		return 0
	}
	s.reported = now
	return s.evicted.Swap(0)
}

// drop drops the address of b with its bans.
func (s *banStore) drop(b *addrBans) {
	heap.Remove(&s.order, b.at)
	s.made.Remove(b.made)
	delete(s.of, b.key)
}
