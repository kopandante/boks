package ban

import (
	mathbits "math/bits"
	"net/netip"
	"sync"
	"time"
)

// shared is the store of every handler the process provisions: a reload's new handler finds the
// counts and the bans of the one it replaced.
var shared = newStore(time.Now)

// store holds, per address, its ban and a count per rule. One lock: a hit is a map lookup and a few
// comparisons per rule, well under a microsecond, and the server's whole traffic passes it.
//
// The store knows rules only by what a hit hands it: the handler of a reload brings its own, and a
// count belongs to the rule of its name. A rule whose limit or window changed keeps its count and
// its window's start and is judged by the new limit and window at once, as v1 held its one count
// across a reload; a rule no longer given loses its counts at the next sweep. A ban is
// the address's, not a rule's, and outlives any reload.
type store struct {
	mu  sync.Mutex
	now func() time.Time
	// epoch is when the store began: counters keep their window's start as an offset from it, so a
	// step of the wall clock (NTP, a resumed VM) neither stretches nor cuts a window — time.Time's
	// monotonic reading carries the Sub.
	epoch   time.Time
	entries map[netip.Addr]*entry
	// swept is when expired counts were last removed; a sweep runs at most once a shortest window.
	swept time.Time
	// full is set while a new address could not be tracked, so the overflow is logged once per
	// episode rather than per request.
	full bool
	// trapped are the addresses a trap banned, and until when — apart from entries, so bans set on one
	// request each cannot take the table from the rules; at most half of max_tracked, swept at most once
	// a minute when full. trapsFull is set while bait passed unbanned for it, so that is logged once.
	trapped      map[netip.Addr]time.Time
	trappedSwept time.Time
	trapsFull    bool

	// prints are the heuristics' clusters by fingerprint, swept at most once a cluster's window, and
	// printsFull is full for them.
	prints      map[string]*print
	printsSwept time.Time
	printsFull  bool

	// logged is when the journal last had a line of each denied address, swept at most once a duration.
	logged      map[netip.Addr]time.Time
	loggedSwept time.Time
}

// print is a fingerprint's cluster in its window, and its ban.
type print struct {
	start time.Time
	count int
	// addrs are the cluster's addresses until it has minAddresses of them; nil after, when reached
	// says the rest.
	addrs   map[netip.Addr]struct{}
	reached bool
	flagged bool
	banned  time.Time
	// min is the min_addresses reached was told by: a reload with another starts the window again.
	min int
}

type entry struct {
	banned   time.Time // the ban's end; zero when not banned
	counters []counter // one per rule that counted a request of the address, in no order
}

// counter is a rule's count of an address: 32 bytes, so that 16 rules over the tracked addresses stay
// within the memory DefaultMaxTracked is measured with.
type counter struct {
	rule  string
	start time.Duration // the window's start, as an offset from the store's epoch
	count int32
	// pending are the address's requests claiming to be subresources that the app is still answering:
	// held against the limit, so a storm of them in parallel passes no more than the limit, but banning
	// no one — a visitor's page loads its images by the hundred (claim).
	pending int32
}

func newStore(now func() time.Time) *store {
	return &store{now: now, epoch: now(), entries: map[netip.Addr]*entry{}, prints: map[string]*print{},
		logged: map[netip.Addr]time.Time{}, trapped: map[netip.Addr]time.Time{}}
}

type outcome int

const (
	pass        outcome = iota
	banned              // banned before this request
	newlyBanned         // this request started the ban
	full                // the store is full and the address was not counted; first such request
	trapsFull           // the traps' half of the store is taken and the bait did not ban; first such request
)

type verdict struct {
	outcome outcome
	rule    rule // the rule that started the ban
	count   int
	until   time.Time
}

// hit counts one request of a toward each of rules that counts it — bit i of counts for rules[i] —
// and says what to do with it. A request no rule counts only asks whether a is banned.
func (s *store) hit(a netip.Addr, rules []rule, counts uint64, duration time.Duration, maxTracked int) verdict {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hitLocked(a, rules, counts, duration, maxTracked)
}

func (s *store) hitLocked(a netip.Addr, rules []rule, counts uint64, duration time.Duration, maxTracked int) (v verdict) {
	passed := pass
	// The traps' warning is owed until a verdict carries it: a rule's ban of the same request would lose it.
	defer func() {
		if passed == trapsFull && v.outcome != trapsFull {
			s.trapsFull = false
		}
	}()
	now := s.now()
	if until, ok := s.trapped[a]; ok {
		if now.Before(until) {
			return verdict{outcome: banned, until: until}
		}
		delete(s.trapped, a)
	}
	if t := counts & traps(rules); t != 0 {
		counts &^= t
		// An address a rule banned gets the trap's ban too, from now: its bait is no less a scanner's
		// for the rule having caught it first, and the rule's ban may be about to end.
		if v, ok := s.trap(a, rules, t, now, duration, maxTracked); ok {
			return v
		}
		if !s.trapsFull {
			passed = trapsFull
		}
		s.trapsFull = true
	}
	if now.Sub(s.swept) >= shortest(rules) {
		s.sweep(now, rules)
	}
	e := s.entries[a]
	if e != nil && !e.banned.IsZero() {
		if now.Before(e.banned) {
			return verdict{outcome: banned, until: e.banned}
		}
		// The ban ended: the address starts fresh windows.
		e.banned, e.counters = time.Time{}, nil
	}
	if counts == 0 {
		return verdict{outcome: passed}
	}
	if e == nil {
		if len(s.entries) >= maxTracked {
			// Swept within the window and still full: the address passes uncounted rather than the
			// table growing without bound, or an old address being forgotten mid-ban.
			if s.full {
				return verdict{outcome: pass}
			}
			s.full = true
			return verdict{outcome: full}
		}
		s.full = false
		e = &entry{}
		s.entries[a] = e
	}
	for i, r := range rules {
		if counts&(1<<i) == 0 {
			continue
		}
		c := e.counter(r)
		if at := now.Sub(s.epoch); at-c.start >= r.window {
			c.start, c.count = at, 0
		}
		c.count++
		if int(c.count) > r.limit {
			e.banned = now.Add(duration)
			return verdict{outcome: newlyBanned, rule: r, count: int(c.count), until: e.banned}
		}
	}
	return verdict{outcome: passed}
}

// claim holds a request of a claiming to be a subresource, for the rules of bits, until its answer
// tells whether it was one (settle). It says false when more than a rule's limit of such requests are
// already held: the request is refused, and neither counted nor banned for. So a storm of them in
// parallel reaches the app no more than the limit and one past it at a time, and the pages they turn out
// to be take the count past the limit and ban. The held are their own budget, apart from the count: an
// office behind one address with its pages near the limit still gets its images. An address the full
// store cannot track passes, as with hit.
func (s *store) claim(a netip.Addr, rules []rule, bits uint64, maxTracked int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entries[a]
	if e == nil {
		if len(s.entries) >= maxTracked {
			return true
		}
		e = &entry{}
		s.entries[a] = e
	}
	for i, r := range rules {
		if bits&(1<<i) == 0 {
			continue
		}
		c := e.counter(r)
		if int(c.pending) > r.limit {
			s.release(e, rules, bits&(1<<i-1))
			return false
		}
		c.pending++
	}
	return true
}

// settle ends the claim of a request of a for the rules of bits and, when it was a page, counts it as
// hit does — under the one lock, so no claim slips between.
func (s *store) settle(a netip.Addr, rules []rule, bits uint64, page bool, duration time.Duration, maxTracked int) verdict {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.entries[a]; e != nil {
		s.release(e, rules, bits)
	}
	if !page {
		return verdict{outcome: pass}
	}
	return s.hitLocked(a, rules, bits, duration, maxTracked)
}

// release takes a claim of the rules of bits off e; a counter swept meanwhile has none to take.
func (s *store) release(e *entry, rules []rule, bits uint64) {
	for i, r := range rules {
		if bits&(1<<i) == 0 {
			continue
		}
		for j := range e.counters {
			if c := &e.counters[j]; c.rule == r.name && c.pending > 0 {
				c.pending--
			}
		}
	}
}

// counter is e's count for r, a new one when e has none of r's name. A rule of that name whose limit
// or window changed keeps its count and start: the hit judges them by the limit and window it is
// handed, and the sweep by the rule's current window.
func (e *entry) counter(r rule) *counter {
	for i := range e.counters {
		if c := &e.counters[i]; c.rule == r.name {
			return c
		}
	}
	e.counters = append(e.counters, counter{rule: r.name, start: -r.window})
	return &e.counters[len(e.counters)-1]
}

// shortest is the shortest window of rules, a minute without any.
func shortest(rules []rule) time.Duration {
	d := time.Duration(0)
	for _, r := range rules {
		if d == 0 || r.window < d {
			d = r.window
		}
	}
	if d == 0 {
		d = time.Minute
	}
	return d
}

// sweep removes the counts whose window passed or whose rule rules no longer hold, unless claims are
// held on them, and the entries left with no count and no ban.
func (s *store) sweep(now time.Time, rules []rule) {
	s.swept = now
	for a, e := range s.entries {
		kept := e.counters[:0]
		for _, c := range e.counters {
			// A counter with claims held is kept past its window: its claims are still at the app, and
			// a new counter would let a storm in parallel past the limit again.
			if w, ok := window(rules, c); ok && now.Sub(s.epoch)-c.start < w || c.pending > 0 {
				kept = append(kept, c)
			}
		}
		clear(e.counters[len(kept):])
		e.counters = kept
		if len(kept) == 0 && !now.Before(e.banned) {
			delete(s.entries, a)
		}
	}
}

// window is the window rules now give the rule c counts for, and whether they still hold it: a sweep
// judges a count by the current rule, so a reload that widened a window keeps the counts it covers.
func window(rules []rule, c counter) (time.Duration, bool) {
	for _, r := range rules {
		if r.name == c.rule {
			return r.window, true
		}
	}
	return 0, false
}

// printVerdict is what to do with a flagged request, and what to write of it.
type printVerdict struct {
	refuse bool
	// joined: the address is new to the fingerprint's cluster in the window, a line of its own.
	joined bool
	// flagged: the request made the cluster; newlyBanned: it started the fingerprint's ban.
	flagged, newlyBanned bool
	count                int
	until                time.Time
	// full: the fingerprint could not be tracked; first such request.
	full bool
}

// forged counts a flagged request of a with fingerprint fp toward its cluster and says what to do with
// it. Mode is the handler's, asked at each request: a ban is refused only while the mode is ban, so a
// reload back to log stops refusing at once and the bans kept are not enforced.
func (s *store) forged(a netip.Addr, fp string, c cluster, mode string, duration time.Duration, maxPrints int) printVerdict {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if now.Sub(s.printsSwept) >= c.window {
		s.printsSwept = now
		for k, p := range s.prints {
			if now.Sub(p.start) >= c.window && !now.Before(p.banned) {
				delete(s.prints, k)
			}
		}
	}
	p := s.prints[fp]
	if p == nil {
		if len(s.prints) >= maxPrints {
			if s.printsFull {
				return printVerdict{}
			}
			s.printsFull = true
			return printVerdict{full: true}
		}
		s.printsFull = false
		p = &print{}
		s.prints[fp] = p
	}
	ban := mode == "ban"
	if ban && now.Before(p.banned) {
		return printVerdict{refuse: true, until: p.banned}
	}
	if now.Sub(p.start) >= c.window || p.min != c.minAddresses {
		p.start, p.count, p.addrs, p.reached, p.flagged, p.min = now, 0, nil, false, false, c.minAddresses
	}
	p.count++
	var v printVerdict
	if !p.reached {
		if _, ok := p.addrs[a]; !ok {
			if p.addrs == nil {
				p.addrs = map[netip.Addr]struct{}{}
			}
			p.addrs[a] = struct{}{}
			v.joined = true
			if len(p.addrs) >= c.minAddresses {
				p.addrs, p.reached = nil, true
			}
		}
	}
	v.count = p.count
	if p.count > c.limit && p.reached {
		v.flagged, p.flagged = !p.flagged, true
		if ban {
			p.banned = now.Add(duration)
			v.refuse, v.newlyBanned, v.until = true, true, p.banned
		}
	}
	return v
}

// denied says whether a denied address's refusal goes to the journal: the first in each every since
// its last line. The lines are tracked for up to max addresses — a denied range can be wide — and past
// that a new address is refused without a line until old ones expire.
func (s *store) denied(a netip.Addr, every time.Duration, max int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if now.Sub(s.loggedSwept) >= every {
		s.loggedSwept = now
		for k, t := range s.logged {
			if now.Sub(t) >= every {
				delete(s.logged, k)
			}
		}
	}
	t, known := s.logged[a]
	if known && now.Sub(t) < every || !known && len(s.logged) >= max {
		return false
	}
	s.logged[a] = now
	return true
}

// trap bans a by the first trap of bits until duration from now, in trapped: a trap's ban holds its
// address for the whole duration on one request, where a rule's count goes with its window, so traps
// take at most half of maxTracked of their own. Full and swept within the minute, it does not ban.
func (s *store) trap(a netip.Addr, rules []rule, bits uint64, now time.Time, duration time.Duration, maxTracked int) (verdict, bool) {
	limit := max(1, maxTracked/2)
	if len(s.trapped) >= limit && now.Sub(s.trappedSwept) >= time.Minute {
		s.trappedSwept = now
		for k, until := range s.trapped {
			if !now.Before(until) {
				delete(s.trapped, k)
			}
		}
	}
	if len(s.trapped) >= limit {
		return verdict{}, false
	}
	s.trapsFull = false
	until := now.Add(duration)
	// A rule's ban from before a reload that shortened duration may outlast the trap's: the longer holds.
	if e := s.entries[a]; e != nil && e.banned.After(until) {
		until = e.banned
	}
	s.trapped[a] = until
	// As a rule's ban ends with fresh windows, so does a trap's: the counts from before it are gone.
	delete(s.entries, a)
	return verdict{outcome: newlyBanned, rule: rules[mathbits.TrailingZeros64(bits)], count: 1, until: until}, true
}

// traps are the bits of rules that are traps.
func traps(rules []rule) uint64 {
	var t uint64
	for i, r := range rules {
		if r.trap {
			t |= 1 << i
		}
	}
	return t
}

// lifted is what unban took off an address: a rule's ban and a trap's ban, each with the end it had.
type lifted struct {
	rule, trap           bool
	ruleUntil, trapUntil time.Time
}

// unban lifts the bans of a — a rule's and a trap's — as their end would: the rule's counts go with
// the ban, so the address starts fresh windows, as it does when a ban ends. A trap that caught an
// address a rule had banned took the rule's ban into its own (trap), so that ban is lifted as the trap's,
// with the later end of the two. A fingerprint's ban is its
// cluster's, of any address, and stays. An address with no ban in force is no error: nothing is lifted.
func (s *store) unban(a netip.Addr) lifted {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	var l lifted
	if until, ok := s.trapped[a]; ok {
		l.trap, l.trapUntil = now.Before(until), until
		delete(s.trapped, a)
	}
	if e := s.entries[a]; e != nil && !e.banned.IsZero() {
		l.rule, l.ruleUntil = now.Before(e.banned), e.banned
		e.banned, e.counters = time.Time{}, nil
	}
	if !l.trap {
		l.trapUntil = time.Time{}
	}
	if !l.rule {
		l.ruleUntil = time.Time{}
	}
	return l
}
