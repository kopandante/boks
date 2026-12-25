package gate

import (
	"net/netip"
	"slices"
	"strconv"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// v4 is the i-th address of 10.0.0.0/8.
func v4(i int) netip.Addr { return netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}) }

// fills are the ways to fill the store: the fewest addresses the review of boks#216 did it with, each
// under 64 User-Agents, and one ban for each of as many addresses as the store takes.
var fills = []struct {
	name       string
	addrs, uas int
}{{"3125x64", 3125, 64}, {"200000x1", maxBanned, 1}}

// Each address is banned a microsecond after the one before it, so no two bans end together.
func filled(addrs, uas int, now time.Time) *banStore {
	s := newBanStore()
	for i := range addrs {
		for u := range uas {
			s.ban("g", v4(i), strconv.Itoa(u), now.Add(24*time.Hour+time.Duration(i)*time.Microsecond), now)
		}
	}
	return s
}

// A store filled by someone else's bans still bans a new bot, and does not walk itself on a request that
// matches, neither from an address it has nor from a new one, each of which has it give up another: at the
// 3 to 50ms a walk of it took, these 40 000 would take two minutes at the least (boks#216, boks#218).
func TestFullBanStoreBansAndDoesNotWalk(t *testing.T) {
	now := time.Now()
	until := now.Add(24 * time.Hour)
	s := filled(maxBanned, 1, now)
	began := time.Now()
	for i := range 40_000 {
		a, ua := v4(i%maxBanned), "new "+strconv.Itoa(i)
		if i%2 == 1 {
			a = v4(maxBanned + i)
		}
		if s.banned("g", a, ua, now) {
			t.Fatalf("match %d is banned already", i)
		}
		s.ban("g", a, ua, until.Add(time.Hour+time.Duration(i)*time.Microsecond), now)
		if time.Since(began) > 10*time.Second {
			t.Fatalf("%d matches took %s", i+1, time.Since(began))
		}
	}
	if n := s.evicted.Load(); n != 20_000 || len(s.of) != maxBanned || len(s.order) != maxBanned {
		t.Errorf("%d given up, %d addresses, %d in the heap; want 20000 and %d of each", n, len(s.of), len(s.order), maxBanned)
	}
	bot := netip.MustParseAddr("203.0.113.1")
	s.ban("g", bot, stormUA, until.Add(time.Hour), now)
	if !s.banned("g", bot, stormUA, now) {
		t.Error("a new bot is not banned")
	}
}

// The ban made longest ago makes room in a full store — with one term for all, the nearest its end — a
// renewed one is not it, and bans that are over go before any live one.
func TestBanStoreGivesUpTheOldest(t *testing.T) {
	now := time.Now()
	s := newBanStore()
	s.max = 3
	ban := func(i int) { s.ban("g", v4(i), stormUA, now.Add(24*time.Hour), now) }
	for i := range 3 {
		ban(i)
		now = now.Add(time.Second)
	}
	ban(0)
	ban(3)
	for i, want := range []bool{true, false, true, true} {
		if s.banned("g", v4(i), stormUA, now) != want {
			t.Errorf("address %d: banned %v", i, !want)
		}
	}
	if n := s.evicted.Load(); n != 1 {
		t.Errorf("%d given up, want 1", n)
	}
	now = now.Add(48 * time.Hour)
	for i := 7; i < 10; i++ {
		ban(i)
	}
	if n := s.evicted.Load(); n != 1 {
		t.Errorf("a ban that was over counts as given up: %d", n)
	}
	if len(s.of) != 3 || len(s.order) != 3 {
		t.Errorf("%d addresses, %d in the heap, want 3", len(s.of), len(s.order))
	}
}

// With groups of different signature_ban a full store gives up no live ban while it has any that is over,
// in whatever order they came (boks#218).
func TestBanStoreOfDifferentTerms(t *testing.T) {
	const size = 100
	for _, long := range []int{0, size / 2, size - 1} {
		now := time.Now()
		s := newBanStore()
		s.max = size
		for i := range size {
			term := time.Minute
			if i == long {
				term = 168 * time.Hour
			}
			s.ban("g", v4(i), stormUA, now.Add(term), now)
		}
		now = now.Add(2 * time.Minute)
		for i := range size - 1 {
			s.ban("g", v4(size+i), stormUA, now.Add(time.Minute), now)
			if !s.banned("g", v4(long), stormUA, now) {
				t.Fatalf("the long ban, number %d, went with the new ban %d", long, i)
			}
		}
		if n := s.evicted.Load(); n != 0 {
			t.Errorf("the long ban number %d: %d live bans given up", long, n)
		}
	}
}

// A store full of long bans keeps a group's short ones: the ban made longest ago makes room, not the one
// nearest its end, which would be the short ban just made — each would lift the one before it (boks#221). At
// the short ones' end they make room again, and no long ban goes for them.
func TestFullBanStoreKeepsShortBans(t *testing.T) {
	const size, short = 1000, 100
	now := time.Now()
	s := newBanStore()
	s.max = size
	for i := range size {
		s.ban("long", v4(i), stormUA, now.Add(7*24*time.Hour), now)
		now = now.Add(time.Millisecond)
	}
	for i := range short {
		s.ban("short", v4(i), stormUA, now.Add(time.Minute), now)
	}
	held := func(group string, from, to int) (n int) {
		for i := from; i < to; i++ {
			if s.banned(group, v4(i), stormUA, now) {
				n++
			}
		}
		return n
	}
	if n := held("short", 0, short); n != short {
		t.Errorf("%d of %d short bans held", n, short)
	}
	if first, rest := held("long", 0, short), held("long", short, size); first != 0 || rest != size-short {
		t.Errorf("long bans held: %d of the %d oldest, %d of the %d others; want none and all", first, short, rest, size-short)
	}
	now = now.Add(time.Minute)
	for i := range short {
		s.ban("long", v4(size+i), stormUA, now.Add(7*24*time.Hour), now)
	}
	if n := s.evicted.Load(); n != short || held("long", short, size+short) != size {
		t.Errorf("%d bans given up, want the first %d alone: the short ones were over", n, short)
	}
	if len(s.of) != size || len(s.order) != size || s.made.Len() != size {
		t.Errorf("%d addresses, %d in the heap, %d in the list; want %d of each", len(s.of), len(s.order), s.made.Len(), size)
	}
}

// A signature_ban made shorter by a reload ends no ban made before it: the address closed whole for the
// new time still has the old bans of its User-Agents after it (boks#218).
func TestBanStoreShorterTermEndsNoBan(t *testing.T) {
	now := time.Now()
	s := newBanStore()
	a, end := v4(1), now.Add(24*time.Hour)
	for i := range maxAgents {
		s.ban("g", a, strconv.Itoa(i), end, now)
	}
	s.ban("g", a, "0", now.Add(time.Minute), now)
	if did := s.ban("g", a, "one more", now.Add(time.Minute), now); did != banAddress || !s.banned("g", a, chromeUA, now) {
		t.Fatalf("one agent more: %v", did)
	}
	now = now.Add(time.Minute)
	if s.banned("g", a, chromeUA, now) || s.banned("g", a, "one more", now) {
		t.Error("the address's ban outlives its time")
	}
	s.ban("g", v4(2), stormUA, now.Add(time.Minute), now)
	for i := range maxAgents {
		if ua := strconv.Itoa(i); !s.banned("g", a, ua, end.Add(-time.Second)) || s.banned("g", a, ua, end) {
			t.Errorf("agent %d is not banned until its own end", i)
		}
	}
}

// Every ban given up is told: the first at once, the rest of a burst a minute later by any request of the
// group, though no one is banned any more (boks#218).
func TestSignatureTellsEveryBanGivenUp(t *testing.T) {
	now := time.Now()
	h := signing(t, &now, scraperSig)
	h.bans.max = 3
	core, logs := observer.New(zap.ErrorLevel)
	h.logger = zap.New(core)
	told := func() (ns []int64) {
		for _, e := range logs.FilterMessageSnippet("too many addresses banned").All() {
			ns = append(ns, e.ContextMap()["evicted"].(int64))
		}
		return ns
	}
	for i := range 10 {
		r := browserClient(stormUA, v4(i).String()).request(h, "GET", "/api/x")
		r.Header.Set("Accept-Encoding", scraperAE)
		serve(t, h, r)
	}
	visit := func() { serve(t, h, browserClient(chromeUA, "203.0.113.9").request(h, "GET", "/api/x")) }
	visit()
	if ns := told(); !slices.Equal(ns, []int64{1}) {
		t.Errorf("within the minute: %v told, want 1", ns)
	}
	now = now.Add(banReportEvery)
	visit()
	visit()
	if ns := told(); !slices.Equal(ns, []int64{1, 6}) {
		t.Errorf("a minute later: %v told, want 1 and 6", ns)
	}
}

// An IPv6 address is banned by its /64: the bot has its ban at every address of it, a visitor there with
// another browser passes, as does the bot's User-Agent from another /64, and the /64 is one entry (boks#217).
func TestSignatureBanIPv6By64(t *testing.T) {
	now := time.Now()
	h := signing(t, &now, scraperSig)
	match := func(ua, ip string) {
		r := browserClient(ua, ip).request(h, "GET", "/api/x")
		r.Header.Set("Accept-Encoding", scraperAE)
		if w := serve(t, h, r); w.Code != 403 {
			t.Fatalf("the match of %s: %d", ip, w.Code)
		}
	}
	match(stormUA, "2001:db8:1:2::1")
	for _, c := range []struct {
		name, ua, ip string
		want         int
	}{
		{"the bot", stormUA, "2001:db8:1:2::1", 403},
		{"the bot at another address of its /64", stormUA, "2001:db8:1:2:aaaa:bbbb:cccc:dddd", 403},
		{"a visitor of the /64", safariUA, "2001:db8:1:2::7", 200},
		{"a visitor at the bot's address", safariUA, "2001:db8:1:2::1", 200},
		{"another /64", stormUA, "2001:db8:1:3::1", 200},
	} {
		r, extra := withLog(browserClient(c.ua, c.ip).request(h, "GET", "/api/x"))
		if w := serve(t, h, r); w.Code != c.want || (c.want == 403 && fields(extra)["gate_reason"] != "signature_ban") {
			t.Errorf("%s: %d %v, want %d", c.name, w.Code, fields(extra), c.want)
		}
	}
	for i := range maxAgents {
		match(chromeUA+" "+strconv.Itoa(i), "2001:db8:1:2::"+strconv.Itoa(i+10))
	}
	if w := serve(t, h, browserClient(safariUA, "2001:db8:1:2::7").request(h, "GET", "/api/x")); w.Code != 403 {
		t.Errorf("the /64 of too many User-Agents: %d", w.Code)
	}
	if len(h.bans.of) != 1 {
		t.Errorf("one /64 kept as %d entries", len(h.bans.of))
	}
}

// The journal names all a ban closes: an IPv6 address's /64, by which a neighbour's refusal is found, beside
// the address that matched; an IPv4 address is alone in its ban (boks#221).
func TestSignatureBanTellsTheWhole64(t *testing.T) {
	now := time.Now()
	h := signing(t, &now, scraperSig)
	core, logs := observer.New(zap.InfoLevel)
	h.logger = zap.New(core)
	for _, c := range []struct {
		ip  string
		net any
	}{{"2001:db8:1:2:aaaa::1", "2001:db8:1:2::/64"}, {"203.0.113.12", nil}} {
		for i := range maxAgents + 1 {
			r := browserClient(chromeUA+" "+strconv.Itoa(i), c.ip).request(h, "GET", "/api/x")
			r.Header.Set("Accept-Encoding", scraperAE)
			serve(t, h, r)
		}
		lines := logs.TakeAll()
		if len(lines) != maxAgents+1 {
			t.Fatalf("%s: %d lines, want %d", c.ip, len(lines), maxAgents+1)
		}
		for _, l := range lines {
			if f := l.ContextMap(); f["ip"] != c.ip || f["net"] != c.net {
				t.Errorf("%s: %s: ip %v, net %v, want net %v", c.ip, l.Message, f["ip"], f["net"], c.net)
			}
		}
	}
}

// maxAgents User-Agents of an address are banned one by one, one more bans it whole, and all of it ends
// with the time: User-Agents whose bans are over do not count.
func TestBanStoreClosesAnAddressPastItsAgents(t *testing.T) {
	now := time.Now()
	s := newBanStore()
	a, b := v4(1), v4(2)
	for i := range maxAgents {
		if did := s.ban("g", a, strconv.Itoa(i), now.Add(time.Hour), now); did != banClient {
			t.Fatalf("agent %d: %v", i, did)
		}
	}
	if did := s.ban("g", a, "0", now.Add(4*time.Hour), now); did != banKnown || s.banned("g", a, chromeUA, now) {
		t.Errorf("a known agent counted once more: %v", did)
	}
	later := now.Add(2 * time.Hour)
	if did := s.ban("g", a, "after", later.Add(time.Hour), later); did != banClient || s.banned("g", a, "1", later) || !s.banned("g", a, "0", later) {
		t.Errorf("agents whose bans are over count: %v", did)
	}
	for i := range maxAgents - 1 {
		s.ban("g", a, strconv.Itoa(i), later.Add(time.Hour), later)
	}
	if did := s.ban("g", a, "one more", later.Add(time.Hour), later); did != banAddress {
		t.Fatalf("one agent more: %v", did)
	}
	if !s.banned("g", a, chromeUA, later) || s.banned("g", b, chromeUA, later) || s.banned("other", a, chromeUA, later) {
		t.Error("the whole address, and it alone, in its group is banned")
	}
	if end := later.Add(time.Hour); s.banned("g", a, chromeUA, end) {
		t.Error("the address's ban outlives its time")
	}
}

// Through the gate: a neighbour passes while the bot goes through its names, and none does once it used
// too many; the journal has a line for each client and one for the address.
func TestSignatureBansTheAddressOfManyAgents(t *testing.T) {
	now := time.Now()
	h := signing(t, &now, scraperSig)
	core, logs := observer.New(zap.InfoLevel)
	h.logger = zap.New(core)
	const ip = "203.0.113.12"
	for i := range maxAgents + 1 {
		if w := serve(t, h, browserClient(safariUA, ip).request(h, "GET", "/api/x")); w.Code != 200 {
			t.Fatalf("a neighbour after %d names of the bot: %d", i, w.Code)
		}
		r := browserClient(chromeUA+" "+strconv.Itoa(i), ip).request(h, "GET", "/api/x")
		r.Header.Set("Accept-Encoding", scraperAE)
		if w := serve(t, h, r); w.Code != 403 {
			t.Fatalf("the bot's name %d: %d", i, w.Code)
		}
	}
	r, extra := withLog(browserClient(chromeUA+" fresh", ip).request(h, "GET", "/api/x"))
	if w := serve(t, h, r); w.Code != 403 || fields(extra)["gate_reason"] != "signature_ban" {
		t.Errorf("a fresh name with clean headers: %d %v, want 403 signature_ban", w.Code, fields(extra))
	}
	clients, addresses := logs.FilterMessageSnippet("client banned by signature").Len(), logs.FilterMessageSnippet("address banned by signature").Len()
	if clients != maxAgents || addresses != 1 {
		t.Errorf("%d lines of clients and %d of addresses, want %d and 1", clients, addresses, maxAgents)
	}
}

// BenchmarkSignedFullStore: the signatures' whole part of a visitor's request, the store full.
func BenchmarkSignedFullStore(b *testing.B) {
	now := time.Now()
	h := &Handler{Name: "g", Secrets: []string{secret}, Signatures: []Signature{scraperSig}, SignatureBan: caddyDay,
		bans: filled(maxBanned, 1, now), now: func() time.Time { return now }}
	if err := h.Signatures[0].compile(nil); err != nil {
		b.Fatal(err)
	}
	for _, ip := range []string{"203.0.113.1", "2001:db8:1:2::1"} {
		b.Run(ip, func(b *testing.B) {
			r := browserClient(chromeUA, ip).request(h, "GET", "/api/x")
			for b.Loop() {
				if _, refused := h.signed(r, "/api/x", ip); refused {
					b.Fatal("a visitor is refused")
				}
			}
		})
	}
}

// BenchmarkBanStore: a visitor's check, a match under a new User-Agent from an address the store has,
// and a match from a new address, in a store empty and full.
func BenchmarkBanStore(b *testing.B) {
	now := time.Now()
	until := func(i int) time.Time { return now.Add(25*time.Hour + time.Duration(i)*time.Microsecond) }
	visitor, visitor6 := netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("2001:db8:1:2::1")
	for _, f := range append(fills[:len(fills):len(fills)], struct {
		name       string
		addrs, uas int
	}{"empty", 0, 0}) {
		s := filled(f.addrs, f.uas, now)
		b.Run("visitor/"+f.name, func(b *testing.B) {
			for b.Loop() {
				s.banned("g", visitor, chromeUA, now)
			}
		})
		b.Run("visitor6/"+f.name, func(b *testing.B) {
			for b.Loop() {
				s.banned("g", visitor6, chromeUA, now)
			}
		})
		i := 0
		b.Run("new-agent/"+f.name, func(b *testing.B) {
			for b.Loop() {
				i++
				a, ua := v4(i%max(f.addrs, 1000)), chromeUA+strconv.Itoa(i)
				if !s.banned("g", a, ua, now) {
					s.ban("g", a, ua, until(i), now)
				}
			}
		})
		b.Run("new-address/"+f.name, func(b *testing.B) {
			for b.Loop() {
				i++
				a := netip.AddrFrom4([4]byte{11, byte(i >> 16), byte(i >> 8), byte(i)})
				if f.addrs == 0 {
					a = v4(i % 1000)
				}
				if !s.banned("g", a, stormUA, now) {
					s.ban("g", a, stormUA, until(i), now)
				}
			}
		})
	}
}
