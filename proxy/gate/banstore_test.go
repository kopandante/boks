package gate

import (
	"net/netip"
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

func filled(addrs, uas int, now time.Time) *banStore {
	s := newBanStore()
	for i := range addrs {
		for u := range uas {
			s.ban("g", v4(i), strconv.Itoa(u), now.Add(24*time.Hour), now)
		}
	}
	return s
}

// A store filled by someone else's bans still bans a new bot, and does not walk itself on a request that
// matches: at the 3 to 50ms a walk of it took, these 20 000 would take a minute at the least (boks#216).
func TestFullBanStoreBansAndDoesNotWalk(t *testing.T) {
	for _, f := range fills {
		t.Run(f.name, func(t *testing.T) {
			now := time.Now()
			s := filled(f.addrs, f.uas, now)
			began := time.Now()
			for i := range 20_000 {
				ua := "new " + strconv.Itoa(i)
				if a := v4(i % f.addrs); !s.banned("g", a, ua, now) {
					s.ban("g", a, ua, now.Add(24*time.Hour), now)
				}
				if time.Since(began) > 10*time.Second {
					t.Fatalf("%d matches took %s", i+1, time.Since(began))
				}
			}
			bot := netip.MustParseAddr("203.0.113.1")
			s.ban("g", bot, stormUA, now.Add(24*time.Hour), now)
			if !s.banned("g", bot, stormUA, now) {
				t.Error("a new bot is not banned")
			}
		})
	}
}

// The oldest ban makes room in a full store, a renewed one is not the oldest, bans that are over go before
// any live one, and what was given up is told once a minute.
func TestBanStoreGivesUpTheOldest(t *testing.T) {
	now := time.Now()
	s := newBanStore()
	s.max = 3
	day := func() time.Time { return now.Add(24 * time.Hour) }
	for i := range 3 {
		s.ban("g", v4(i), stormUA, day(), now)
	}
	s.ban("g", v4(0), stormUA, day(), now)
	if did, evicted := s.ban("g", v4(3), stormUA, day(), now); did != banClient || evicted != 1 {
		t.Errorf("the first over the bound: %v, %d evicted told", did, evicted)
	}
	for i, want := range []bool{true, false, true, true} {
		if s.banned("g", v4(i), stormUA, now) != want {
			t.Errorf("address %d: banned %v", i, !want)
		}
	}
	for i := 4; i < 6; i++ {
		if _, evicted := s.ban("g", v4(i), stormUA, day(), now); evicted != 0 {
			t.Error("told again within the minute")
		}
	}
	now = now.Add(banReportEvery)
	if _, evicted := s.ban("g", v4(6), stormUA, day(), now); evicted != 3 {
		t.Errorf("a minute later: %d evicted told, want 3", evicted)
	}
	now = now.Add(48 * time.Hour)
	for i := 7; i < 10; i++ {
		if _, evicted := s.ban("g", v4(i), stormUA, day(), now); evicted != 0 {
			t.Error("a ban that was over is told as given up")
		}
	}
	if len(s.of) != 3 || s.order.Len() != 3 {
		t.Errorf("%d addresses, %d linked, want 3", len(s.of), s.order.Len())
	}
}

// maxAgents User-Agents of an address are banned one by one, one more bans it whole, and all of it ends
// with the time: User-Agents whose bans are over do not count.
func TestBanStoreClosesAnAddressPastItsAgents(t *testing.T) {
	now := time.Now()
	s := newBanStore()
	a, b := v4(1), v4(2)
	for i := range maxAgents {
		if did, _ := s.ban("g", a, strconv.Itoa(i), now.Add(time.Hour), now); did != banClient {
			t.Fatalf("agent %d: %v", i, did)
		}
	}
	if did, _ := s.ban("g", a, "0", now.Add(4*time.Hour), now); did != banKnown || s.banned("g", a, chromeUA, now) {
		t.Errorf("a known agent counted once more: %v", did)
	}
	later := now.Add(2 * time.Hour)
	if did, _ := s.ban("g", a, "after", later.Add(time.Hour), later); did != banClient || s.banned("g", a, "1", later) || !s.banned("g", a, "0", later) {
		t.Errorf("agents whose bans are over count: %v", did)
	}
	for i := range maxAgents - 1 {
		s.ban("g", a, strconv.Itoa(i), later.Add(time.Hour), later)
	}
	if did, _ := s.ban("g", a, "one more", later.Add(time.Hour), later); did != banAddress {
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

// BenchmarkBanStore: a visitor's check, a match under a new User-Agent from an address the store has,
// and a match from a new address, in a store empty and full.
func BenchmarkBanStore(b *testing.B) {
	now := time.Now()
	until := now.Add(24 * time.Hour)
	visitor := netip.MustParseAddr("203.0.113.1")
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
		i := 0
		b.Run("new-agent/"+f.name, func(b *testing.B) {
			for b.Loop() {
				i++
				a, ua := v4(i%max(f.addrs, 1000)), chromeUA+strconv.Itoa(i)
				if !s.banned("g", a, ua, now) {
					s.ban("g", a, ua, until, now)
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
					s.ban("g", a, stormUA, until, now)
				}
			}
		})
	}
}
