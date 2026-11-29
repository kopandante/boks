package main

import (
	"strings"
	"testing"
	"time"

	"github.com/kopandante/boks/internal/proxy"
)

// The answer names what was lifted, with its end, and what an unban does not touch; an address with no
// ban is answered as such.
func TestPrintUnbanned(t *testing.T) {
	until := time.Date(2026, 11, 30, 13, 3, 0, 0, time.UTC)
	var b strings.Builder
	printUnbanned(&b, proxy.Unbanned{Addr: "198.51.100.7", Rule: true, RuleUntil: until, Trap: true, TrapUntil: until})
	for _, s := range []string{"rate rule's ban (until 2026-11-30T13:03:00Z)", "trap's ban (until 2026-11-30T13:03:00Z)", "fingerprint's ban and the policy's deny_ranges are not lifted"} {
		if !strings.Contains(b.String(), s) {
			t.Errorf("want %q in %s", s, b.String())
		}
	}
	b.Reset()
	printUnbanned(&b, proxy.Unbanned{Addr: "198.51.100.7"})
	if !strings.Contains(b.String(), "198.51.100.7: no ban in force") || strings.Contains(b.String(), "lifted the") || !strings.Contains(b.String(), "deny_ranges are not lifted") {
		t.Errorf("want no ban said: %s", b.String())
	}
}

// An address that is not one IP address is refused before any server is reached.
func TestProxyUnbanRefusesARange(t *testing.T) {
	err := proxyCmd(t.Context(), nil, []string{"unban", "198.51.100.0/24"}, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "not one IP address") {
		t.Errorf("want a refusal, got %v", err)
	}
}
