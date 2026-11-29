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

// What is not one IP address is refused before any server is reached: a range, no address, two.
func TestProxyUnbanRefusesARange(t *testing.T) {
	for args, want := range map[string]string{"unban 198.51.100.0/24": "not one IP address", "unban": "takes one IP address",
		"unban 198.51.100.7 198.51.100.8": "takes one IP address"} {
		err := proxyCmd(t.Context(), nil, strings.Fields(args), &strings.Builder{})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: want %q, got %v", args, want, err)
		}
	}
}

// One ban lifted is one line: the other ban is not said lifted.
func TestPrintUnbannedSaysOnlyWhatWasLifted(t *testing.T) {
	until := time.Date(2026, 11, 30, 13, 3, 0, 0, time.UTC)
	for u, want := range map[proxy.Unbanned]string{
		{Addr: "198.51.100.7", Rule: true, RuleUntil: until}: "rate rule's ban",
		{Addr: "198.51.100.7", Trap: true, TrapUntil: until}: "trap's ban",
	} {
		var b strings.Builder
		printUnbanned(&b, u)
		if strings.Count(b.String(), "lifted the ") != 1 || !strings.Contains(b.String(), "lifted the "+want) {
			t.Errorf("%+v: want only the %s said lifted: %s", u, want, b.String())
		}
	}
}
