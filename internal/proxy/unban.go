package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/kopandante/boks/internal/remote"
)

// unbanLevel is the ban level of the first boks-caddy image with the unban route (proxy/ban admin.go).
const unbanLevel = 13

// unbanPath is the route proxy/ban adds to Caddy's admin API; the module is a separate Go module, so
// the path is written twice and TestUnbanAsksTheRouteTheModuleServes reads it from there.
const unbanPath = "/boks/ban/unban"

// Unbanned is what an unban lifted: the ban a rate rule gave the address, the ban a trap gave it, each
// with the end it had. Neither is the answer for an address that had no ban.
type Unbanned struct {
	Addr      string    `json:"addr"`
	Rule      bool      `json:"rule"`
	RuleUntil time.Time `json:"rule_until,omitzero"`
	Trap      bool      `json:"trap"`
	TrapUntil time.Time `json:"trap_until,omitzero"`
}

// UnbanAddr is addr as one IP address alone — no range, no name, no zone — in the form the ban
// handler keys it: an IPv4 address mapped into IPv6 is the IPv4 address.
func UnbanAddr(addr string) (netip.Addr, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(addr))
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("%q is not one IP address: an unban takes one address, not a range or a name", addr)
	}
	return a.Unmap(), nil
}

// Unban lifts the ban of one address in the running proxy: a rate rule's and a trap's, which live in
// the proxy's memory (a restart clears them all). It asks the route the ban module adds to Caddy's
// admin API, from inside the container, as a reload does. A fingerprint's ban is its cluster's, of any
// address, and the policy's deny is the operator's: neither is touched. A proxy from an image before
// ban13 has no such route and is refused with what to do instead.
func Unban(ctx context.Context, r remote.Runner, a netip.Addr) (Unbanned, error) {
	state, kind, err := State(ctx, r)
	if err != nil {
		return Unbanned{}, err
	}
	if state == "" {
		return Unbanned{}, fmt.Errorf("there is no %s on this server: no address is banned", Container)
	}
	if kind != Kind {
		return Unbanned{}, NotCaddy()
	}
	if state == "paused" {
		return Unbanned{}, fmt.Errorf("%s is paused: its bans are still in its process; unpause it and unban again", Container)
	}
	if state != "running" {
		return Unbanned{}, fmt.Errorf("%s is %s: its bans went with its process, none is left to lift", Container, state)
	}
	image, err := Image(ctx, r)
	if err != nil {
		return Unbanned{}, err
	}
	ban, _, numbered := imageLevel(image)
	if numbered && ban < unbanLevel {
		return Unbanned{}, noUnbanRoute(fmt.Sprintf("the proxy runs %s, an image before ban%d: it has no unban route", image, unbanLevel))
	}
	// --noproxy '*': the request is the container's own loopback, whatever proxy its environment names.
	out, err := r.Run(ctx, "docker", "exec", Container, "curl", "-q", "-sS", "--noproxy", "*", "--max-time", "5",
		"--data-urlencode", "addr="+a.String(), "-w", `\n`+unbanMark+`%{http_code}`, adminURL+unbanPath)
	if err != nil {
		return Unbanned{}, fmt.Errorf("asking %s to unban %s: %w", Container, a, err)
	}
	body, status := out, ""
	if i := strings.LastIndex(out, unbanMark); i >= 0 {
		body, status = out[:i], strings.TrimSpace(out[i+len(unbanMark):])
	}
	switch code, _ := strconv.Atoi(status); {
	case code == 200:
	case code == 404 && !numbered:
		return Unbanned{}, noUnbanRoute(fmt.Sprintf("the proxy runs %s, an image boks does not number, without the unban route", image))
	case code == 404:
		return Unbanned{}, fmt.Errorf("the proxy runs %s, of ban%d, and still its admin API has no %s (404): the image is not the one its tag names", image, ban, unbanPath)
	default:
		return Unbanned{}, fmt.Errorf("%s refused to unban %s: %s %s", Container, a, status, strings.TrimSpace(body))
	}
	var u Unbanned
	if err := json.Unmarshal([]byte(body), &u); err != nil || !complete(body, u, a) {
		return Unbanned{}, fmt.Errorf("%s answered the unban of %s with %q, not the answer of the unban route", Container, a, strings.TrimSpace(body))
	}
	return u, nil
}

// complete is whether body is the route's whole answer for a: the address, both verdicts, and the end of
// each ban it says was lifted — an answer missing any of them is not the route's.
func complete(body string, u Unbanned, a netip.Addr) bool {
	var keys map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &keys) != nil {
		return false
	}
	_, rule := keys["rule"]
	_, trap := keys["trap"]
	return u.Addr == a.String() && rule && trap && (!u.Rule || !u.RuleUntil.IsZero()) && (!u.Trap || !u.TrapUntil.IsZero())
}

// unbanMark starts the line curl writes last, the answer's status.
const unbanMark = "boks-unban "

// noUnbanRoute is the refusal of a proxy without the route, with what to do instead.
func noUnbanRoute(why string) error {
	return fmt.Errorf("%s. Upgrade it (proxy_image of ban%d or later, `boks proxy upgrade`); until then, add the address's "+
		"range to exempt_ranges in a new revision of the server's policy and `boks server apply <server.yml>`: from that apply "+
		"on the address is neither counted nor banned (a deny_ranges entry of the policy still refuses it)", why, unbanLevel)
}
