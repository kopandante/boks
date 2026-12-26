package proxy

import (
	"context"
	"fmt"
	"io"
	"strconv"

	"github.com/kopandante/boks/internal/remote"
)

// StandIn is the proxy that serves while the one under the proxy's name is replaced. It is there
// from before the server's firewall sends it anything until after it no longer does.
const StandIn = Container + ".standin"

// standIn starts a proxy from image beside the running one, on every network of its routes, and has the
// server's firewall send it the new connections to the ports the running one, of shape have, publishes.
//
// Docker cannot hand a published port over: ports are given to a container when it is created, two
// containers cannot publish one, and a container that stops gives its ports up last — leaving its
// networks one by one, it has them published anew on the next (libnetwork, Endpoint.sbLeave of 26.1) —
// 17 s for the 42 networks of hb-sites (boks#265). So the stand-in publishes none, and a rule ahead of
// docker's own takes the traffic to it. A connection already made keeps to the proxy it was made to:
// the kernel translates by the connection, not by the rule.
func standIn(ctx context.Context, r remote.Runner, image, abs string, fs []Fragment, have, s Shape) error {
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	// The new proxy joins the same networks later, and says so then.
	if err := startNew(ctx, r, io.Discard, StandIn, createArgs(StandIn, image, abs, s.HostsFile, nil), fs); err != nil {
		return fmt.Errorf("the new proxy failed beside the old one: %w", err)
	}
	ports := "80,443"
	if have.EgressPort != 0 {
		ports += "," + strconv.Itoa(have.EgressPort)
	}
	if _, err := r.Run(ctx, "sh", "-c", standInScript, standInCall, StandIn, ports); err != nil {
		return fmt.Errorf("sending the traffic to the new proxy: %w", err)
	}
	return nil
}

// Settle ends what a swap that was cut short left of its stand-in: the proxy under the proxy's name, once it
// answers, takes the traffic back, and the stand-in goes with its rules. With nothing left it does nothing.
//
// Every command that changes the proxy asks it, and none may report success past its error: while the rules
// are there the visitors are not the proxy's, whatever it is told. It asks for the container and for the rules, as
// either may be left without the other. A server where boks may not use iptables has no rules of its making.
func Settle(ctx context.Context, r remote.Runner, log io.Writer) error {
	left, err := r.Run(ctx, "sh", "-c", leftScript, leftCall, StandIn)
	if err != nil {
		return fmt.Errorf("asking the server for what a cut swap of the proxy left: %w", err)
	}
	if left == "" {
		return nil
	}
	if err := awaitAnswer(ctx, r, Container); err != nil {
		return fmt.Errorf("a swap of the proxy was cut short, and %s, not %s, has the traffic; `boks proxy boot` starts %s and gives it back: %w",
			StandIn, Container, Container, err)
	}
	fmt.Fprintf(log, "proxy: %s is left from a swap that was cut short; %s takes the traffic back\n", StandIn, Container)
	return standDown(ctx, r)
}

// standDown gives the traffic back to the proxy under the proxy's name and removes the stand-in; with
// nothing of it on the server it does nothing.
func standDown(ctx context.Context, r remote.Runner) error {
	if _, err := r.Run(ctx, "sh", "-c", standDownScript, standDownCall, StandIn, upgradeStopWait); err != nil {
		return fmt.Errorf("%s could not be taken down and may still serve; `boks proxy boot` takes it down: %w", StandIn, err)
	}
	return nil
}

// firewallCall, leftCall, standInCall and standDownCall are $0 of the scripts, which a test runner knows them by.
const (
	firewallCall  = "boks-firewall"
	leftCall      = "boks-left"
	standInCall   = "boks-stand-in"
	standDownCall = "boks-stand-down"
)

// asRoot is the start of the scripts. -w waits for docker's own hold of the tables.
const asRoot = `set -e
S=""; [ "$(id -u)" = 0 ] || S="sudo -n"
ipt() { $S iptables -w "$@"; }
`

// firewallScript fails where standInScript and standDownScript could not work.
const firewallScript = asRoot + `ipt -t nat -S PREROUTING >/dev/null
ipt -C FORWARD -j DOCKER-USER`

// leftScript names what there is of a stand-in: its container $1, its rules. Rules that cannot be read by one who
// may read them are an error, not none.
const leftScript = asRoot + `[ -z "$(docker ps -aq --filter "name=^$1\$")" ] || echo container
if $S sh -c "command -v iptables" >/dev/null 2>&1; then
	rules=$(ipt -t nat -S && ipt -S)
	case "$rules" in *BOKS-STANDIN*) echo rules ;; esac
fi`

// standInScript sends new connections to ports $2 of the server's own addresses to container $1: those
// from outside, from the server and from the other containers, each as docker's own rules would have.
// The address is the one the container answers from, on the network its default route leaves by: an
// answer by any other way would not match. The filter chain lets in what docker keeps apart, one
// network from another, right after DOCKER-USER: the server's own bans there hold for the stand-in as for the
// proxy, and what they return is let in here as docker lets it in to the proxy. A container's address is masqueraded by docker as on its way out anywhere. The
// jump from PREROUTING comes last, so nothing is sent before all of it is there.
const standInScript = asRoot + `a=$(docker exec "$1" ip -4 route get 192.0.2.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
[ -n "$a" ] || { echo "no address of $1" >&2; exit 1; }
ipt -N BOKS-STANDIN
ipt -A BOKS-STANDIN -d "$a" -m conntrack --ctstate DNAT -j ACCEPT
ipt -A BOKS-STANDIN -s "$a" -m conntrack --ctstate DNAT -j ACCEPT
n=$(ipt -nL FORWARD --line-numbers | awk '$2 == "DOCKER-USER" { print $1; exit }')
ipt -I FORWARD $((n + 1)) -j BOKS-STANDIN
ipt -t nat -N BOKS-STANDIN
ipt -t nat -A BOKS-STANDIN -p tcp -m multiport --dports "$2" -j DNAT --to-destination "$a"
ipt -t nat -I OUTPUT ! -d 127.0.0.0/8 -m addrtype --dst-type LOCAL -j BOKS-STANDIN
ipt -t nat -I PREROUTING -m addrtype --dst-type LOCAL -j BOKS-STANDIN`

// standDownScript undoes standInScript, however far that got, and removes container $1 after giving its
// requests $2 seconds. The container goes after the rules that send to it and before the filter's, which its last
// answers pass.
const standDownScript = firewallScript + `
if ipt -t nat -S BOKS-STANDIN >/dev/null 2>&1; then
	while ipt -t nat -D PREROUTING -m addrtype --dst-type LOCAL -j BOKS-STANDIN 2>/dev/null; do :; done
	while ipt -t nat -D OUTPUT ! -d 127.0.0.0/8 -m addrtype --dst-type LOCAL -j BOKS-STANDIN 2>/dev/null; do :; done
	ipt -t nat -F BOKS-STANDIN
	ipt -t nat -X BOKS-STANDIN
fi
if [ -n "$(docker ps -aq --filter "name=^$1\$")" ]; then
	docker stop -t "$2" "$1" >/dev/null
	docker rm -v "$1" >/dev/null
fi
if ipt -S BOKS-STANDIN >/dev/null 2>&1; then
	while ipt -D FORWARD -j BOKS-STANDIN 2>/dev/null; do :; done
	ipt -F BOKS-STANDIN
	ipt -X BOKS-STANDIN
fi`
