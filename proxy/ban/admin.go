package ban

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"time"

	"github.com/caddyserver/caddy/v2"
	"go.uber.org/zap"
)

func init() { caddy.RegisterModule(adminAPI{}) }

// adminAPI is the ban's route in Caddy's admin API, which Caddy loads with every admin.api module: it
// listens where the admin endpoint does — 127.0.0.1:2019 inside the proxy's container — and nowhere
// else. `boks proxy unban` reaches it as it reaches the endpoint to wait for a start: through docker exec.
type adminAPI struct{}

func (adminAPI) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "admin.api.boks_ban", New: func() caddy.Module { return new(adminAPI) }}
}

// unbanPath is the route that lifts the bans of one address: POST with the form field addr.
const unbanPath = "/boks/ban/unban"

func (adminAPI) Routes() []caddy.AdminRoute {
	return []caddy.AdminRoute{{Pattern: unbanPath, Handler: caddy.AdminHandlerFunc(unbanHandler)}}
}

// unbanLog is where an unban is said: the ban handler's own logger name, so the lift sits with the bans
// in the proxy's journal. A test watches it.
var unbanLog = func() *zap.Logger { return caddy.Log().Named("http.handlers.boks_ban") }

// unbanned is the answer of unbanPath: the address and what was lifted, each ban with the end it had.
type unbanned struct {
	Addr      string    `json:"addr"`
	Rule      bool      `json:"rule"`
	RuleUntil time.Time `json:"rule_until,omitzero"`
	Trap      bool      `json:"trap"`
	TrapUntil time.Time `json:"trap_until,omitzero"`
}

// unbanHandler lifts the bans of one IP address — not a range, not a name — from the store every ban
// handler of the process shares. An address with no ban is answered with nothing lifted, not an error.
// It leaves what is not an address's ban: a fingerprint's, which is its cluster's, and a deny of the
// policy. The journal gets a warning of each lift, as it has one of each ban.
func unbanHandler(w http.ResponseWriter, r *http.Request) error {
	if r.Method != http.MethodPost {
		return caddy.APIError{HTTPStatus: http.StatusMethodNotAllowed, Err: fmt.Errorf("method %s not allowed", r.Method)}
	}
	if err := r.ParseForm(); err != nil {
		return caddy.APIError{HTTPStatus: http.StatusBadRequest, Err: err}
	}
	if len(r.PostForm["addr"]) > 1 {
		return caddy.APIError{HTTPStatus: http.StatusBadRequest, Err: fmt.Errorf("an unban takes one address, not %d", len(r.PostForm["addr"]))}
	}
	a, err := parseUnbanAddr(r.PostForm.Get("addr"))
	if err != nil {
		return caddy.APIError{HTTPStatus: http.StatusBadRequest, Err: err}
	}
	l := shared.unban(a)
	if l.rule || l.trap {
		fields := []zap.Field{zap.String("ip", a.String()), zap.Bool("rule", l.rule), zap.Bool("trap", l.trap)}
		if l.rule {
			fields = append(fields, zap.Time("rule_until", l.ruleUntil))
		}
		if l.trap {
			fields = append(fields, zap.Time("trap_until", l.trapUntil))
		}
		unbanLog().Warn("address unbanned", fields...)
	}
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(unbanned{Addr: a.String(), Rule: l.rule, RuleUntil: l.ruleUntil, Trap: l.trap, TrapUntil: l.trapUntil})
}

// parseUnbanAddr is the one IP address an unban takes, as the ban handler keys it: no zone, an IPv4
// address mapped into IPv6 as IPv4. A range, a name or nothing is refused.
func parseUnbanAddr(s string) (netip.Addr, error) {
	if s == "" {
		return netip.Addr{}, fmt.Errorf("no address given")
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%q is not one IP address (a range or a name is not taken): %w", s, err)
	}
	if a.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("%q has a zone; give the address alone", s)
	}
	return a.Unmap(), nil
}

var _ caddy.AdminRouter = adminAPI{}
