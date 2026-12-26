package main

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"
)

// `boks unlock --own` leaves the server's lock of a run outside any deploy alone; an argument unlock does
// not know is refused before any server is reached, not read as the wider unlock.
func TestUnlockOwnFromTheCommandLine(t *testing.T) {
	for _, c := range []struct {
		args    string
		holders string // whose admission lock may go; "" is a refusal
	}{
		{"unlock", "web.*|_guard.web.*|_proxy.*)"},
		{"unlock --own", "web.*|_guard.web.*)"},
		{"unlock --onw", ""},
		{"unlock --own web", ""},
	} {
		a := &recorder{server: server{}}
		fleet(t, map[string]*recorder{"a": a}, time.Now)
		cfg := parseConfig(t, "app: web\nimage: ghcr.io/x/web\nservers: [a]\n")
		err := dispatch(context.Background(), cfg, strings.Fields(c.args), io.Discard)
		if c.holders == "" {
			if err == nil || !strings.Contains(err.Error(), "--own") || len(a.calls) != 0 {
				t.Errorf("%s: want a refusal and no server reached, got %v %v", c.args, err, a.calls)
			}
			continue
		}
		if err != nil || !strings.Contains(strings.Join(a.calls, "\n"), " in "+c.holders+" rm -f /tmp/boks.admit.lock") {
			t.Errorf("%s: want the admission lock of %s alone: %v %v", c.args, c.holders, err, a.calls)
		}
	}
}
