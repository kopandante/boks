package proxy

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/kopandante/boks/internal/remote"
)

// Body limits the body of a request to every app but Except's (boks#269). An app may hold a body in memory
// until it is whole — Next does with a proxy.ts, whatever its gate answered — so bodies left unfinished
// fill it. The proxy reads a body whole before the app sees the request, and answers 413 to one over MaxKB.
// The size alone would not do: a thousand unfinished bodies under it killed an app of 320 MB (boks#269).
type Body struct {
	MaxKB int `json:"max_kb"`
	// Except are the apps that take files or streams: their bodies go through as they come, of any size.
	Except []string `json:"except,omitempty"`
}

// A body has bodyIdle and then a second for each bodyMinRate bytes of it that came, Except's too: 256 KB
// are held for 46 s at most, while a file on a slow line has the time its size takes. Caddy's own default,
// a minute since the last byte, never ends a body that comes a byte at a time.
const (
	bodyIdle    = "30s"
	bodyMinRate = 16 << 10
)

// limit is the handlers of a route of app, the last its reverse_proxy, with the limit of its bodies.
func (b *Body) limit(app string, hs []handler) []handler {
	if b == nil || slices.Contains(b.Except, app) {
		return hs
	}
	size := int64(b.MaxKB) << 10
	hs[len(hs)-1].RequestBuffers = size
	return append([]handler{{Handler: "request_body", MaxSize: size}}, hs...)
}

func (b *Body) String() string {
	s := fmt.Sprintf("body: a request's up to %d KB, read whole before the app gets it", b.MaxKB)
	if len(b.Except) > 0 {
		s += "; not of " + strings.Join(b.Except, ", ")
	}
	return s
}

// CheckBody refuses, before anything changes, an exception for an app with no routes here: a typo would
// leave the app it means refusing its files.
func CheckBody(ctx context.Context, r remote.Runner, p Policy) error {
	if p.Body == nil || len(p.Body.Except) == 0 {
		return nil
	}
	fs, err := Fragments(ctx, r)
	if err != nil {
		return err
	}
	for _, app := range p.Body.Except {
		if len(Of(fs, app)) == 0 {
			return fmt.Errorf("body: except: %s has no routes on this server; nothing was changed", app)
		}
	}
	return nil
}
