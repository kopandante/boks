package gate

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

const picture = "/api/cn/images"

func withCookie(r *http.Request, tok string) *http.Request {
	r.AddCookie(&http.Cookie{Name: cookieName, Value: tok})
	return r
}

// A refusal over the token carries request-gate 2.4's mark with the token's nonce, the code, the body and the
// other headers as before: no Cache-Control among them, so a 401 or a 403 is kept by no cache.
func TestTokenRefusalMarked(t *testing.T) {
	now := time.Now()
	h := enforcing(t, &Handler{}, now)
	old := &Handler{Secrets: []string{secret}, now: func() time.Time { return now.Add(-tokenTTL - time.Second) }}
	other := &Handler{Secrets: []string{strings.Repeat("x", 32)}, now: h.now}
	expired, rotated, foreign, noIP := old.sign(fp, visitor), other.sign(fp, visitor), h.sign(fp, "198.51.100.9"), h.sign(fp, "")
	inHeader := request("GET", picture, visitor)
	inHeader.Header.Set(tokenHeader, expired)
	for _, c := range []struct {
		name   string
		r      *http.Request
		status int
		tok    string
	}{
		{"no token", request("GET", picture, visitor), 401, ""},
		{"expired", withCookie(request("GET", picture, visitor), expired), 401, expired},
		{"expired, in the header", inHeader, 401, expired},
		{"signed with another secret", withCookie(request("GET", picture, visitor), rotated), 401, rotated},
		{"no address", withCookie(request("GET", picture, visitor), noIP), 401, noIP},
		{"another address", withCookie(request("GET", picture, visitor), foreign), 403, foreign},
	} {
		w := serve(t, h, c.r)
		nonce := ""
		if c.tok != "" {
			if nonce = refusedNonce(c.tok); len(nonce) != 16 {
				t.Fatalf("%s: nonce %q", c.name, nonce)
			}
		}
		if got, want := w.Header().Values("Server-Timing"), `cars-token;desc="`+nonce+`"`; w.Code != c.status || len(got) != 1 || got[0] != want {
			t.Errorf("%s: %d %q, want %d %q", c.name, w.Code, got, c.status, want)
		}
		if len(w.Header()) != 2 {
			t.Errorf("%s: headers %v, want Content-Type and Server-Timing alone", c.name, w.Header())
		}
	}
}

// Of a token nobody verified only a nonce of the sites' own form goes into the header.
func TestTokenMarkOfForgedToken(t *testing.T) {
	h := enforcing(t, &Handler{}, time.Now())
	for _, payload := range []string{
		`{"iat":1,"nonce":"a\"; x"}`,
		`{"iat":1,"nonce":"\r\nSet-Cookie: a=b"}`,
		`{"iat":1,"nonce":"0123456789abcdef\n"}`,
		`{"iat":1,"nonce":"AAAAAAAAAAAAAAAA"}`,
		`{"iat":1,"nonce":"00000000000000000"}`,
		`{"iat":1,"nonce":1234567890123456}`,
		`{"iat":"1","nonce":"0123456789abcdef"}`,
		`{"nonce":"0123456789abcdef"}`,
		`{"iat":1,"Nonce":"0123456789abcdef"}`,
		`null`, `[]`, `x`, ``,
	} {
		r := withCookie(request("GET", picture, visitor), base64.RawURLEncoding.EncodeToString([]byte(payload))+".x")
		w := serve(t, h, r)
		if got := w.Header().Get("Server-Timing"); w.Code != 401 || got != `cars-token;desc=""` {
			t.Errorf("%q: %d %q", payload, w.Code, got)
		}
	}
}

// A token longer than any the sites write is not read for its nonce, on the refusal's path that nobody has to
// sign for; the longest the proxy issues is well within the bound.
func TestTokenMarkBound(t *testing.T) {
	h := enforcing(t, &Handler{}, time.Now())
	of := func(size int) string {
		enc := base64.RawURLEncoding.EncodeToString([]byte(`{"iat":1,"nonce":"0123456789abcdef"}`))
		return enc + "." + strings.Repeat("x", size-len(enc)-1)
	}
	for _, c := range []struct {
		size  int
		nonce string
	}{{maxMarked, "0123456789abcdef"}, {maxMarked + 1, ""}, {900 << 10, ""}} {
		w := serve(t, h, withCookie(request("GET", picture, visitor), of(c.size)))
		if got := w.Header().Get("Server-Timing"); w.Code != 401 || got != `cars-token;desc="`+c.nonce+`"` {
			t.Errorf("%d bytes: %d %q", c.size, w.Code, got)
		}
	}
	if n := len(h.sign(fp, "2001:0db8:85a3:0000:0000:8a2e:0370:7334")); n > 300 {
		t.Errorf("the longest token issued is %d bytes", n)
	}
	// Without a dot it is no token of the sites, and their own mark is empty too.
	whole, _, _ := strings.Cut(of(100), ".")
	if w := serve(t, h, withCookie(request("GET", picture, visitor), whole)); w.Header().Get("Server-Timing") != `cars-token;desc=""` {
		t.Errorf("no dot: %q", w.Header().Get("Server-Timing"))
	}
	// Refusing a long one costs no more than its signature did: its decoding alone took forty times its size.
	tok := base64.RawURLEncoding.EncodeToString([]byte(`{"iat":1,"nonce":"0123456789abcdef","a":[`+strings.Repeat("1,", 100<<10)+`1]}`)) + ".x"
	if n := testing.AllocsPerRun(5, func() { tokenMark(tok) }); n > 5 {
		t.Errorf("%v allocations for the mark of a %d-byte token", n, len(tok))
	}
}

// A refusal the token is not the reason of carries no mark: by it the browser would ask again for what will
// not pass.
func TestOtherRefusalsUnmarked(t *testing.T) {
	now := time.Now()
	h := enforcing(t, &Handler{Signatures: []Signature{{Name: "bot", Mode: "enforce", Headers: []HeaderPattern{{Name: "User-Agent", Pattern: "^bot"}}}},
		SignatureBan: caddy.Duration(time.Minute)}, now)
	h.bans = newBanStore()
	valid := h.sign(fp, visitor)
	with := func(method, target, tok string, hdr ...string) *http.Request {
		r := request(method, target, visitor)
		if tok != "" {
			withCookie(r, tok)
		}
		for i := 0; i < len(hdr); i += 2 {
			r.Header.Set(hdr[i], hdr[i+1])
		}
		return r
	}
	checked := enforcing(t, &Handler{Checks: &Checks{FP: "enforce"}}, now)
	fetchMeta := enforcing(t, &Handler{Checks: &Checks{FetchMeta: "enforce"}}, now)
	pageFirst := pageFirsting(t, &now, "enforce")
	failing := enforcing(t, &Handler{SiteGate: "off"}, now)
	failing.fault = func() { panic("test") }
	for _, c := range []struct {
		name   string
		h      *Handler
		r      *http.Request
		status int
	}{
		{"signature", h, with("GET", picture, "", "User-Agent", "bot"), 403},
		{"signature's ban", h, with("GET", picture, "", "User-Agent", "bot"), 403},
		{"another fingerprint", h, with("GET", picture, valid, fpHeader, strings.Repeat("b", 64)), 403},
		{"a write without the fingerprint", h, with("POST", picture, valid), 403},
		{"a write, the token without one", h, with("POST", picture, h.sign("", visitor), fpHeader, fp), 403},
		{"issue to another origin", h, with("POST", tokenPath, "", "Origin", "https://evil.example"), 403},
		{"issue without a body", h, with("POST", tokenPath, "", "Origin", "http://example.com"), 403},
		{"path", h, with("GET", "/api/%2Fcn", ""), 400},
		{"check fp", checked, with("GET", picture, valid), 403},
		{"check fetch_meta", fetchMeta, with("GET", picture, valid), 403},
		{"page_first", pageFirst, with("GET", picture, ""), 403},
		{"failure", failing, with("GET", picture, ""), 503},
	} {
		w := serve(t, c.h, c.r)
		if got := w.Header().Values("Server-Timing"); w.Code != c.status || len(got) != 0 {
			t.Errorf("%s: %d %s, Server-Timing %q; want %d and none", c.name, w.Code, w.Body, got, c.status)
		}
	}
}

// What the site answers goes to the visitor as it came: its mark kept, none added to its own refusal, in log and
// enforce alike.
func TestSiteMarkUntouched(t *testing.T) {
	for _, mode := range []string{"log", "enforce"} {
		for _, mark := range []string{"", `cars-token;desc="0123456789abcdef"`, "cache;dur=3"} {
			h := enforcing(t, &Handler{}, time.Now())
			h.Mode = mode
			app := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
				if mark != "" {
					w.Header().Set("Server-Timing", mark)
				}
				w.WriteHeader(http.StatusUnauthorized)
				return nil
			})
			reqs := []*http.Request{withCookie(request("GET", picture, visitor), h.sign(fp, visitor))}
			if mode == "log" { // refused by the verdict alone: the site answers
				reqs = append(reqs, request("GET", picture, visitor))
			}
			for _, r := range reqs {
				w := through(t, h, r, app)
				if got := strings.Join(w.Header().Values("Server-Timing"), "|"); w.Code != 401 || got != mark {
					t.Errorf("%s: %d %q, want 401 %q", mode, w.Code, got, mark)
				}
			}
		}
	}
}
