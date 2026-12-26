package gate

// A partner's server reading the catalog by Bearer token, as glavdoroga's encar-bearer.ts lets it:
// GET and HEAD on the paths given, the token's SHA-256 among the group's digests. A Bearer that does
// not match is no exemption — the request goes to the token check like any other.

import (
	"net/http"

	"github.com/kopandante/boks/proxy/key"
)

// Bearer is the group's partner access: Digests are the hex SHA-256 of the tokens, never the tokens.
type Bearer = key.Read

// keyed says whether r is a partner's read the group's Bearer lets in.
func (h *Handler) keyed(r *http.Request) bool {
	return h.bearer != nil && h.bearer.Admits(r)
}
