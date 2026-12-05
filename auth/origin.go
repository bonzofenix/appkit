package auth

import "net/http"

// SameOrigin refuses state-changing browser requests sent from another
// origin.
//
// SameSite=Lax keeps the session cookie off cross-site POSTs, but a sibling
// *.bonzocorp.com app counts as the same site, so the request's own
// Sec-Fetch-Site and Origin headers are checked as well. Requests carrying an
// API token are scripts, not browsers, and are left to the token check.
type SameOrigin struct {
	// Origin is the site's own origin (RP_ORIGIN). "" turns the Origin
	// comparison off; Sec-Fetch-Site is still checked.
	Origin string
	// APIKey treats an X-Api-Key header like a bearer token (a script). Set
	// it together with TokenAuth.APIKey.
	APIKey bool
	// Refuse writes the 403. Nil means http.Error with msg, as booktracker
	// and plants answer; gigs answers JSON.
	Refuse func(w http.ResponseWriter, r *http.Request, msg string)
}

// Refusal messages SameOrigin passes to Refuse.
const (
	CrossSiteRefused   = "cross-site request refused"
	CrossOriginRefused = "cross-origin request refused"
)

// Wrap applies the check to next.
func (s SameOrigin) Wrap(next http.Handler) http.Handler {
	refuse := s.Refuse
	if refuse == nil {
		refuse = func(w http.ResponseWriter, _ *http.Request, msg string) {
			http.Error(w, msg, http.StatusForbidden)
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		if RequestToken(r, s.APIKey) == "" {
			if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
				refuse(w, r, CrossSiteRefused)
				return
			}
			if o := r.Header.Get("Origin"); o != "" && s.Origin != "" && o != s.Origin {
				refuse(w, r, CrossOriginRefused)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
