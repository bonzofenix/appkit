package auth

import (
	"net/http"
	"strings"
)

// Gate rejects requests that carry no signed-in user. The zero Gate is
// booktracker's RequireAuth.
type Gate struct {
	// LoginPath is where a browser without a session is sent. Empty means
	// "/login". It is app-relative unless Base is set.
	LoginPath string
	// Base is prefixed to LoginPath. Leave it empty when ui.WithBase (or
	// another response rewriter) adds the prefix to Location headers.
	Base string
	// JSONPath reports the paths that answer JSON: a 401 there is a JSON body
	// and never a redirect. Nil means "/api/..." (booktracker, plants).
	JSONPath func(path string) bool
	// JSONBody is that 401's body. Empty means booktracker's
	// {"error":"authentication required","retryable":false,"status":401}.
	JSONBody string
	// NavigationOnly redirects only real navigations (Sec-Fetch-Mode navigate
	// or absent); a fetch() or service-worker GET gets a 401 instead, so it
	// never caches a sign-in page. gigs' player needs this.
	NavigationOnly bool
}

// DefaultJSONBody is booktracker's unauthenticated API body.
const DefaultJSONBody = `{"error":"authentication required","retryable":false,"status":401}`

// OKFalseJSONBody is the {"ok":false,...} body plants and gigs answer (and
// 3d-models), so a caller checks one field.
const OKFalseJSONBody = `{"ok":false,"error":"authentication required","status":401}`

// APIPath is the default JSONPath: everything under /api/.
func APIPath(p string) bool { return strings.HasPrefix(p, "/api/") }

// RequireAuth is the zero Gate: booktracker's behaviour.
func RequireAuth(next http.Handler) http.Handler { return Gate{}.Wrap(next) }

// Wrap gates next on a signed-in user.
//
// A browser GET without a session is sent to the login page. Anything else --
// a POST, or any request that offered an API token -- gets a 401, because a
// script handed a sign-in page would have to parse HTML to learn it had
// failed.
func (g Gate) Wrap(next http.Handler) http.Handler {
	login := g.LoginPath
	if login == "" {
		login = "/login"
	}
	login = g.Base + login
	isJSON := g.JSONPath
	if isJSON == nil {
		isJSON = APIPath
	}
	body := g.JSONBody
	if body == "" {
		body = DefaultJSONBody
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := UserFromContext(r.Context()); ok {
			next.ServeHTTP(w, r)
			return
		}
		browsing := r.Method == http.MethodGet || r.Method == http.MethodHead
		if g.NavigationOnly {
			mode := r.Header.Get("Sec-Fetch-Mode")
			browsing = browsing && (mode == "" || mode == "navigate")
		}
		jsonPath := isJSON(r.URL.Path)
		if browsing && !OfferedToken(r.Context()) && !jsonPath {
			http.Redirect(w, r, login, http.StatusFound)
			return
		}
		if jsonPath {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(body + "\n"))
			return
		}
		http.Error(w, "authentication required", http.StatusUnauthorized)
	})
}
