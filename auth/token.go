package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"
)

// API tokens, as in tangotracker and booktracker: 32 random bytes shown to the
// owner once, stored only as their sha256, revoked by timestamp.

// ErrNoSuchToken is what a TokenStore returns for a token that is unknown,
// revoked or somebody else's -- deliberately one error. TokenMiddleware does
// not log it: a bad token is the caller's problem, not the server's.
var ErrNoSuchToken = errors.New("no such token")

// ErrBadTokenLabel is returned for a label that is empty once trimmed.
var ErrBadTokenLabel = errors.New("bad token label")

// TokenLabelMax is the longest label kept, in runes.
const TokenLabelMax = 80

// APIToken is one credential as the /tokens page shows it. Neither the
// plaintext nor the hash is here.
type APIToken struct {
	ID        int64
	Label     string
	CreatedAt time.Time
	LastUsed  time.Time // zero when never used
	RevokedAt time.Time // zero while live
}

func (t APIToken) Live() bool { return t.RevokedAt.IsZero() }
func (t APIToken) Used() bool { return !t.LastUsed.IsZero() }

// NormaliseTokenLabel trims a label and cuts it to a length a table cell can
// hold.
func NormaliseTokenLabel(raw string) string {
	label := strings.TrimSpace(raw)
	if r := []rune(label); len(r) > TokenLabelMax {
		label = strings.TrimSpace(string(r[:TokenLabelMax]))
	}
	return label
}

// HashToken renders a token as stored and looked up: sha256, lower-case hex.
// No salt or KDF: the token is 32 random bytes, so there is nothing to guess,
// and a plain hash keeps the lookup one indexed seek.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// NewToken returns a fresh token: 32 random bytes, base64url.
func NewToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("read random: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// ValidTokenHash reports whether s is a sha256 in hex, as HashToken writes it
// (either case).
func ValidTokenHash(s string) bool {
	return len(s) == 64 && strings.Trim(strings.ToLower(s), "0123456789abcdef") == ""
}

// TokenLookup resolves a token hash to its owner. It returns an error
// wrapping ErrNoSuchToken for an unknown or revoked token.
type TokenLookup interface {
	UserByAPIToken(ctx context.Context, hash string) (User, error)
}

// TokenStore is what the /tokens pages need on top of the lookup.
type TokenStore interface {
	TokenLookup
	// CreateAPIToken mints a token for userID and returns the plaintext,
	// parking it for one TakeTokenReveal. ErrBadTokenLabel for an empty label.
	CreateAPIToken(ctx context.Context, userID int64, label string) (string, error)
	// APITokensFor lists a user's tokens, newest first, revoked ones included.
	APITokensFor(ctx context.Context, userID int64) ([]APIToken, error)
	// TakeTokenReveal returns the newest freshly minted plaintext ("" if
	// none) and forgets every one the user holds.
	TakeTokenReveal(ctx context.Context, userID int64) (string, error)
	// RevokeAPIToken stops a token authenticating. ErrNoSuchToken when it is
	// not the user's, or is already revoked.
	RevokeAPIToken(ctx context.Context, userID, id int64) error
}

// AuthedByToken reports whether the request's user arrived by API token.
func AuthedByToken(ctx context.Context) bool {
	v, _ := ctx.Value(byTokenKey).(bool)
	return v
}

// OfferedToken reports whether the request carried an API token at all.
func OfferedToken(ctx context.Context) bool {
	v, _ := ctx.Value(tokenOfferedKey).(bool)
	return v
}

// BearerToken returns the token from an Authorization header, or "".
func BearerToken(r *http.Request) string {
	scheme, rest, found := strings.Cut(r.Header.Get("Authorization"), " ")
	if !found || !strings.EqualFold(scheme, "bearer") {
		return ""
	}
	return strings.TrimSpace(rest)
}

// APIKeyHeader is the header 3d-models' scripts send their token in.
const APIKeyHeader = "X-Api-Key"

// RequestToken returns the request's API token: the bearer token, or, when
// apiKey is true and there is none, the X-Api-Key header.
func RequestToken(r *http.Request, apiKey bool) string {
	if t := BearerToken(r); t != "" || !apiKey {
		return t
	}
	return strings.TrimSpace(r.Header.Get(APIKeyHeader))
}

// TokenAuth loads the user behind an API token into the request context.
type TokenAuth struct {
	Lookup TokenLookup
	// APIKey also accepts the token in an X-Api-Key header. Off in
	// booktracker, plants and gigs, which read only Authorization: Bearer.
	APIKey bool
}

// TokenMiddleware is TokenAuth{Lookup: lookup}.Middleware: bearer tokens only.
func TokenMiddleware(lookup TokenLookup) func(http.Handler) http.Handler {
	return TokenAuth{Lookup: lookup}.Middleware
}

// Middleware never rejects; it records that a token was offered so a Gate
// answers 401 rather than redirecting. An unknown token goes unlogged, while
// any other lookup failure is a database problem and is logged.
//
// A cookie user already in context wins over a header, so a stray token
// cannot change who a signed-in browser acts as.
func (t TokenAuth) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := RequestToken(r, t.APIKey)
		if token == "" {
			next.ServeHTTP(w, r)
			return
		}
		ctx := context.WithValue(r.Context(), tokenOfferedKey, true)
		if _, ok := UserFromContext(ctx); ok {
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		u, err := t.Lookup.UserByAPIToken(ctx, HashToken(token))
		if err != nil {
			if !errors.Is(err, ErrNoSuchToken) {
				log.Printf("token auth: lookup: %v", err)
			}
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		ctx = WithUser(ctx, u)
		ctx = context.WithValue(ctx, byTokenKey, true)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// TokenMux registers handlers that refuse API tokens unless registered with
// HandleToken. Default-deny at registration, as in tangotracker: a route
// added later is closed to tokens because of how it was registered, not
// because someone remembered to close it.
type TokenMux struct {
	mux    *http.ServeMux
	tokens []string
}

// NewTokenMux returns a mux whose routes refuse tokens by default.
func NewTokenMux() *TokenMux { return &TokenMux{mux: http.NewServeMux()} }

// Handle registers a browser-only handler.
func (m *TokenMux) Handle(pattern string, h http.Handler) {
	m.mux.Handle(pattern, denyToken(h))
}

// HandleFunc registers a browser-only handler function.
func (m *TokenMux) HandleFunc(pattern string, h http.HandlerFunc) { m.Handle(pattern, h) }

// HandleToken registers a route that accepts an API token as well as a
// session cookie.
func (m *TokenMux) HandleToken(pattern string, h http.HandlerFunc) {
	m.tokens = append(m.tokens, pattern)
	m.mux.Handle(pattern, h)
}

// TokenPatterns lists the patterns opened to tokens, in registration order,
// for a docs contract test to compare with what the API documents.
func (m *TokenMux) TokenPatterns() []string { return append([]string(nil), m.tokens...) }

func (m *TokenMux) ServeHTTP(w http.ResponseWriter, r *http.Request) { m.mux.ServeHTTP(w, r) }

// denyToken refuses a request whose user arrived by API token. 401 rather
// than 403 so a script sees one failure for "bad token" and "wrong route".
func denyToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if AuthedByToken(r.Context()) {
			http.Error(w, "this route does not accept API tokens", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
