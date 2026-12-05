// Package googletest is a fake Google OIDC provider for tests: the consent
// screen (Consent plays the user), the token endpoint (code, client
// credentials, redirect URI and PKCE checked; an ID token carrying the
// nonce) and userinfo. ID tokens are not signed: the client reads them off
// the token endpoint over TLS and checks claims only.
package googletest

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/bonzofenix/appkit/auth/google"
)

// Account is who signs in at the consent screen.
type Account struct {
	Sub     string
	Email   string
	Name    string
	Picture string
	// EmailVerified is sent as is: true, false, "true" or "false" (Google
	// uses both shapes), or nil to leave it out.
	EmailVerified any
}

// Server is the fake provider.
type Server struct {
	URL                    string
	ClientID, ClientSecret string
	// Account signs in on the next Consent.
	Account Account

	// Failure knobs, read when a request arrives.
	TokenStatus    int  // non-zero: the token endpoint answers this, with a JSON error
	UserInfoStatus int  // non-zero: userinfo answers this
	NoAccessToken  bool // the token response carries no access_token
	NoIDToken      bool // ... no id_token
	// IDToken edits the ID token's claims before it is encoded.
	IDToken func(claims map[string]any)

	mu       sync.Mutex
	codes    map[string]grant
	tokens   map[string]Account
	requests []string
}

type grant struct {
	redirectURI, challenge, method, nonce string
	account                               Account
}

// New starts a fake provider with a client "client-id"/"client-secret" and a
// verified account alan@example.com.
func New(t testing.TB) *Server {
	t.Helper()
	s := &Server{ClientID: "client-id", ClientSecret: "client-secret",
		Account: Account{Sub: "1001", Email: "alan@example.com", Name: "Alan", Picture: "https://example.com/a.png", EmailVerified: true},
		codes:   map[string]grant{}, tokens: map[string]Account{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", s.token)
	mux.HandleFunc("GET /userinfo", s.userinfo)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	s.URL = srv.URL
	return s
}

// Endpoints points a google.Config at the fake.
func (s *Server) Endpoints() google.Endpoints {
	return google.Endpoints{AuthURL: s.URL + "/auth", TokenURL: s.URL + "/token", UserInfoURL: s.URL + "/userinfo",
		Issuers: []string{"https://accounts.google.com"}}
}

// Requests lists "METHOD /path" for every request the endpoints served.
func (s *Server) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.requests...)
}

func random() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Consent plays the user approving the consent screen at authURL (a
// Location from the app's start route): it checks the request and returns
// the callback URL Google would redirect the browser to, with a fresh code
// and the state.
func (s *Server) Consent(authURL string) (string, error) {
	u, err := url.Parse(authURL)
	if err != nil {
		return "", err
	}
	if u.Scheme+"://"+u.Host+u.Path != s.URL+"/auth" {
		return "", fmt.Errorf("googletest: not the fake's consent screen: %s", authURL)
	}
	q := u.Query()
	switch {
	case q.Get("client_id") != s.ClientID:
		return "", errors.New("googletest: unknown client_id")
	case q.Get("response_type") != "code":
		return "", errors.New("googletest: response_type is not code")
	case q.Get("redirect_uri") == "":
		return "", errors.New("googletest: no redirect_uri")
	case q.Get("code_challenge") != "" && q.Get("code_challenge_method") != "S256":
		return "", errors.New("googletest: code_challenge_method is not S256")
	}
	code := random()
	s.mu.Lock()
	s.codes[code] = grant{redirectURI: q.Get("redirect_uri"), challenge: q.Get("code_challenge"),
		method: q.Get("code_challenge_method"), nonce: q.Get("nonce"), account: s.Account}
	s.mu.Unlock()
	cb, err := url.Parse(q.Get("redirect_uri"))
	if err != nil {
		return "", err
	}
	cq := cb.Query()
	cq.Set("code", code)
	cq.Set("state", q.Get("state"))
	cb.RawQuery = cq.Encode()
	return cb.String(), nil
}

func oauthError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": "Bad Request"})
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = append(s.requests, r.Method+" "+r.URL.Path)
	if s.TokenStatus != 0 {
		oauthError(w, s.TokenStatus, "injected_failure")
		return
	}
	if err := r.ParseForm(); err != nil {
		oauthError(w, 400, "invalid_request")
		return
	}
	f := r.PostForm
	if f.Get("grant_type") != "authorization_code" {
		oauthError(w, 400, "unsupported_grant_type")
		return
	}
	if f.Get("client_id") != s.ClientID || f.Get("client_secret") != s.ClientSecret {
		oauthError(w, 401, "invalid_client")
		return
	}
	g, ok := s.codes[f.Get("code")]
	delete(s.codes, f.Get("code")) // single use
	if !ok || g.redirectURI != f.Get("redirect_uri") {
		oauthError(w, 400, "invalid_grant")
		return
	}
	if g.challenge != "" {
		sum := sha256.Sum256([]byte(f.Get("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
			oauthError(w, 400, "invalid_grant")
			return
		}
	}
	access := random()
	s.tokens[access] = g.account
	res := map[string]any{"token_type": "Bearer", "expires_in": 3599, "scope": "openid email profile"}
	if !s.NoAccessToken {
		res["access_token"] = access
	}
	if !s.NoIDToken {
		claims := map[string]any{"iss": "https://accounts.google.com", "aud": s.ClientID, "azp": s.ClientID,
			"sub": g.account.Sub, "email": g.account.Email, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}
		if g.nonce != "" {
			claims["nonce"] = g.nonce
		}
		if s.IDToken != nil {
			s.IDToken(claims)
		}
		res["id_token"] = jwt(claims)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}

func jwt(claims map[string]any) string {
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	return enc(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "fake"}) + "." + enc(claims) + ".c2ln"
}

func (s *Server) userinfo(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = append(s.requests, r.Method+" "+r.URL.Path)
	if s.UserInfoStatus != 0 {
		oauthError(w, s.UserInfoStatus, "injected_failure")
		return
	}
	const prefix = "Bearer "
	h := r.Header.Get("Authorization")
	if len(h) <= len(prefix) || h[:len(prefix)] != prefix {
		oauthError(w, 401, "invalid_token")
		return
	}
	a, ok := s.tokens[h[len(prefix):]]
	if !ok {
		oauthError(w, 401, "invalid_token")
		return
	}
	res := map[string]any{"sub": a.Sub, "email": a.Email, "name": a.Name, "picture": a.Picture}
	if a.EmailVerified != nil {
		res["email_verified"] = a.EmailVerified
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}
