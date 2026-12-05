// Package google is Google (OIDC) sign-in for the apps that use it instead
// of passkeys: gymtracker, tangotracker, phototracker and videotracker. Each
// carried its own drifted copy of the same design; this is one copy that all
// four can switch to without signing anyone out.
//
// Sessions are the apps' stateless cookie: the user's id, email and name
// (and tangotracker's partner id) as JSON, signed with HMAC-SHA256 under
// SESSION_SECRET. Signed, NOT encrypted: anyone holding the cookie can read
// the email inside it, so nothing secret goes in it. The format is the apps'
// byte for byte (HMACCodec), so cookies they issued keep working; a Codec
// can replace it.
//
// The sign-in itself is the authorization-code flow against Google's token
// and userinfo endpoints, spoken with net/http rather than an OAuth SDK, with
// the apps' single-use state cookie plus PKCE (S256) and an OIDC nonce
// checked in the ID token. Who may sign in is Allow: anyone (gymtracker),
// listed addresses or domains (phototracker, videotracker's admin), and a
// roster lookup that scopes a partner to their own rows (tangotracker).
//
// This package is separate from auth (passkeys): the two use different
// cookie signatures and user shapes, and no app uses both.
package google

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// MinSecretLen is the shortest session secret NewSessions accepts unless
// SessionConfig.AllowShortSecret is set: 32 bytes, the width of the SHA-256
// it keys.
const MinSecretLen = 32

// DefaultSessionTTL is the session lifetime of all four apps.
const DefaultSessionTTL = 30 * 24 * time.Hour

// User is the signed-in user, carried in the session cookie and the request
// context. Its JSON is every app's: gymtracker and phototracker write id,
// email and name; tangotracker adds pid for a partner; videotracker has no
// id (omitted when zero, so its cookies stay byte-identical too).
type User struct {
	ID    int64  `json:"id,omitempty"`
	Email string `json:"email"`
	Name  string `json:"name"`
	// PartnerID scopes the user to one row of a partner roster
	// (tangotracker). Zero for everyone else. It travels in the signed
	// cookie, so a partner cannot widen their own scope.
	PartnerID int64 `json:"pid,omitempty"`
}

// IsPartner reports whether the user is scoped to one partner's rows.
func (u User) IsPartner() bool { return u.PartnerID != 0 }

// IsAdmin is tangotracker's rule: a signed-in user (non-zero id) who is not
// scoped to a partner.
func (u User) IsAdmin() bool { return u.ID != 0 && u.PartnerID == 0 }

// Codec turns a user and an expiry into a cookie value and back. Decode
// must verify whatever Encode protects; Sessions checks the expiry.
type Codec interface {
	Encode(u User, expires time.Time) (string, error)
	Decode(value string) (User, time.Time, error)
}

// HMACCodec is the four apps' cookie:
//
//	base64url(payload) "." base64url(HMAC-SHA256(secret, payload))
//
// with payload the JSON {"u": user, "exp": unix seconds}, base64url without
// padding. Unlike appkit/auth's passkey cookie, no purpose is folded into
// the MAC: that is what keeps the apps' existing cookies valid.
type HMACCodec struct {
	Secret []byte
}

type session struct {
	User      User  `json:"u"`
	ExpiresAt int64 `json:"exp"`
}

func (c HMACCodec) sign(payload []byte) string {
	mac := hmac.New(sha256.New, c.Secret)
	mac.Write(payload)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// Encode signs u with expires.
func (c HMACCodec) Encode(u User, expires time.Time) (string, error) {
	payload, err := json.Marshal(session{User: u, ExpiresAt: expires.Unix()})
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(payload) + "." + c.sign(payload), nil
}

// Decode verifies the signature (in constant time) and returns the user and
// the expiry the cookie carries. It does not check the expiry.
func (c HMACCodec) Decode(value string) (User, time.Time, error) {
	dot := strings.LastIndexByte(value, '.')
	if dot < 0 {
		return User{}, time.Time{}, errors.New("malformed session")
	}
	payload, err := base64.RawURLEncoding.DecodeString(value[:dot])
	if err != nil {
		return User{}, time.Time{}, errors.New("bad payload encoding")
	}
	if !hmac.Equal([]byte(c.sign(payload)), []byte(value[dot+1:])) {
		return User{}, time.Time{}, errors.New("bad signature")
	}
	var s session
	if err := json.Unmarshal(payload, &s); err != nil {
		return User{}, time.Time{}, errors.New("bad payload")
	}
	return s.User, time.Unix(s.ExpiresAt, 0), nil
}

// SessionConfig configures Sessions.
type SessionConfig struct {
	// Cookie is the session cookie's name: gt_session, tt_session,
	// pt_session, vt_session. Keep the app's or its browsers are signed out.
	Cookie string
	// Secret signs the cookies (SESSION_SECRET), and keys the PKCE verifier
	// and nonce the sign-in derives from its state.
	Secret string
	// Secure marks cookies Secure; false only for local http (the apps use
	// strings.HasPrefix(PUBLIC_URL, "https://")).
	Secure bool
	// TTL is the session lifetime; zero means DefaultSessionTTL.
	TTL time.Duration
	// Path is the cookies' path; empty means "/".
	Path string
	// Codec replaces HMACCodec{Secret}.
	Codec Codec
	// AllowShortSecret accepts a non-empty secret under MinSecretLen.
	// gymtracker only checks that SESSION_SECRET is set; the other three
	// refuse to start under 32 characters. Check the box's value and leave
	// this off if it is long enough.
	AllowShortSecret bool
}

// Sessions signs and verifies the session cookie.
type Sessions struct {
	codec  Codec
	secret []byte
	secure bool
	ttl    time.Duration
	cookie string
	path   string
}

// NewSessions builds Sessions. It refuses an empty cookie name, an empty or
// (unless AllowShortSecret) short secret, and a negative TTL.
func NewSessions(c SessionConfig) (*Sessions, error) {
	if c.Cookie == "" {
		return nil, errors.New("google: session cookie name is empty")
	}
	if c.Secret == "" || (len(c.Secret) < MinSecretLen && !c.AllowShortSecret) {
		return nil, fmt.Errorf("SESSION_SECRET must be at least %d characters (got %d); "+
			"generate one with: openssl rand -base64 48", MinSecretLen, len(c.Secret))
	}
	if c.TTL < 0 {
		return nil, errors.New("google: negative session TTL")
	}
	if c.TTL == 0 {
		c.TTL = DefaultSessionTTL
	}
	if c.Path == "" {
		c.Path = "/"
	}
	if c.Codec == nil {
		c.Codec = HMACCodec{Secret: []byte(c.Secret)}
	}
	return &Sessions{codec: c.Codec, secret: []byte(c.Secret), secure: c.Secure, ttl: c.TTL,
		cookie: c.Cookie, path: c.Path}, nil
}

// CookieName is the session cookie's name.
func (s *Sessions) CookieName() string { return s.cookie }

// TTL is the session lifetime.
func (s *Sessions) TTL() time.Duration { return s.ttl }

// Encode is the cookie value for u, expiring after the TTL (the apps'
// devtoken commands print it).
func (s *Sessions) Encode(u User) (string, error) {
	return s.codec.Encode(u, time.Now().Add(s.ttl))
}

// Decode verifies a cookie value and its expiry, returning its user.
func (s *Sessions) Decode(value string) (User, error) {
	u, exp, err := s.codec.Decode(value)
	if err != nil {
		return User{}, err
	}
	// Enforced here as well as by the cookie's Expires, so a client that
	// keeps an expired cookie still fails server-side.
	if time.Now().Unix() > exp.Unix() {
		return User{}, errors.New("session expired")
	}
	return u, nil
}

// SetCookie writes a signed session cookie. SameSite=Lax, not Strict:
// Google's callback is a cross-site redirect back to the app, and Strict
// would drop the cookie on that navigation.
func (s *Sessions) SetCookie(w http.ResponseWriter, u User) error {
	v, err := s.Encode(u)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name: s.cookie, Value: v, Path: s.path, HttpOnly: true, Secure: s.secure,
		SameSite: http.SameSiteLaxMode, Expires: time.Now().Add(s.ttl),
	})
	return nil
}

// ClearCookie expires the session cookie.
func (s *Sessions) ClearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: s.cookie, Value: "", Path: s.path, HttpOnly: true, Secure: s.secure,
		SameSite: http.SameSiteLaxMode, MaxAge: -1,
	})
}

type ctxKey int

const userKey ctxKey = 0

// UserFromContext returns the signed-in user, if any.
func UserFromContext(ctx context.Context) (User, bool) {
	u, ok := ctx.Value(userKey).(User)
	return u, ok
}

// WithUser stores a user in the context: for tests, and for an app's own
// credential middleware (tangotracker's and phototracker's API tokens).
func WithUser(ctx context.Context, u User) context.Context {
	return context.WithValue(ctx, userKey, u)
}

// Middleware loads the user from the session cookie into the request
// context. It never rejects: a signed-out request simply carries no user,
// which is what lets the sign-in page render. Require gates.
func (s *Sessions) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie(s.cookie); err == nil {
			if u, err := s.Decode(c.Value); err == nil {
				r = r.WithContext(WithUser(r.Context(), u))
			}
		}
		next.ServeHTTP(w, r)
	})
}

// Require gates handlers on a signed-in user. A signed-out page load is sent
// to the sign-in page -- not straight to Google, which would silently sign
// someone back in through Google's still-open browser session right after
// they signed out -- and everything else gets 401 with Body.
//
//	gymtracker    Require{Body: `{"error":"authentication required"}`}
//	tangotracker  Require{TokenOffered: auth.OfferedToken}
//	phototracker  Require{TokenOffered: auth.OfferedToken}; RequireToken is Require{Never: true}
//	videotracker  Require{GETOnly: true, APIPrefix: "/api/"}
type Require struct {
	// LoginPath is where page loads go; default "/login".
	LoginPath string
	// GETOnly redirects GET only; HEAD gets the 401 (videotracker). By
	// default GET and HEAD redirect.
	GETOnly bool
	// APIPrefix, when set, never redirects under it (videotracker "/api/").
	APIPrefix string
	// TokenOffered reports that the request carried an API token (that
	// failed): a script, which gets 401 rather than a login page.
	TokenOffered func(context.Context) bool
	// Never never redirects (phototracker's RequireToken, for routes only
	// machines call).
	Never bool
	// Body is the 401's text/plain body; default "authentication required".
	Body string
}

// Wrap gates next.
func (q Require) Wrap(next http.Handler) http.Handler {
	login := q.LoginPath
	if login == "" {
		login = "/login"
	}
	body := q.Body
	if body == "" {
		body = "authentication required"
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := UserFromContext(r.Context()); ok {
			next.ServeHTTP(w, r)
			return
		}
		browsing := r.Method == http.MethodGet || (r.Method == http.MethodHead && !q.GETOnly)
		if browsing && !q.Never &&
			(q.APIPrefix == "" || !strings.HasPrefix(r.URL.Path, q.APIPrefix)) &&
			(q.TokenOffered == nil || !q.TokenOffered(r.Context())) {
			http.Redirect(w, r, login, http.StatusFound)
			return
		}
		http.Error(w, body, http.StatusUnauthorized)
	})
}
