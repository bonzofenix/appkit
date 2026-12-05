// Package auth is the sign-in layer of the single-owner apps: HMAC-signed
// session cookies, passkey (WebAuthn) ceremonies with a first-owner flow, and
// API tokens stored as hashes.
//
// It started as booktracker's internal/auth (itself after tangotracker), which
// plants and gigs copied. The cookie format, the ceremony routes and the token
// rules are unchanged, so an app that switches keeps its signed-in browsers,
// its passkeys and its tokens.
//
// The pieces can be used alone (Manager, Passkeys, TokenMux, TokenMiddleware,
// Gate, SameOrigin) or wired together by New.
package auth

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

// MinSecretLen is the shortest session secret NewManager accepts. The secret
// is all that stands between a forged cookie and a session.
const MinSecretLen = 32

// DefaultSessionTTL is booktracker's and plants' session lifetime.
const DefaultSessionTTL = 30 * 24 * time.Hour

// User is the signed-in user, carried in the session cookie and the request
// context.
type User struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

type session struct {
	User      User  `json:"u"`
	ExpiresAt int64 `json:"exp"` // unix seconds
}

// SessionConfig configures a Manager.
type SessionConfig struct {
	// Secret signs every cookie. At least MinSecretLen characters.
	Secret string
	// Secure marks cookies Secure. False only for local http.
	Secure bool
	// TTL is how long a session lasts. Zero means DefaultSessionTTL.
	TTL time.Duration
	// Cookie is the session cookie's name ("bt_session", "pl_session",
	// "gg_session"). Keep an app's old name or its browsers are signed out.
	Cookie string
	// Path is the session cookie's path. Empty means "/". Set it to the base
	// path only when nothing rewrites Set-Cookie (ui.WithBase does).
	Path string
}

// Manager signs and verifies cookies. The design is tangotracker's:
// stateless, signed and not encrypted, so nothing secret goes in a payload.
type Manager struct {
	secret []byte
	secure bool
	ttl    time.Duration
	cookie string
	path   string
}

// NewManager builds a Manager. It refuses a short secret, an empty cookie
// name or a negative TTL.
func NewManager(c SessionConfig) (*Manager, error) {
	if len(c.Secret) < MinSecretLen {
		return nil, fmt.Errorf("SESSION_SECRET must be at least %d characters (got %d); "+
			"generate one with: openssl rand -base64 48", MinSecretLen, len(c.Secret))
	}
	if c.Cookie == "" {
		return nil, errors.New("auth: session cookie name is empty")
	}
	if c.TTL < 0 {
		return nil, errors.New("auth: negative session TTL")
	}
	if c.TTL == 0 {
		c.TTL = DefaultSessionTTL
	}
	if c.Path == "" {
		c.Path = "/"
	}
	return &Manager{secret: []byte(c.Secret), secure: c.Secure, ttl: c.TTL, cookie: c.Cookie, path: c.Path}, nil
}

// TTL is the session lifetime.
func (m *Manager) TTL() time.Duration { return m.ttl }

// CookieName is the session cookie's name.
func (m *Manager) CookieName() string { return m.cookie }

// Cookie purposes. Each is folded into its signature, so a value signed for
// one cannot be replayed as another: the ceremony cookie anyone can obtain
// from a begin endpoint must never verify as a session.
const (
	purposeSession  = "session"
	purposeCeremony = "ceremony"
)

func (m *Manager) sign(purpose string, payload []byte) string {
	mac := hmac.New(sha256.New, m.secret)
	mac.Write([]byte(purpose))
	mac.Write([]byte{0})
	mac.Write(payload)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// seal encodes v as a cookie value signed for purpose.
func (m *Manager) seal(purpose string, v any) (string, error) {
	payload, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(payload) + "." + m.sign(purpose, payload), nil
}

// unseal verifies a value written by seal for the same purpose and decodes
// it into v.
func (m *Manager) unseal(purpose, value string, v any) error {
	dot := strings.LastIndexByte(value, '.')
	if dot < 0 {
		return errors.New("malformed cookie")
	}
	payload, err := base64.RawURLEncoding.DecodeString(value[:dot])
	if err != nil {
		return errors.New("bad payload encoding")
	}
	// Constant-time compare: a byte-wise one would leak the signature.
	if !hmac.Equal([]byte(m.sign(purpose, payload)), []byte(value[dot+1:])) {
		return errors.New("bad signature")
	}
	if err := json.Unmarshal(payload, v); err != nil {
		return errors.New("bad payload")
	}
	return nil
}

// Encode produces the session cookie value for a user.
func (m *Manager) Encode(u User) (string, error) {
	return m.seal(purposeSession, session{User: u, ExpiresAt: time.Now().Add(m.ttl).Unix()})
}

// Decode verifies the signature and expiry, returning the session's user.
func (m *Manager) Decode(value string) (User, error) {
	var s session
	if err := m.unseal(purposeSession, value, &s); err != nil {
		return User{}, err
	}
	if s.User.ID == 0 {
		return User{}, errors.New("session names no user")
	}
	// Enforced here as well as by the cookie's Expires, so a client that keeps
	// an expired cookie still fails server-side.
	if time.Now().Unix() > s.ExpiresAt {
		return User{}, errors.New("session expired")
	}
	return s.User, nil
}

// SetCookie writes a signed session cookie.
func (m *Manager) SetCookie(w http.ResponseWriter, u User) error {
	value, err := m.Encode(u)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     m.cookie,
		Value:    value,
		Path:     m.path,
		HttpOnly: true,
		Secure:   m.secure,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().Add(m.ttl),
	})
	return nil
}

// ClearCookie expires the session cookie.
func (m *Manager) ClearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     m.cookie,
		Value:    "",
		Path:     m.path,
		HttpOnly: true,
		Secure:   m.secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

type ctxKey int

const (
	userKey ctxKey = iota
	byTokenKey
	tokenOfferedKey
)

// UserFromContext returns the authenticated user, if any.
func UserFromContext(ctx context.Context) (User, bool) {
	u, ok := ctx.Value(userKey).(User)
	return u, ok
}

// WithUser stores a user in context. Exported for tests.
func WithUser(ctx context.Context, u User) context.Context {
	return context.WithValue(ctx, userKey, u)
}

// Middleware loads the user from the session cookie into the request context.
// It never rejects; a Gate does that.
func (m *Manager) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie(m.cookie); err == nil {
			if u, err := m.Decode(c.Value); err == nil {
				r = r.WithContext(WithUser(r.Context(), u))
			}
		}
		next.ServeHTTP(w, r)
	})
}
