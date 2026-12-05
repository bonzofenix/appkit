package auth

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// Passkey sign-in for a single-owner app.
//
// The first passkey registered makes its holder the owner: there is no setup
// code, password or allowlist. From then on registration is open only to the
// signed-in owner, adding another device. Recovery is a server-side reset
// that deletes every passkey (sqlitestore.ResetPasskeys), which reopens
// first-visit registration.

// Account is a user as the passkey ceremonies see it. It implements
// webauthn.User.
type Account struct {
	ID          int64
	Handle      []byte
	Name        string
	Credentials []webauthn.Credential
}

func (a Account) WebAuthnID() []byte                         { return a.Handle }
func (a Account) WebAuthnName() string                       { return a.Name }
func (a Account) WebAuthnDisplayName() string                { return a.Name }
func (a Account) WebAuthnCredentials() []webauthn.Credential { return a.Credentials }

// User is the session identity for this account.
func (a Account) User() User { return User{ID: a.ID, Name: a.Name} }

// ErrAlreadyRegistered is returned by ClaimOwner when a passkey already
// exists: the app has an owner, and only they can add passkeys.
var ErrAlreadyRegistered = errors.New("this app already has an owner")

// ErrUnknownAccount is returned by AccountByHandle for a handle no user has:
// typically a passkey left on a device after a reset.
var ErrUnknownAccount = errors.New("no account has this passkey's user handle")

// PasskeyStore is what the ceremonies need from the database.
type PasskeyStore interface {
	// HasOwner reports whether any passkey is registered. While none is,
	// anyone may register: that is first-visit setup.
	HasOwner(ctx context.Context) (bool, error)
	// OwnerHandle returns the existing user's handle, or nil when there is
	// no user yet. After a reset, the new passkey reuses it, so an
	// authenticator replaces its stale passkey instead of listing two.
	OwnerHandle(ctx context.Context) ([]byte, error)
	// ClaimOwner saves the first passkey and returns the owner it belongs
	// to, creating that user or, after a reset, taking over the existing one
	// under the given handle. It returns ErrAlreadyRegistered if a passkey
	// exists by then, so two simultaneous first visits cannot both win.
	ClaimOwner(ctx context.Context, handle []byte, name string, cred *webauthn.Credential) (User, error)
	// AddPasskey saves another passkey for a signed-in user.
	AddPasskey(ctx context.Context, userID int64, cred *webauthn.Credential) error
	// UpdatePasskey stores a credential's sign count and flags after a
	// sign-in.
	UpdatePasskey(ctx context.Context, cred *webauthn.Credential) error
	AccountByID(ctx context.Context, id int64) (Account, error)
	// AccountByHandle loads the user a discoverable sign-in names. It
	// returns an error wrapping ErrUnknownAccount when no user has that
	// handle.
	AccountByHandle(ctx context.Context, handle []byte) (Account, error)
}

// Ceremony kinds.
const (
	CeremonyRegister = "register"
	CeremonyLogin    = "login"
)

// CeremonyTTL bounds how long a begun ceremony may be finished.
const CeremonyTTL = 5 * time.Minute

// Ceremony is the state carried between a ceremony's begin and finish.
//
// It travels in a signed cookie rather than a server-side map, so a restart
// between the two halves does not strand the person mid-registration and
// there is nothing to expire. The challenge in it is not secret; the
// signature is what stops a client choosing its own.
type Ceremony struct {
	Kind string `json:"k"`
	// UserID is the signed-in user adding a passkey, or 0 when this
	// registration is claiming ownership.
	UserID int64 `json:"uid,omitempty"`
	// Handle is the user handle a first registration will create the user
	// with. Chosen at begin, because the authenticator stores it then.
	Handle    []byte               `json:"h,omitempty"`
	Data      webauthn.SessionData `json:"d"`
	ExpiresAt int64                `json:"exp"`
}

// PasskeyConfig configures the ceremonies for one relying party.
type PasskeyConfig struct {
	// RPID is the relying party ID: a host name, no scheme or port.
	RPID string
	// Origin is the scheme, host and port the browser shows.
	Origin string
	// Name is both the relying party's display name and the owner's account
	// name ("booktracker", "plants", "gigs"): authenticators show it.
	Name string
	// Cookie is the ceremony cookie's name ("bt_ceremony", "pl_ceremony").
	Cookie string
	// Base is prefixed to the ceremony cookie's path (/passkey/). Leave it
	// empty when ui.WithBase rewrites cookie paths.
	Base string
	// Redirect is where a finished ceremony sends the browser, app-relative:
	// the sign-in script adds the base path. Empty means "/".
	Redirect string
	// Messages overrides the ceremony errors.
	Messages Messages
}

// Passkeys runs WebAuthn ceremonies for one relying party.
type Passkeys struct {
	WebAuthn *webauthn.WebAuthn
	m        *Manager
	store    PasskeyStore
	name     string
	cookie   string
	path     string
	redirect string
	msg      Messages

	// spent holds the challenges of ceremonies already finished (or
	// attempted), until they expire. The cookie alone cannot stop a captured
	// cookie and answer being replayed within CeremonyTTL; this does, for as
	// long as the process lives.
	mu    sync.Mutex
	spent map[string]int64
}

// NewPasskeys configures WebAuthn for one relying party.
func NewPasskeys(c PasskeyConfig, m *Manager, store PasskeyStore) (*Passkeys, error) {
	if c.Cookie == "" {
		return nil, errors.New("auth: ceremony cookie name is empty")
	}
	if c.Name == "" {
		return nil, errors.New("auth: relying party name is empty")
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          c.RPID,
		RPDisplayName: c.Name,
		RPOrigins:     []string{c.Origin},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			// Discoverable credentials are what make this a passkey: sign-in
			// asks for no username, the authenticator offers the account.
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationPreferred,
		},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: CeremonyTTL},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: CeremonyTTL},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("webauthn: %w", err)
	}
	redirect := c.Redirect
	if redirect == "" {
		redirect = "/"
	}
	return &Passkeys{WebAuthn: wa, m: m, store: store, name: c.Name, cookie: c.Cookie,
		path: c.Base + "/passkey/", redirect: redirect, msg: c.Messages.withDefaults(),
		spent: map[string]int64{}}, nil
}

// Routes registers the four ceremony endpoints. They are public -- they are
// how a session comes to exist -- so mount them outside any auth wrapper,
// and outside the API-token middleware too, or a token could be exchanged
// for a session.
func (p *Passkeys) Routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /passkey/register/begin", p.registerBegin)
	mux.HandleFunc("POST /passkey/register/finish", p.registerFinish)
	mux.HandleFunc("POST /passkey/login/begin", p.loginBegin)
	mux.HandleFunc("POST /passkey/login/finish", p.loginFinish)
}

// SaveCeremony writes the ceremony cookie.
func (p *Passkeys) SaveCeremony(w http.ResponseWriter, c Ceremony) error {
	c.ExpiresAt = time.Now().Add(CeremonyTTL).Unix()
	value, err := p.m.seal(purposeCeremony, c)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     p.cookie,
		Value:    value,
		Path:     p.path,
		HttpOnly: true,
		Secure:   p.m.secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(CeremonyTTL / time.Second),
	})
	return nil
}

// ErrNoCeremony is returned when finish arrives without a matching begin.
var ErrNoCeremony = errors.New("no passkey ceremony in progress; start again")

// TakeCeremony reads and clears the ceremony cookie, checking its kind and
// expiry. Cleared whatever the outcome, and its challenge is remembered as
// spent, so one begin allows one finish even if the cookie is sent again.
func (p *Passkeys) TakeCeremony(w http.ResponseWriter, r *http.Request, kind string) (Ceremony, error) {
	http.SetCookie(w, &http.Cookie{
		Name: p.cookie, Value: "", Path: p.path, HttpOnly: true,
		Secure: p.m.secure, SameSite: http.SameSiteStrictMode, MaxAge: -1,
	})
	ck, err := r.Cookie(p.cookie)
	if err != nil {
		return Ceremony{}, ErrNoCeremony
	}
	var c Ceremony
	if err := p.m.unseal(purposeCeremony, ck.Value, &c); err != nil {
		return Ceremony{}, ErrNoCeremony
	}
	now := time.Now().Unix()
	if c.Kind != kind || now > c.ExpiresAt {
		return Ceremony{}, ErrNoCeremony
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for ch, exp := range p.spent {
		if now > exp {
			delete(p.spent, ch)
		}
	}
	if _, ok := p.spent[c.Data.Challenge]; ok {
		return Ceremony{}, ErrNoCeremony
	}
	p.spent[c.Data.Challenge] = c.ExpiresAt
	return c, nil
}

// registerBegin starts a passkey registration.
//
// Two cases are allowed. No passkey exists yet: this claims ownership. Or
// the owner is signed in: this adds another passkey to their account.
// Anyone else is refused, which is what makes the app single-owner.
func (p *Passkeys) registerBegin(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if AuthedByToken(ctx) {
		// Unreachable while the token middleware wraps only the protected
		// routes; kept so moving it cannot turn a token into a passkey.
		jsonError(w, http.StatusUnauthorized, p.msg.TokenCannotRegister)
		return
	}
	var acct Account
	if u, ok := UserFromContext(ctx); ok {
		a, err := p.store.AccountByID(ctx, u.ID)
		if err != nil {
			p.jsonFail(w, err)
			return
		}
		acct = a
	} else {
		has, err := p.store.HasOwner(ctx)
		if err != nil {
			p.jsonFail(w, err)
			return
		}
		if has {
			jsonError(w, http.StatusForbidden, p.msg.OwnerExists)
			return
		}
		handle, err := p.store.OwnerHandle(ctx)
		if err != nil {
			p.jsonFail(w, err)
			return
		}
		if handle == nil {
			handle = make([]byte, 32)
			if _, err := rand.Read(handle); err != nil {
				p.jsonFail(w, err)
				return
			}
		}
		acct = Account{Handle: handle, Name: p.name}
	}

	exclude := make([]protocol.CredentialDescriptor, 0, len(acct.Credentials))
	for _, c := range acct.Credentials {
		exclude = append(exclude, c.Descriptor())
	}
	creation, data, err := p.WebAuthn.BeginRegistration(acct, webauthn.WithExclusions(exclude))
	if err != nil {
		p.jsonFail(w, err)
		return
	}
	if err := p.SaveCeremony(w, Ceremony{
		Kind: CeremonyRegister, UserID: acct.ID, Handle: acct.Handle, Data: *data,
	}); err != nil {
		p.jsonFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, creation)
}

// registerFinish verifies the authenticator's response and saves the passkey,
// claiming ownership on a first registration. It signs the browser in.
func (p *Passkeys) registerFinish(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if AuthedByToken(ctx) {
		jsonError(w, http.StatusUnauthorized, p.msg.TokenCannotRegister)
		return
	}
	c, err := p.TakeCeremony(w, r, CeremonyRegister)
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}

	acct := Account{Handle: c.Handle, Name: p.name}
	if c.UserID != 0 {
		// The begin was made signed in; the finish must be too, as the same
		// user, or a ceremony cookie could add a passkey to an account the
		// browser no longer holds a session for.
		u, ok := UserFromContext(ctx)
		if !ok || u.ID != c.UserID {
			jsonError(w, http.StatusForbidden, p.msg.SignInAgain)
			return
		}
		if acct, err = p.store.AccountByID(ctx, c.UserID); err != nil {
			p.jsonFail(w, err)
			return
		}
	}

	cred, err := p.WebAuthn.FinishRegistration(acct, c.Data, r)
	if err != nil {
		log.Printf("passkey register: %v", describe(err))
		jsonError(w, http.StatusBadRequest, p.msg.NotVerified)
		return
	}

	var u User
	if c.UserID == 0 {
		u, err = p.store.ClaimOwner(ctx, acct.Handle, acct.Name, cred)
		if errors.Is(err, ErrAlreadyRegistered) {
			jsonError(w, http.StatusForbidden, p.msg.OwnerExistsSignIn)
			return
		}
	} else {
		u = acct.User()
		err = p.store.AddPasskey(ctx, acct.ID, cred)
	}
	if err != nil {
		p.jsonFail(w, err)
		return
	}
	if err := p.m.SetCookie(w, u); err != nil {
		p.jsonFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "redirect": p.redirect})
}

// loginBegin starts a discoverable sign-in: no username is asked for, the
// authenticator offers the passkey it holds for this site.
func (p *Passkeys) loginBegin(w http.ResponseWriter, r *http.Request) {
	has, err := p.store.HasOwner(r.Context())
	if err != nil {
		p.jsonFail(w, err)
		return
	}
	if !has {
		jsonError(w, http.StatusConflict, p.msg.NoPasskeyYet)
		return
	}
	assertion, data, err := p.WebAuthn.BeginDiscoverableLogin()
	if err != nil {
		p.jsonFail(w, err)
		return
	}
	if err := p.SaveCeremony(w, Ceremony{Kind: CeremonyLogin, Data: *data}); err != nil {
		p.jsonFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, assertion)
}

// loginFinish verifies the assertion, records the authenticator's new sign
// count, and signs the browser in.
func (p *Passkeys) loginFinish(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	c, err := p.TakeCeremony(w, r, CeremonyLogin)
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	var found Account
	var lookupErr error
	user, cred, err := p.WebAuthn.FinishPasskeyLogin(
		func(_, userHandle []byte) (webauthn.User, error) {
			a, err := p.store.AccountByHandle(ctx, userHandle)
			if err != nil {
				lookupErr = err
				return nil, err
			}
			found = a
			return a, nil
		}, c.Data, r)
	if err != nil || user == nil {
		// A database failure is the server's fault, not the passkey's.
		if lookupErr != nil && !errors.Is(lookupErr, ErrUnknownAccount) {
			p.jsonFail(w, lookupErr)
			return
		}
		log.Printf("passkey login: %v", describe(err))
		jsonError(w, http.StatusUnauthorized, p.msg.NotAccepted)
		return
	}
	if err := p.store.UpdatePasskey(ctx, cred); err != nil {
		// The sign-in itself was verified; a failure to record the new
		// count is logged rather than turned into a refusal.
		log.Printf("passkey login: %v", err)
	}
	if err := p.m.SetCookie(w, found.User()); err != nil {
		p.jsonFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "redirect": p.redirect})
}

// describe adds the protocol error's detail, which its Error() omits.
func describe(err error) string {
	var pe *protocol.Error
	if errors.As(err, &pe) {
		return pe.Error() + ": " + pe.DevInfo
	}
	if err == nil {
		return "no user"
	}
	return err.Error()
}

// jsonError answers a ceremony request. The page's script shows msg.
func jsonError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// jsonFail is a ceremony's 500. The detail goes to the log, not the page.
func (p *Passkeys) jsonFail(w http.ResponseWriter, err error) {
	log.Printf("passkey: %v", err)
	jsonError(w, http.StatusInternalServerError, p.msg.ServerError)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("write json: %v", err)
	}
}
