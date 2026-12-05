package auth

import (
	"errors"
	"log"
	"net/http"
	"strconv"
	"time"
)

// Store is everything the wired-up Auth needs from the database.
// sqlitestore.Store implements it over the users, passkeys and api_tokens
// tables booktracker, plants and gigs already have.
type Store interface {
	PasskeyStore
	TokenStore
}

// Config wires sessions, passkeys, tokens and the pages around them.
type Config struct {
	// Name is the relying party's display name and the owner's account name.
	Name string
	// RPID is the passkey relying party ID (host, no scheme or port) and
	// Origin the origin the browser shows (RP_ORIGIN). Origin also feeds the
	// same-origin check.
	RPID, Origin string

	// Secret signs the cookies (SESSION_SECRET, at least 32 characters).
	Secret string
	// Secure marks cookies Secure; false only for local http.
	Secure bool
	// SessionTTL defaults to DefaultSessionTTL (30 days); gigs uses a year.
	SessionTTL time.Duration
	// CookiePrefix names the cookies <prefix>_session and <prefix>_ceremony:
	// "bt" for booktracker, "pl" for plants, "gg" for gigs.
	CookiePrefix string

	// Base is the path prefix, for apps whose responses nothing rewrites.
	// Leave it empty under ui.WithBase, which prefixes Location headers and
	// cookie paths itself; setting both would prefix twice.
	Base string

	// Gate configures the 401/redirect for signed-out requests. Its Base is
	// taken from Base when empty.
	Gate Gate
	// APIKey accepts tokens in X-Api-Key as well as Authorization: Bearer.
	APIKey bool
	// RefuseCrossOrigin writes the same-origin check's 403 (nil: plain text).
	RefuseCrossOrigin func(w http.ResponseWriter, r *http.Request, msg string)
	// Messages overrides the ceremony errors and /tokens notices.
	Messages Messages

	// RenderLogin renders GET /login. Nil leaves /login to the app.
	RenderLogin func(w http.ResponseWriter, r *http.Request, p LoginPage)
	// RenderTokens renders GET /tokens. Nil leaves /tokens to the app.
	RenderTokens func(w http.ResponseWriter, r *http.Request, p TokensPage)
	// Fail answers a server error on the pages. Nil logs and sends a plain 500.
	Fail func(w http.ResponseWriter, r *http.Request, err error)
}

// LoginPage is what RenderLogin gets: "Create your passkey" before any
// passkey exists, "Sign in with a passkey" after.
type LoginPage struct {
	HasOwner bool
}

// TokensPage is what RenderTokens gets.
type TokensPage struct {
	User   User
	Tokens []APIToken
	// NewToken is the plaintext of a token minted by the redirect that
	// landed here, shown once; "" otherwise.
	NewToken string
	// Notice and Error come from the ?saved=1 and ?err= the POSTs redirect with.
	Notice, Error string
}

// Auth is sessions, passkeys and tokens wired together.
type Auth struct {
	Sessions *Manager
	Passkeys *Passkeys
	Store    Store

	cfg  Config
	msg  Messages
	gate Gate
}

// New builds an Auth. It refuses a short secret or a missing cookie prefix.
func New(cfg Config, st Store) (*Auth, error) {
	if st == nil {
		return nil, errors.New("auth: nil store")
	}
	if cfg.CookiePrefix == "" {
		return nil, errors.New("auth: CookiePrefix is empty (bt, pl, gg...)")
	}
	sessionPath := "/"
	if cfg.Base != "" {
		sessionPath = cfg.Base
	}
	m, err := NewManager(SessionConfig{Secret: cfg.Secret, Secure: cfg.Secure, TTL: cfg.SessionTTL,
		Cookie: cfg.CookiePrefix + "_session", Path: sessionPath})
	if err != nil {
		return nil, err
	}
	p, err := NewPasskeys(PasskeyConfig{RPID: cfg.RPID, Origin: cfg.Origin, Name: cfg.Name,
		Cookie: cfg.CookiePrefix + "_ceremony", Base: cfg.Base, Messages: cfg.Messages}, m, st)
	if err != nil {
		return nil, err
	}
	g := cfg.Gate
	if g.Base == "" {
		g.Base = cfg.Base
	}
	return &Auth{Sessions: m, Passkeys: p, Store: st, cfg: cfg, msg: cfg.Messages.withDefaults(), gate: g}, nil
}

// Routes registers the public routes: the four passkey ceremonies, POST
// /logout and, with RenderLogin, GET /login. Mount them on the outer mux,
// outside Protect, so an API token can never reach them.
func (a *Auth) Routes(mux *http.ServeMux) {
	a.Passkeys.Routes(mux)
	mux.HandleFunc("POST /logout", a.logout)
	if a.cfg.RenderLogin != nil {
		mux.HandleFunc("GET /login", a.login)
	}
}

// TokenRoutes registers GET /tokens, POST /tokens and POST /tokens/revoke on
// the protected mux, browser-only (Handle, never HandleToken): a token must
// not mint tokens. GET /tokens needs RenderTokens; without it nothing is
// registered.
func (a *Auth) TokenRoutes(m *TokenMux) {
	if a.cfg.RenderTokens == nil {
		return
	}
	m.HandleFunc("GET /tokens", a.tokens)
	m.HandleFunc("POST /tokens", a.createToken)
	m.HandleFunc("POST /tokens/revoke", a.revokeToken)
}

// Protect wraps the protected routes: the token middleware, then the gate.
// The token middleware wraps only these: around the whole mux, a token user
// would reach the public passkey routes signed in and could register a
// passkey, turning a token into a browser session.
func (a *Auth) Protect(h http.Handler) http.Handler {
	return TokenAuth{Lookup: a.Store, APIKey: a.cfg.APIKey}.Middleware(a.gate.Wrap(h))
}

// Handler wraps the app's whole mux: the session cookie is read first, then
// the same-origin check. The token middleware (Protect) sits inside, so a
// signed-in browser's identity is never replaced by a stray header.
func (a *Auth) Handler(mux http.Handler) http.Handler {
	return a.Sessions.Middleware(SameOrigin{Origin: a.cfg.Origin, APIKey: a.cfg.APIKey,
		Refuse: a.cfg.RefuseCrossOrigin}.Wrap(mux))
}

func (a *Auth) path(p string) string { return a.cfg.Base + p }

func (a *Auth) fail(w http.ResponseWriter, r *http.Request, err error) {
	if a.cfg.Fail != nil {
		a.cfg.Fail(w, r, err)
		return
	}
	log.Printf("error: %v", err)
	http.Error(w, "Something went wrong on the server.", http.StatusInternalServerError)
}

// login renders the sign-in page, or sends a signed-in browser home.
func (a *Auth) login(w http.ResponseWriter, r *http.Request) {
	if _, ok := UserFromContext(r.Context()); ok {
		http.Redirect(w, r, a.path("/"), http.StatusFound)
		return
	}
	has, err := a.Store.HasOwner(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.cfg.RenderLogin(w, r, LoginPage{HasOwner: has})
}

// logout clears the session. POST only, so a prefetch cannot sign anyone out.
func (a *Auth) logout(w http.ResponseWriter, r *http.Request) {
	a.Sessions.ClearCookie(w)
	http.Redirect(w, r, a.path("/login"), http.StatusSeeOther)
}

// tokens handles GET /tokens: the signed-in user's API tokens.
func (a *Auth) tokens(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u, ok := UserFromContext(ctx)
	if !ok {
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	p := TokensPage{User: u}
	var err error
	if p.Tokens, err = a.Store.APITokensFor(ctx, u.ID); err != nil {
		a.fail(w, r, err)
		return
	}
	// The one-shot reveal: a token minted by the redirect that landed here.
	// This read is what forgets it.
	if p.NewToken, err = a.Store.TakeTokenReveal(ctx, u.ID); err != nil {
		a.fail(w, r, err)
		return
	}
	// The page shows a secret: never cache it.
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Query().Get("saved") == "1" {
		p.Notice = a.msg.TokenSaved
	}
	switch r.URL.Query().Get("err") {
	case "empty":
		p.Error = a.msg.TokenNeedsLabel
	case "missing":
		p.Error = a.msg.TokenGone
	}
	a.cfg.RenderTokens(w, r, p)
}

// createToken handles POST /tokens. It redirects rather than rendering, and
// the secret survives the redirect in the store's reveal, never the URL.
func (a *Auth) createToken(w http.ResponseWriter, r *http.Request) {
	u, ok := UserFromContext(r.Context())
	if !ok {
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	switch _, err := a.Store.CreateAPIToken(r.Context(), u.ID, r.FormValue("label")); {
	case errors.Is(err, ErrBadTokenLabel):
		http.Redirect(w, r, a.path("/tokens?err=empty"), http.StatusSeeOther)
	case err != nil:
		a.fail(w, r, err)
	default:
		http.Redirect(w, r, a.path("/tokens?saved=1"), http.StatusSeeOther)
	}
}

// revokeToken handles POST /tokens/revoke.
func (a *Auth) revokeToken(w http.ResponseWriter, r *http.Request) {
	u, ok := UserFromContext(r.Context())
	if !ok {
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	id, err := strconv.ParseInt(r.FormValue("id"), 10, 64)
	if err != nil {
		log.Printf("revoke token: unusable id %q: %v", r.FormValue("id"), err)
		http.Redirect(w, r, a.path("/tokens?err=missing"), http.StatusSeeOther)
		return
	}
	switch err := a.Store.RevokeAPIToken(r.Context(), u.ID, id); {
	case errors.Is(err, ErrNoSuchToken):
		http.Redirect(w, r, a.path("/tokens?err=missing"), http.StatusSeeOther)
	case err != nil:
		a.fail(w, r, err)
	default:
		http.Redirect(w, r, a.path("/tokens?saved=1"), http.StatusSeeOther)
	}
}
