package google

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Endpoints are the OIDC provider's URLs. The zero value means Google's;
// tests point them at googletest.
type Endpoints struct {
	AuthURL     string
	TokenURL    string
	UserInfoURL string
	// Issuers are the iss values an ID token may carry.
	Issuers []string
}

// GoogleEndpoints are Google's.
var GoogleEndpoints = Endpoints{
	AuthURL:     "https://accounts.google.com/o/oauth2/v2/auth",
	TokenURL:    "https://oauth2.googleapis.com/token",
	UserInfoURL: "https://openidconnect.googleapis.com/v1/userinfo",
	Issuers:     []string{"https://accounts.google.com", "accounts.google.com"},
}

// Upserter persists the user behind a Google identity: the apps' existing
// store method, unchanged. emailVerified gates whether it may link the login
// to an existing account by email.
type Upserter interface {
	UpsertOAuthUser(ctx context.Context, provider, providerUID, email string,
		emailVerified bool, name, avatarURL string) (User, error)
}

// Config configures the sign-in.
type Config struct {
	// ClientID and ClientSecret are the OAuth client (GOOGLE_CLIENT_ID,
	// GOOGLE_CLIENT_SECRET). Without both, Start and Complete answer 501.
	ClientID, ClientSecret string
	// RedirectURL is the callback registered with Google:
	// strings.TrimRight(PUBLIC_URL, "/") + "/auth/google/callback".
	RedirectURL string

	// Sessions writes the session cookie and keys the state derivations.
	Sessions *Sessions
	// StateCookie names the CSRF state cookie. Empty derives it from the
	// session cookie: "xx_session" becomes "xx_oauth_state" (the apps' names).
	StateCookie string

	// Allow decides who may sign in. The zero value admits nobody.
	Allow Allow
	// AllowUnverifiedEmail lets an account whose email Google has not
	// verified sign in (gymtracker, which then passes emailVerified=false to
	// its store so it cannot claim an existing account). Only with
	// Allow.Anyone: an unverified address must never pass an allow-list.
	AllowUnverifiedEmail bool
	// Users persists the user. Nil signs in User{Email, Name} as Google
	// reports them (videotracker, which keeps no users table).
	Users Upserter

	// Scope defaults to "openid email profile".
	Scope string
	// Endpoints default to GoogleEndpoints.
	Endpoints Endpoints
	// HTTPClient talks to the provider; default a client with a 10 s timeout.
	HTTPClient *http.Client

	// DisablePKCE leaves out code_challenge/code_verifier, and DisableNonce
	// the OIDC nonce and the ID token checks. Both are on by default; none of
	// the four apps had them.
	DisablePKCE, DisableNonce bool
}

// Enabled reports whether Google sign-in is configured.
func (c Config) Enabled() bool { return c.ClientID != "" && c.ClientSecret != "" }

// Google is the sign-in flow.
type Google struct {
	cfg  Config
	ep   Endpoints
	http *http.Client
}

// New builds the flow. It needs Sessions, and refuses AllowUnverifiedEmail
// with an allow-list.
func New(cfg Config) (*Google, error) {
	if cfg.Sessions == nil {
		return nil, errors.New("google: Config.Sessions is nil")
	}
	if cfg.AllowUnverifiedEmail && cfg.Allow.restricts() {
		return nil, errors.New("google: AllowUnverifiedEmail needs Allow.Anyone: an unverified address must never pass an allow-list")
	}
	if cfg.StateCookie == "" {
		name := cfg.Sessions.CookieName()
		if !strings.HasSuffix(name, "_session") {
			return nil, fmt.Errorf("google: set StateCookie (cannot derive one from %q)", name)
		}
		cfg.StateCookie = strings.TrimSuffix(name, "_session") + "_oauth_state"
	}
	if cfg.Scope == "" {
		cfg.Scope = "openid email profile"
	}
	ep := cfg.Endpoints
	if ep.AuthURL == "" {
		ep.AuthURL = GoogleEndpoints.AuthURL
	}
	if ep.TokenURL == "" {
		ep.TokenURL = GoogleEndpoints.TokenURL
	}
	if ep.UserInfoURL == "" {
		ep.UserInfoURL = GoogleEndpoints.UserInfoURL
	}
	if len(ep.Issuers) == 0 {
		ep.Issuers = GoogleEndpoints.Issuers
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	return &Google{cfg: cfg, ep: ep, http: hc}, nil
}

// Enabled reports whether Google sign-in is configured.
func (g *Google) Enabled() bool { return g.cfg.Enabled() }

// Sessions is the session cookie manager the flow writes.
func (g *Google) Sessions() *Sessions { return g.cfg.Sessions }

// Allow is the sign-in rule, for an app's token middleware to ask again.
func (g *Google) Allow() Allow { return g.cfg.Allow }

// Error is a sign-in failure with the status it should produce. Msg is safe
// to show: it is the apps' text, and for a provider failure it includes the
// provider's response body (as theirs did).
type Error struct {
	Status int
	Msg    string
}

func (e *Error) Error() string { return e.Msg }

// HTTPStatus is the status err should produce: an *Error's, else 500 so an
// unexpected error never leaks detail.
func HTTPStatus(err error) int {
	var e *Error
	if errors.As(err, &e) {
		return e.Status
	}
	return http.StatusInternalServerError
}

func fail(status int, msg string) error { return &Error{Status: status, Msg: msg} }

var errNotConfigured = fail(http.StatusNotImplemented, "Google login is not configured")

// stateTTL is how long a sign-in may take, as in the apps.
const stateTTL = 10 * time.Minute

// derive is a secret value bound to one sign-in's state: the PKCE verifier
// (43 base64url characters) and the nonce. Deriving them keeps the state
// cookie the apps' (one random value) while the verifier stays unknown to
// anyone who sees the state in a URL.
func (g *Google) derive(purpose, state string) string {
	mac := hmac.New(sha256.New, g.cfg.Sessions.secret)
	mac.Write([]byte("appkit/google " + purpose))
	mac.Write([]byte{0})
	mac.Write([]byte(state))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (g *Google) stateCookie(w http.ResponseWriter, value string, expires time.Time, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: g.cfg.StateCookie, Value: value, Path: g.cfg.Sessions.path, HttpOnly: true,
		Secure: g.cfg.Sessions.secure, SameSite: http.SameSiteLaxMode, Expires: expires, MaxAge: maxAge,
	})
}

// AuthURL is the consent-screen URL for state, with PKCE and the nonce
// unless disabled.
func (g *Google) AuthURL(state string) string {
	q := url.Values{
		"client_id":     {g.cfg.ClientID},
		"redirect_uri":  {g.cfg.RedirectURL},
		"response_type": {"code"},
		"scope":         {g.cfg.Scope},
		"state":         {state},
	}
	if !g.cfg.DisablePKCE {
		sum := sha256.Sum256([]byte(g.derive("pkce", state)))
		q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(sum[:]))
		q.Set("code_challenge_method", "S256")
	}
	if !g.cfg.DisableNonce {
		q.Set("nonce", g.derive("nonce", state))
	}
	sep := "?"
	if strings.Contains(g.ep.AuthURL, "?") {
		sep = "&"
	}
	return g.ep.AuthURL + sep + q.Encode()
}

// Start sets a fresh state cookie and redirects the browser to Google's
// consent screen. 501 when not configured.
func (g *Google) Start(w http.ResponseWriter, r *http.Request) error {
	if !g.Enabled() {
		return errNotConfigured
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return fail(http.StatusInternalServerError, fmt.Sprintf("generate oauth state: %v", err))
	}
	state := base64.RawURLEncoding.EncodeToString(b)
	g.stateCookie(w, state, time.Now().Add(stateTTL), 0)
	http.Redirect(w, r, g.AuthURL(state), http.StatusFound)
	return nil
}

type userInfo struct {
	Sub           string          `json:"sub"`
	Email         string          `json:"email"`
	Name          string          `json:"name"`
	Picture       string          `json:"picture"`
	EmailVerified json.RawMessage `json:"email_verified"`
}

// verified reads email_verified, which arrives as a JSON bool or a string
// depending on the endpoint.
func verified(raw json.RawMessage) bool {
	var b bool
	if json.Unmarshal(raw, &b) == nil {
		return b
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s == "true"
	}
	return false
}

// Complete handles the callback: it checks and clears the state, exchanges
// the code (with the PKCE verifier), checks the ID token's nonce, audience,
// issuer and expiry, fetches userinfo, requires a verified email, asks Allow,
// and upserts the user. It does not set the session cookie (the handler
// does). Failures are *Error with the apps' statuses: 501 not configured,
// 400 state or code, 502 provider, 403 refused; a failed roster lookup or
// store error is returned as is (500).
func (g *Google) Complete(ctx context.Context, w http.ResponseWriter, r *http.Request) (User, error) {
	if !g.Enabled() {
		return User{}, errNotConfigured
	}
	c, err := r.Cookie(g.cfg.StateCookie)
	if err != nil {
		return User{}, fail(http.StatusBadRequest, "missing state cookie")
	}
	state := r.URL.Query().Get("state")
	if state == "" || state != c.Value {
		return User{}, fail(http.StatusBadRequest, "state mismatch")
	}
	// Single use: a copied callback URL cannot be replayed within the
	// cookie's ten minutes.
	g.stateCookie(w, "", time.Time{}, -1)

	code := r.URL.Query().Get("code")
	if code == "" {
		return User{}, fail(http.StatusBadRequest, "missing code")
	}

	form := url.Values{
		"code":          {code},
		"client_id":     {g.cfg.ClientID},
		"client_secret": {g.cfg.ClientSecret},
		"redirect_uri":  {g.cfg.RedirectURL},
		"grant_type":    {"authorization_code"},
	}
	if !g.cfg.DisablePKCE {
		form.Set("code_verifier", g.derive("pkce", state))
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
	}
	if err := g.postForm(ctx, g.ep.TokenURL, form, &tok); err != nil {
		return User{}, fail(http.StatusBadGateway, "google token exchange: "+err.Error())
	}
	if tok.AccessToken == "" {
		return User{}, fail(http.StatusBadGateway, "google returned no access token")
	}
	var claims *idClaims
	if !g.cfg.DisableNonce {
		if claims, err = g.checkIDToken(tok.IDToken, g.derive("nonce", state)); err != nil {
			return User{}, err
		}
	}

	var info userInfo
	if err := g.getJSON(ctx, g.ep.UserInfoURL, tok.AccessToken, &info); err != nil {
		return User{}, fail(http.StatusBadGateway, "google userinfo: "+err.Error())
	}
	if info.Sub == "" {
		return User{}, fail(http.StatusBadGateway, "google returned no subject")
	}
	if claims != nil && claims.Sub != info.Sub {
		return User{}, fail(http.StatusBadGateway, "google id token: subject is not the userinfo's")
	}

	// Authorize before creating anything, so a refused account leaves no
	// row behind. An unverified email is never enough to pass a list:
	// without that check a stranger could claim a listed address at their
	// own provider.
	isVerified := verified(info.EmailVerified)
	if !isVerified && !g.cfg.AllowUnverifiedEmail {
		return User{}, fail(http.StatusForbidden, "your Google account has no verified email address")
	}
	partnerID, err := g.cfg.Allow.Authorize(ctx, info.Email)
	switch {
	case errors.Is(err, ErrNotAllowed):
		return User{}, fail(http.StatusForbidden, ErrNotAllowed.Error())
	case err != nil:
		return User{}, err
	}

	if g.cfg.Users == nil {
		return User{Email: info.Email, Name: info.Name, PartnerID: partnerID}, nil
	}
	u, err := g.cfg.Users.UpsertOAuthUser(ctx, "google", info.Sub, info.Email, isVerified, info.Name, info.Picture)
	if err != nil {
		return User{}, err
	}
	// Stamped per sitting, not stored: a roster edit cannot retroactively
	// change what a stored user is.
	u.PartnerID = partnerID
	return u, nil
}

type idClaims struct {
	Iss   string          `json:"iss"`
	Aud   json.RawMessage `json:"aud"`
	Sub   string          `json:"sub"`
	Exp   int64           `json:"exp"`
	Nonce string          `json:"nonce"`
}

// idTokenSkew tolerates clock drift on the ID token's expiry.
const idTokenSkew = 5 * time.Minute

// checkIDToken reads the ID token the token endpoint returned and checks its
// nonce, audience, issuer and expiry. Its signature is not checked: it came
// straight from the token endpoint over TLS, which OIDC Core 3.1.3.7 allows
// in place of the signature for a confidential client.
func (g *Google) checkIDToken(raw, nonce string) (*idClaims, error) {
	if raw == "" {
		return nil, fail(http.StatusBadGateway, "google id token: none returned")
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, fail(http.StatusBadGateway, "google id token: malformed")
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil, fail(http.StatusBadGateway, "google id token: malformed")
	}
	var c idClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, fail(http.StatusBadGateway, "google id token: malformed")
	}
	if !hmac.Equal([]byte(c.Nonce), []byte(nonce)) {
		return nil, fail(http.StatusBadRequest, "google id token: nonce mismatch")
	}
	if !audience(c.Aud, g.cfg.ClientID) {
		return nil, fail(http.StatusBadGateway, "google id token: issued for another client")
	}
	okIss := false
	for _, iss := range g.ep.Issuers {
		okIss = okIss || c.Iss == iss
	}
	if !okIss {
		return nil, fail(http.StatusBadGateway, "google id token: unexpected issuer")
	}
	if time.Now().Add(-idTokenSkew).Unix() > c.Exp {
		return nil, fail(http.StatusBadGateway, "google id token: expired")
	}
	return &c, nil
}

func audience(raw json.RawMessage, clientID string) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == clientID
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		for _, a := range many {
			if a == clientID {
				return true
			}
		}
	}
	return false
}

func (g *Google) postForm(ctx context.Context, endpoint string, form url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	return g.doJSON(req, out)
}

func (g *Google) getJSON(ctx context.Context, endpoint, bearer string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", "application/json")
	return g.doJSON(req, out)
}

// maxBody caps a provider response: Google's are a few hundred bytes.
const maxBody = 1 << 20

// doJSON sends req and decodes a success body into out. Every failure names
// its own cause (tangotracker's and phototracker's version).
func (g *Google) doJSON(req *http.Request, out any) error {
	resp, err := g.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return fmt.Errorf("read response from %s: %w", req.URL.Host, err)
	}
	if len(body) == maxBody {
		return fmt.Errorf("response from %s exceeds %d bytes", req.URL.Host, maxBody)
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("decode %s response: %w", req.URL.Host, err)
	}
	return nil
}

// Routes are the paths and answers of the sign-in handlers.
//
//	gymtracker    Routes{Start: "/auth/google", Logout: "/auth/logout", AfterLogout: "/"}
//	tangotracker  Routes{Start: "/auth/google", Logout: "/auth/logout"}
//	phototracker  Routes{Start: "/auth/google/start", Logout: "/logout"}
//	videotracker  Routes{Start: "/auth/google", Logout: "/auth/logout"}
type Routes struct {
	// Start is the route that begins a sign-in.
	Start string
	// Callback defaults to "/auth/google/callback".
	Callback string
	// Logout is the POST that signs out.
	Logout string
	// AfterLogin defaults to "/", AfterLogout to "/login".
	AfterLogin, AfterLogout string
	// Fail answers a callback that signed nobody in; nil is Failure{}.Handle.
	Fail func(w http.ResponseWriter, r *http.Request, err error)
}

func (rt Routes) withDefaults() Routes {
	if rt.Callback == "" {
		rt.Callback = "/auth/google/callback"
	}
	if rt.AfterLogin == "" {
		rt.AfterLogin = "/"
	}
	if rt.AfterLogout == "" {
		rt.AfterLogout = "/login"
	}
	if rt.Fail == nil {
		rt.Fail = Failure{}.Handle
	}
	return rt
}

// Mount registers GET Start, GET Callback and POST Logout on mux (for chi,
// mount the three handlers instead).
func (g *Google) Mount(mux *http.ServeMux, rt Routes) {
	rt = rt.withDefaults()
	if rt.Start == "" || rt.Logout == "" {
		panic("google: Routes.Start and Routes.Logout are required")
	}
	mux.Handle("GET "+rt.Start, g.StartHandler())
	mux.Handle("GET "+rt.Callback, g.CallbackHandler(rt))
	mux.Handle("POST "+rt.Logout, g.LogoutHandler(rt))
}

// StartHandler begins a sign-in. A failure is written as its message with
// its status (501 when not configured), as in every app.
func (g *Google) StartHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := g.Start(w, r); err != nil {
			http.Error(w, err.Error(), HTTPStatus(err))
		}
	})
}

// CallbackHandler completes a sign-in: the session cookie and a 302 to
// AfterLogin, or rt.Fail.
func (g *Google) CallbackHandler(rt Routes) http.Handler {
	rt = rt.withDefaults()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, err := g.Complete(r.Context(), w, r)
		if err != nil {
			rt.Fail(w, r, err)
			return
		}
		if err := g.cfg.Sessions.SetCookie(w, u); err != nil {
			rt.Fail(w, r, fmt.Errorf("set session cookie: %w", err))
			return
		}
		http.Redirect(w, r, rt.AfterLogin, http.StatusFound)
	})
}

// LogoutHandler clears the session and redirects to AfterLogout. Mount it on
// POST only: a GET would let a prefetch sign the user out.
func (g *Google) LogoutHandler(rt Routes) http.Handler {
	rt = rt.withDefaults()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.cfg.Sessions.ClearCookie(w)
		http.Redirect(w, r, rt.AfterLogout, http.StatusFound)
	})
}

// Failure answers a callback that signed nobody in. The zero value writes
// every typed failure (403 included) as its message with its status, and
// logs a 500 as "auth: <err>", answering "internal error". The apps':
//
//	gymtracker    Failure{Internal: serverError}
//	tangotracker  Failure{Denied: "/login?error=denied", LogDenied: "auth: denied sign-in (not the admin, and on no partner row)", Internal: s.fail}
//	phototracker  Failure{Denied: "/login?error=", DeniedReason: true, IsDenied: isUnverified, Hide: "sign-in failed"}
//	videotracker  Failure{Denied: "/login?error=denied", LogDenied: "auth: denied sign-in"}
type Failure struct {
	// Denied is where a refused account (403) is redirected (302). Empty
	// answers a refusal like any other typed failure.
	Denied string
	// DeniedReason appends the refusal's text, query-escaped, to Denied.
	DeniedReason bool
	// IsDenied treats more errors as refusals (phototracker's
	// store.ErrUnverifiedEmail).
	IsDenied func(error) bool
	// LogDenied is logged on each refusal. Never the address.
	LogDenied string
	// Hide answers every non-refusal with this text and the error's status,
	// logging the error ("google callback: <err>"): the message of a
	// provider failure carries the provider's response body.
	Hide string
	// Internal answers a 500. Nil logs "auth: <err>" and writes
	// "internal error".
	Internal func(w http.ResponseWriter, r *http.Request, err error)
}

// Handle answers err.
func (f Failure) Handle(w http.ResponseWriter, r *http.Request, err error) {
	status := HTTPStatus(err)
	if f.Denied != "" && (status == http.StatusForbidden || (f.IsDenied != nil && f.IsDenied(err))) {
		if f.LogDenied != "" {
			log.Print(f.LogDenied)
		}
		to := f.Denied
		if f.DeniedReason {
			to += url.QueryEscape(err.Error())
		}
		http.Redirect(w, r, to, http.StatusFound)
		return
	}
	switch {
	case f.Hide != "":
		log.Printf("google callback: %v", err)
		http.Error(w, f.Hide, status)
	case status != http.StatusInternalServerError:
		http.Error(w, err.Error(), status)
	case f.Internal != nil:
		f.Internal(w, r, err)
	default:
		log.Printf("auth: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}
