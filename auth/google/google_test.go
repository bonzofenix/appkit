package google_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bonzofenix/appkit/auth/google"
	"github.com/bonzofenix/appkit/auth/google/googletest"
)

const secret = "test-secret-0123456789abcdef0123456789"

type offeredKey struct{}

// offered stands in for tangotracker's and phototracker's auth.OfferedToken.
func offered(ctx context.Context) bool { v, _ := ctx.Value(offeredKey{}).(bool); return v }

// users is a store's UpsertOAuthUser.
type users struct {
	mu       sync.Mutex
	calls    int
	verified bool
	sub      string
	err      error
}

func (u *users) UpsertOAuthUser(_ context.Context, provider, uid, email string, verified bool, name, _ string) (google.User, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.calls++
	u.verified, u.sub = verified, provider+":"+uid
	if u.err != nil {
		return google.User{}, u.err
	}
	return google.User{ID: 7, Email: email, Name: name}, nil
}

type roster map[string]int64

func (r roster) PartnerIDByEmail(_ context.Context, email string) (int64, error) {
	if id, ok := r["error"]; ok && id < 0 {
		return 0, errors.New("database is locked")
	}
	return r[email], nil
}

var errUnverified = errors.New("email address is not verified")

// app is one of the four apps wired the way the README says, behind an
// httptest server, with a cookie-keeping browser that does not follow
// redirects.
type app struct {
	t       *testing.T
	idp     *googletest.Server
	srv     *httptest.Server
	browser *http.Client
	g       *google.Google
	users   *users
}

type wiring struct {
	cookie  string
	cfg     func(c *google.Config)
	routes  google.Routes
	require google.Require
}

var wirings = map[string]wiring{
	"gymtracker": {
		cookie: "gt_session",
		cfg: func(c *google.Config) {
			c.Allow = google.Allow{Anyone: true}
			c.AllowUnverifiedEmail = true
		},
		routes:  google.Routes{Start: "/auth/google", Logout: "/auth/logout", AfterLogout: "/"},
		require: google.Require{Body: `{"error":"authentication required"}`},
	},
	"tangotracker": {
		cookie: "tt_session",
		cfg: func(c *google.Config) {
			c.Allow = google.Allow{Emails: []string{" Alan@Example.com "}, Partners: roster{"partner@example.com": 3}}
		},
		routes: google.Routes{Start: "/auth/google", Logout: "/auth/logout",
			Fail: google.Failure{Denied: "/login?error=denied", LogDenied: "auth: denied sign-in (not the admin, and on no partner row)"}.Handle},
		require: google.Require{TokenOffered: offered},
	},
	"phototracker": {
		cookie: "pt_session",
		cfg: func(c *google.Config) {
			c.Allow = google.Allow{Emails: google.ParseList("alan@example.com, other@example.com")}
		},
		routes: google.Routes{Start: "/auth/google/start", Logout: "/logout",
			Fail: google.Failure{Denied: "/login?error=", DeniedReason: true, Hide: "sign-in failed",
				IsDenied: func(err error) bool { return errors.Is(err, errUnverified) }}.Handle},
		require: google.Require{TokenOffered: offered},
	},
	"videotracker": {
		cookie: "vt_session",
		cfg: func(c *google.Config) {
			c.Allow = google.Allow{Emails: []string{"alan@example.com"}}
			c.Users = nil
		},
		routes:  google.Routes{Start: "/auth/google", Logout: "/auth/logout", Fail: google.Failure{Denied: "/login?error=denied", LogDenied: "auth: denied sign-in"}.Handle},
		require: google.Require{GETOnly: true, APIPrefix: "/api/"},
	},
}

func newApp(t *testing.T, name string, edit func(c *google.Config)) *app {
	t.Helper()
	w := wirings[name]
	a := &app{t: t, idp: googletest.New(t), users: &users{}}
	var h http.Handler
	a.srv = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { h.ServeHTTP(rw, r) }))
	t.Cleanup(a.srv.Close)

	s, err := google.NewSessions(google.SessionConfig{Cookie: w.cookie, Secret: secret})
	if err != nil {
		t.Fatal(err)
	}
	cfg := google.Config{ClientID: a.idp.ClientID, ClientSecret: a.idp.ClientSecret,
		RedirectURL: a.srv.URL + "/auth/google/callback", Sessions: s, Users: a.users, Endpoints: a.idp.Endpoints()}
	w.cfg(&cfg)
	if edit != nil {
		edit(&cfg)
	}
	if a.g, err = google.New(cfg); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	a.g.Mount(mux, w.routes)
	mux.HandleFunc("GET /login", func(rw http.ResponseWriter, r *http.Request) { io.WriteString(rw, "login page") })
	mux.Handle("/", w.require.Wrap(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		u, _ := google.UserFromContext(r.Context())
		_ = json.NewEncoder(rw).Encode(u)
	})))
	h = s.Middleware(mux)

	jar, _ := cookiejar.New(nil)
	a.browser = &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return a
}

type answer struct {
	status   int
	location string
	body     string
}

func (a *app) do(method, target string) answer {
	a.t.Helper()
	if strings.HasPrefix(target, "/") {
		target = a.srv.URL + target
	}
	req, _ := http.NewRequest(method, target, nil)
	resp, err := a.browser.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return answer{resp.StatusCode, resp.Header.Get("Location"), string(b)}
}

// start runs the start route and the consent screen, returning the callback
// URL the browser would follow.
func (a *app) start() string {
	a.t.Helper()
	start := a.do("GET", wirings[a.name()].routes.Start)
	if start.status != http.StatusFound {
		a.t.Fatalf("start: %+v", start)
	}
	cb, err := a.idp.Consent(start.location)
	if err != nil {
		a.t.Fatal(err)
	}
	return cb
}

func (a *app) name() string {
	for n, w := range wirings {
		if w.cookie == a.g.Sessions().CookieName() {
			return n
		}
	}
	return ""
}

func (a *app) me() (google.User, bool) {
	a.t.Helper()
	r := a.do("GET", "/me")
	if r.status != 200 {
		return google.User{}, false
	}
	var u google.User
	if err := json.Unmarshal([]byte(r.body), &u); err != nil {
		a.t.Fatalf("me: %q", r.body)
	}
	return u, true
}

func (a *app) cookie(name string) string {
	u, _ := url.Parse(a.srv.URL)
	for _, c := range a.browser.Jar.Cookies(u) {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

func TestSignIn(t *testing.T) {
	for name, want := range map[string]google.User{
		"gymtracker":   {ID: 7, Email: "alan@example.com", Name: "Alan"},
		"tangotracker": {ID: 7, Email: "alan@example.com", Name: "Alan"},
		"phototracker": {ID: 7, Email: "alan@example.com", Name: "Alan"},
		"videotracker": {Email: "alan@example.com", Name: "Alan"},
	} {
		t.Run(name, func(t *testing.T) {
			a := newApp(t, name, nil)
			if _, ok := a.me(); ok {
				t.Fatal("signed in before signing in")
			}
			cb := a.start()
			if !strings.HasPrefix(cb, a.srv.URL+"/auth/google/callback?") {
				t.Fatalf("callback %s", cb)
			}
			r := a.do("GET", cb)
			if r.status != http.StatusFound || r.location != "/" {
				t.Fatalf("callback: %+v", r)
			}
			if a.cookie(name[:2]+"_oauth_state") != "" {
				t.Error("state cookie not cleared")
			}
			u, ok := a.me()
			if !ok || u != want {
				t.Fatalf("signed in as %+v %v, want %+v", u, ok, want)
			}
			// Replaying the callback (the state is spent, the code used).
			if r := a.do("GET", cb); r.status != http.StatusBadRequest ||
				(!strings.Contains(r.body, "missing state cookie") && r.body != "sign-in failed\n") {
				t.Errorf("replayed callback: %+v", r)
			}
			// Signing out.
			r = a.do("POST", wirings[name].routes.Logout)
			wantAfter := wirings[name].routes.AfterLogout
			if wantAfter == "" {
				wantAfter = "/login"
			}
			if r.status != http.StatusFound || r.location != wantAfter {
				t.Errorf("logout: %+v", r)
			}
			if _, ok := a.me(); ok {
				t.Error("still signed in after logout")
			}
			if name != "videotracker" && (a.users.calls != 1 || a.users.sub != "google:1001" || !a.users.verified) {
				t.Errorf("upsert: %+v", a.users)
			}
		})
	}
}

func TestStateMismatch(t *testing.T) {
	a := newApp(t, "phototracker", nil)
	cb := a.start()
	u, _ := url.Parse(cb)
	q := u.Query()
	q.Set("state", "forged")
	u.RawQuery = q.Encode()
	if r := a.do("GET", u.String()); r.status != http.StatusBadRequest || r.body != "sign-in failed\n" {
		t.Errorf("forged state (phototracker hides the text): %+v", r)
	}

	v := newApp(t, "videotracker", nil)
	cb = v.start()
	u, _ = url.Parse(cb)
	q = u.Query()
	q.Set("state", "")
	u.RawQuery = q.Encode()
	if r := v.do("GET", u.String()); r.status != http.StatusBadRequest || r.body != "state mismatch\n" {
		t.Errorf("empty state: %+v", r)
	}
	// No state cookie at all: a callback this browser never started.
	other := newApp(t, "gymtracker", nil)
	other.idp = v.idp
	cb = v.start()
	if r := other.do("GET", strings.Replace(cb, v.srv.URL, other.srv.URL, 1)); r.status != http.StatusBadRequest || r.body != "missing state cookie\n" {
		t.Errorf("no state cookie: %+v", r)
	}
	if _, ok := other.me(); ok {
		t.Error("signed in without a state")
	}
}

func TestMissingCode(t *testing.T) {
	a := newApp(t, "tangotracker", nil)
	cb := a.start()
	u, _ := url.Parse(cb)
	q := u.Query()
	q.Del("code")
	q.Set("error", "access_denied")
	u.RawQuery = q.Encode()
	if r := a.do("GET", u.String()); r.status != http.StatusBadRequest || r.body != "missing code\n" {
		t.Errorf("cancelled consent: %+v", r)
	}
}

func TestDisallowedEmail(t *testing.T) {
	for name, wantLocation := range map[string]string{
		"tangotracker": "/login?error=denied",
		"videotracker": "/login?error=denied",
		"phototracker": "/login?error=" + url.QueryEscape("this account is not allowed to sign in"),
	} {
		t.Run(name, func(t *testing.T) {
			a := newApp(t, name, nil)
			a.idp.Account.Email = "stranger@example.com"
			r := a.do("GET", a.start())
			if r.status != http.StatusFound || r.location != wantLocation {
				t.Fatalf("stranger: %+v", r)
			}
			if _, ok := a.me(); ok || a.users.calls != 0 {
				t.Errorf("stranger signed in or stored: %d", a.users.calls)
			}
		})
	}
	t.Run("zero Allow admits nobody", func(t *testing.T) {
		a := newApp(t, "phototracker", func(c *google.Config) { c.Allow = google.Allow{} })
		if r := a.do("GET", a.start()); r.status != http.StatusFound || !strings.HasPrefix(r.location, "/login?error=") {
			t.Fatalf("zero allow: %+v", r)
		}
	})
	t.Run("domain", func(t *testing.T) {
		a := newApp(t, "phototracker", func(c *google.Config) { c.Allow = google.Allow{Domains: []string{"@Example.com"}} })
		a.idp.Account.Email = "Someone@example.com"
		if r := a.do("GET", a.start()); r.status != http.StatusFound || r.location != "/" {
			t.Fatalf("domain: %+v", r)
		}
		b := newApp(t, "phototracker", func(c *google.Config) { c.Allow = google.Allow{Domains: []string{"example.com"}} })
		b.idp.Account.Email = "someone@notexample.com"
		if r := b.do("GET", b.start()); r.location == "/" {
			t.Fatalf("suffix matched another domain: %+v", r)
		}
	})
	t.Run("zero Failure answers 403", func(t *testing.T) {
		a := newApp(t, "gymtracker", func(c *google.Config) {
			c.Allow = google.Allow{Emails: []string{"x@example.com"}}
			c.AllowUnverifiedEmail = false
		})
		if r := a.do("GET", a.start()); r.status != http.StatusForbidden || r.body != "this account is not allowed to sign in\n" {
			t.Fatalf("plain refusal: %+v", r)
		}
	})
}

func TestUnverifiedEmail(t *testing.T) {
	for _, v := range []any{false, "false", nil} {
		a := newApp(t, "videotracker", nil)
		a.idp.Account.EmailVerified = v
		if r := a.do("GET", a.start()); r.status != http.StatusFound || r.location != "/login?error=denied" {
			t.Errorf("email_verified=%v: %+v", v, r)
		}
	}
	a := newApp(t, "videotracker", nil)
	a.idp.Account.EmailVerified = "true" // the string form counts
	if r := a.do("GET", a.start()); r.location != "/" {
		t.Errorf(`email_verified="true": %+v`, r)
	}
	// gymtracker signs anyone in, and tells its store the address is
	// unverified so it cannot claim an existing account.
	g := newApp(t, "gymtracker", nil)
	g.idp.Account.EmailVerified = false
	if r := g.do("GET", g.start()); r.location != "/" || g.users.verified {
		t.Errorf("gym unverified: %+v %+v", r, g.users)
	}
	// phototracker's store refusal is a denial too.
	p := newApp(t, "phototracker", nil)
	p.users.err = errUnverified
	if r := p.do("GET", p.start()); r.status != http.StatusFound || r.location != "/login?error="+url.QueryEscape(errUnverified.Error()) {
		t.Errorf("photo store refusal: %+v", r)
	}
	if _, err := google.New(google.Config{Sessions: p.g.Sessions(), AllowUnverifiedEmail: true, Allow: google.Allow{Emails: []string{"a@b"}}}); err == nil {
		t.Error("AllowUnverifiedEmail accepted with an allow-list")
	}
}

func TestPartners(t *testing.T) {
	a := newApp(t, "tangotracker", nil)
	a.idp.Account.Email = "Partner@example.com"
	if r := a.do("GET", a.start()); r.location != "/" {
		t.Fatalf("partner: %+v", r)
	}
	u, _ := a.me()
	if u.PartnerID != 3 || u.IsAdmin() || !u.IsPartner() {
		t.Errorf("partner: %+v", u)
	}

	// The admin on the roster stays the admin.
	b := newApp(t, "tangotracker", func(c *google.Config) {
		c.Allow.Partners = roster{"alan@example.com": 9}
	})
	b.do("GET", b.start())
	if u, _ := b.me(); u.PartnerID != 0 || !u.IsAdmin() {
		t.Errorf("admin demoted: %+v", u)
	}

	// A roster that cannot be read refuses rather than admitting unscoped.
	c := newApp(t, "tangotracker", func(c *google.Config) { c.Allow.Partners = roster{"error": -1} })
	c.idp.Account.Email = "partner@example.com"
	if r := c.do("GET", c.start()); r.status != http.StatusInternalServerError || r.body != "internal error\n" {
		t.Errorf("roster down: %+v", r)
	}
	if _, ok := c.me(); ok || c.users.calls != 0 {
		t.Error("signed in while the roster was down")
	}

	ctx := context.Background()
	al := google.Allow{Emails: []string{"Alan@example.com"}, Partners: roster{"p@x": 4}}
	for email, want := range map[string]int64{"ALAN@example.com ": 0, "p@x": 4} {
		if id, err := al.Authorize(ctx, email); err != nil || id != want {
			t.Errorf("authorize %q: %d %v", email, id, err)
		}
	}
	if _, err := al.Authorize(ctx, ""); !errors.Is(err, google.ErrNotAllowed) || al.Allowed(ctx, "nobody@x") {
		t.Error("empty or unknown address allowed")
	}
}

func TestProviderFailures(t *testing.T) {
	cases := map[string]struct {
		edit   func(s *googletest.Server)
		status int
		body   string
	}{
		"token endpoint":  {func(s *googletest.Server) { s.TokenStatus = 400 }, 502, "google token exchange: status 400: "},
		"no access token": {func(s *googletest.Server) { s.NoAccessToken = true }, 502, "google returned no access token"},
		"userinfo":        {func(s *googletest.Server) { s.UserInfoStatus = 401 }, 502, "google userinfo: status 401: "},
		"no id token":     {func(s *googletest.Server) { s.NoIDToken = true }, 502, "google id token: none returned"},
		"nonce": {func(s *googletest.Server) {
			s.IDToken = func(c map[string]any) { c["nonce"] = "replayed" }
		}, 400, "google id token: nonce mismatch"},
		"audience": {func(s *googletest.Server) {
			s.IDToken = func(c map[string]any) { c["aud"] = "someone-else" }
		}, 502, "google id token: issued for another client"},
		"audience list": {func(s *googletest.Server) {
			s.IDToken = func(c map[string]any) { c["aud"] = []string{"x", "client-id"} }
		}, 302, ""},
		"issuer": {func(s *googletest.Server) {
			s.IDToken = func(c map[string]any) { c["iss"] = "https://evil.example" }
		}, 502, "google id token: unexpected issuer"},
		"expired": {func(s *googletest.Server) {
			s.IDToken = func(c map[string]any) { c["exp"] = 1000 }
		}, 502, "google id token: expired"},
		"subject": {func(s *googletest.Server) {
			s.IDToken = func(c map[string]any) { c["sub"] = "999" }
		}, 502, "google id token: subject is not the userinfo's"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			a := newApp(t, "tangotracker", nil)
			tc.edit(a.idp)
			r := a.do("GET", a.start())
			if r.status != tc.status || !strings.HasPrefix(r.body, tc.body) {
				t.Errorf("%d %q, want %d %q", r.status, r.body, tc.status, tc.body)
			}
			if _, ok := a.me(); ok != (tc.status == 302) {
				t.Errorf("signed in: %v", ok)
			}
		})
	}
}

func TestPKCE(t *testing.T) {
	a := newApp(t, "phototracker", nil)
	cb := a.start()
	// Another browser's sign-in: its state derives another verifier, which
	// does not match the stolen code's challenge, so the code is useless
	// without the state cookie of the browser that started it.
	jar, _ := cookiejar.New(nil)
	a.browser = &http.Client{Jar: jar, CheckRedirect: a.browser.CheckRedirect}
	mine, _ := url.Parse(a.start())
	stolen, _ := url.Parse(cb)
	q := mine.Query()
	q.Set("code", stolen.Query().Get("code"))
	mine.RawQuery = q.Encode()
	if r := a.do("GET", mine.String()); r.status != http.StatusBadGateway {
		t.Errorf("code redeemed under another state: %+v", r)
	}
	if _, ok := a.me(); ok {
		t.Error("signed in with a stolen code")
	}

	// Disabled: no challenge, no nonce, no ID token needed.
	c := newApp(t, "videotracker", func(c *google.Config) { c.DisablePKCE, c.DisableNonce = true, true })
	c.idp.NoIDToken = true
	start := c.do("GET", "/auth/google")
	if strings.Contains(start.location, "code_challenge") || strings.Contains(start.location, "nonce") {
		t.Errorf("disabled but sent: %s", start.location)
	}
	cb, _ = c.idp.Consent(start.location)
	if r := c.do("GET", cb); r.location != "/" {
		t.Errorf("without PKCE and nonce: %+v", r)
	}
}

func TestNotConfigured(t *testing.T) {
	a := newApp(t, "gymtracker", func(c *google.Config) { c.ClientSecret = "" })
	if r := a.do("GET", "/auth/google"); r.status != http.StatusNotImplemented || r.body != "Google login is not configured\n" {
		t.Errorf("start: %+v", r)
	}
	if r := a.do("GET", "/auth/google/callback?state=x&code=y"); r.status != http.StatusNotImplemented {
		t.Errorf("callback: %+v", r)
	}
}

func TestInternalFailure(t *testing.T) {
	var got error
	a := newApp(t, "gymtracker", nil)
	a.users.err = errors.New("disk full")
	// gymtracker's serverError.
	h := google.Failure{Internal: func(w http.ResponseWriter, r *http.Request, err error) {
		got = err
		http.Error(w, "Internal Server Error", 500)
	}}
	mux := http.NewServeMux()
	mux.Handle("GET /cb", a.g.CallbackHandler(google.Routes{Fail: h.Handle}))
	cb := a.start()
	u, _ := url.Parse(cb)
	req := httptest.NewRequest("GET", "/cb?"+u.RawQuery, nil)
	for _, c := range a.browser.Jar.Cookies(u) {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != 500 || rec.Body.String() != "Internal Server Error\n" || got == nil || got.Error() != "disk full" {
		t.Errorf("internal: %d %q %v", rec.Code, rec.Body.String(), got)
	}
}

func TestSessionsAndRequire(t *testing.T) {
	if _, err := google.NewSessions(google.SessionConfig{Cookie: "x_session", Secret: "short"}); err == nil {
		t.Error("short secret accepted")
	}
	if _, err := google.NewSessions(google.SessionConfig{Cookie: "x_session", Secret: "short", AllowShortSecret: true}); err != nil {
		t.Errorf("AllowShortSecret: %v", err)
	}
	if _, err := google.NewSessions(google.SessionConfig{Cookie: "x_session", AllowShortSecret: true}); err == nil {
		t.Error("empty secret accepted")
	}
	if _, err := google.NewSessions(google.SessionConfig{Secret: secret}); err == nil {
		t.Error("no cookie name accepted")
	}
	s, _ := google.NewSessions(google.SessionConfig{Cookie: "custom", Secret: secret})
	if _, err := google.New(google.Config{Sessions: s}); err == nil {
		t.Error("state cookie name invented for a cookie without _session")
	}
	if _, err := google.New(google.Config{}); err == nil {
		t.Error("no sessions accepted")
	}

	// Expired sessions are refused server-side.
	exp, _ := google.HMACCodec{Secret: []byte(secret)}.Encode(google.User{ID: 1}, time.Now().Add(-2*time.Second))
	if _, err := s.Decode(exp); err == nil {
		t.Error("expired session accepted")
	}

	// A token offered and failed: 401, not a login page.
	q := google.Require{TokenOffered: offered}
	h := q.Wrap(http.NotFoundHandler())
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/x", nil)
	h.ServeHTTP(rec, req.WithContext(context.WithValue(req.Context(), offeredKey{}, true)))
	if rec.Code != 401 || rec.Body.String() != "authentication required\n" {
		t.Errorf("offered token: %d %q", rec.Code, rec.Body.String())
	}
	// Signed in: through.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req.WithContext(google.WithUser(req.Context(), google.User{ID: 1})))
	if rec.Code != 404 {
		t.Errorf("signed in: %d", rec.Code)
	}
}
