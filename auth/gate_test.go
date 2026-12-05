package auth_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bonzofenix/appkit/auth"
)

func TestRequireAuthRedirectsBrowsersAndRefusesScripts(t *testing.T) {
	h := auth.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	for _, c := range []struct {
		method, path, auth string
		want               int
		body               string
	}{
		{"GET", "/", "", http.StatusFound, ""},
		{"HEAD", "/books/1", "", http.StatusFound, ""},
		{"POST", "/settings", "", http.StatusUnauthorized, "authentication required\n"},
		{"GET", "/api/books", "", http.StatusUnauthorized, auth.DefaultJSONBody + "\n"},
		{"POST", "/api/books", "", http.StatusUnauthorized, auth.DefaultJSONBody + "\n"},
		{"GET", "/", "Bearer nope", http.StatusFound, ""}, // RequireAuth alone: no token middleware ran
	} {
		r := httptest.NewRequest(c.method, c.path, nil)
		if c.auth != "" {
			r.Header.Set("Authorization", c.auth)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != c.want || (c.body != "" && rec.Body.String() != c.body) {
			t.Errorf("%s %s = %d %q, want %d %q", c.method, c.path, rec.Code, rec.Body, c.want, c.body)
		}
		if c.want == http.StatusFound && rec.Header().Get("Location") != "/login" {
			t.Errorf("%s %s -> %q", c.method, c.path, rec.Header().Get("Location"))
		}
	}
}

func TestATokenOfferedIsAlwaysA401(t *testing.T) {
	f := newApp(t, nil)
	f.owner()
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer nope")
	if code, _, body := f.send(r); code != http.StatusUnauthorized || body != "authentication required\n" {
		t.Errorf("bad token on a page = %d %q, want a 401 rather than the sign-in page", code, body)
	}
}

func TestGateVariants(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	// plants and gigs: {"ok":false,...}; gigs: player JSON paths and fetches get 401s.
	gigs := auth.Gate{
		JSONBody:       auth.OKFalseJSONBody,
		NavigationOnly: true,
		JSONPath: func(p string) bool {
			return strings.HasPrefix(p, "/api/") || p == "/manifest" || p == "/select" || p == "/lyrics.json"
		},
	}.Wrap(ok)
	for _, c := range []struct {
		path, mode string
		want       int
		json       bool
	}{
		{"/", "", http.StatusFound, false},
		{"/", "navigate", http.StatusFound, false},
		{"/", "cors", http.StatusUnauthorized, false},
		{"/audio/x.mp3", "no-cors", http.StatusUnauthorized, false},
		{"/manifest", "", http.StatusUnauthorized, true},
		{"/api/gigs", "navigate", http.StatusUnauthorized, true},
	} {
		r := httptest.NewRequest("GET", c.path, nil)
		if c.mode != "" {
			r.Header.Set("Sec-Fetch-Mode", c.mode)
		}
		rec := httptest.NewRecorder()
		gigs.ServeHTTP(rec, r)
		if rec.Code != c.want {
			t.Errorf("gigs GET %s (%s) = %d, want %d", c.path, c.mode, rec.Code, c.want)
		}
		if c.json {
			var v map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || v["ok"] != false ||
				rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Content-Type") != "application/json" {
				t.Errorf("gigs %s 401 = %q %v", c.path, rec.Body, rec.Header())
			}
		}
	}

	rec := httptest.NewRecorder()
	auth.Gate{LoginPath: "/signin", Base: "/plants"}.Wrap(ok).ServeHTTP(rec, httptest.NewRequest("GET", "/x", nil))
	if rec.Header().Get("Location") != "/plants/signin" {
		t.Errorf("based gate -> %q", rec.Header().Get("Location"))
	}
}

func TestSameOrigin(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	plain := auth.SameOrigin{Origin: "https://books.example"}.Wrap(ok)
	var refused string
	jsonRefuse := auth.SameOrigin{Origin: "https://books.example", Refuse: func(w http.ResponseWriter, r *http.Request, msg string) {
		refused = msg
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
	}}.Wrap(ok)
	for _, c := range []struct {
		method, site, origin, auth string
		want                       int
	}{
		{"GET", "cross-site", "https://evil.example", "", http.StatusNoContent},
		{"HEAD", "cross-site", "", "", http.StatusNoContent},
		{"OPTIONS", "cross-site", "", "", http.StatusNoContent},
		{"POST", "", "", "", http.StatusNoContent},
		{"POST", "same-origin", "https://books.example", "", http.StatusNoContent},
		{"POST", "none", "", "", http.StatusNoContent},
		{"POST", "same-site", "", "", http.StatusForbidden},
		{"POST", "cross-site", "", "", http.StatusForbidden},
		{"POST", "", "https://evil.example", "", http.StatusForbidden},
		{"DELETE", "", "https://evil.example", "", http.StatusForbidden},
		{"POST", "cross-site", "https://evil.example", "Bearer x", http.StatusNoContent},
	} {
		r := httptest.NewRequest(c.method, "/x", nil)
		if c.site != "" {
			r.Header.Set("Sec-Fetch-Site", c.site)
		}
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		if c.auth != "" {
			r.Header.Set("Authorization", c.auth)
		}
		rec := httptest.NewRecorder()
		plain.ServeHTTP(rec, r)
		if rec.Code != c.want {
			t.Errorf("%s site=%q origin=%q auth=%q = %d, want %d", c.method, c.site, c.origin, c.auth, rec.Code, c.want)
		}
	}
	r := httptest.NewRequest("POST", "/x", nil)
	r.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	jsonRefuse.ServeHTTP(rec, r)
	if rec.Code != http.StatusForbidden || refused != auth.CrossOriginRefused || rec.Header().Get("Content-Type") != "application/json" {
		t.Errorf("custom refusal = %d %q", rec.Code, refused)
	}
	// No configured origin: only Sec-Fetch-Site is checked.
	rec = httptest.NewRecorder()
	auth.SameOrigin{}.Wrap(ok).ServeHTTP(rec, r)
	if rec.Code != http.StatusNoContent {
		t.Errorf("no origin configured = %d", rec.Code)
	}
}

func TestSameOriginGuardsTheWholeApp(t *testing.T) {
	f := newApp(t, nil)
	alan, _ := f.owner()
	alan.Header.Set("Sec-Fetch-Site", "same-site") // a sibling *.bonzocorp.com app
	for _, path := range []string{"/things", "/logout", "/tokens", "/passkey/register/begin"} {
		if rec := alan.Post(path, nil); rec.Code != http.StatusForbidden {
			t.Errorf("same-site POST %s = %d, want 403", path, rec.Code)
		}
	}
}

func TestBaseWithoutAResponseRewriter(t *testing.T) {
	f := newApp(t, func(c *auth.Config) { c.Base = "/books" })
	b, _ := f.owner()
	if c := b.Cookies["bt_session"]; c == nil || c.Path != "/books" {
		t.Errorf("session cookie %+v, want Path=/books", c)
	}
	begin := b.Post("/passkey/login/begin", nil)
	if c := b.Cookies["bt_ceremony"]; begin.Code != 200 || c == nil || c.Path != "/books/passkey/" {
		t.Errorf("ceremony cookie %+v", c)
	}
	if rec := b.Post("/logout", nil); rec.Header().Get("Location") != "/books/login" {
		t.Errorf("logout -> %q", rec.Header().Get("Location"))
	}
	if rec := b.Get("/"); rec.Header().Get("Location") != "/books/login" {
		t.Errorf("signed out / -> %q", rec.Header().Get("Location"))
	}
}

func TestNewRefusesWeakConfig(t *testing.T) {
	st := newApp(t, nil).st
	for name, c := range map[string]auth.Config{
		"short secret": {Name: "x", Secret: "short", CookiePrefix: "x"},
		"no prefix":    {Name: "x", Secret: secret},
		"no name":      {Secret: secret, CookiePrefix: "x"},
		"negative ttl": {Name: "x", Secret: secret, CookiePrefix: "x", SessionTTL: -time.Hour},
	} {
		if _, err := auth.New(c, st); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := auth.New(auth.Config{Name: "x", Secret: secret, CookiePrefix: "x"}, nil); err == nil {
		t.Error("nil store accepted")
	}
}

func TestRoutesWithoutRenderersLeaveThePagesToTheApp(t *testing.T) {
	f := newApp(t, func(c *auth.Config) { c.RenderLogin = nil; c.RenderTokens = nil })
	b, _ := f.owner()
	if rec := b.Get("/tokens"); rec.Code != http.StatusNotFound {
		t.Errorf("/tokens without RenderTokens = %d", rec.Code)
	}
	if rec := f.browser().Get("/login"); rec.Code != http.StatusFound {
		t.Errorf("/login without RenderLogin = %d (falls to the gate)", rec.Code)
	}
}
