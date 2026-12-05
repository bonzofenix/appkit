package auth_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/bonzofenix/appkit/auth"
)

func TestTokensPageMintsShowsOnceAndRevokes(t *testing.T) {
	f := newApp(t, nil)
	alan, _ := f.owner()

	rec := alan.Do(formPost("/tokens", url.Values{"label": {"  hermes  "}}))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/tokens?saved=1" {
		t.Fatalf("mint = %d -> %q", rec.Code, rec.Header().Get("Location"))
	}
	page := alan.Get("/tokens?saved=1")
	body := page.Body.String()
	if !strings.Contains(body, `notice="Saved."`) || !strings.Contains(body, "label=hermes live=true") {
		t.Fatalf("tokens page = %s", body)
	}
	if page.Header().Get("Cache-Control") != "no-store" {
		t.Error("the page showing a secret may be cached")
	}
	i := strings.Index(body, `new="`)
	token := body[i+5 : i+5+strings.Index(body[i+5:], `"`)]
	if len(token) != 43 {
		t.Fatalf("revealed token %q", token)
	}
	if again := alan.Get("/tokens").Body.String(); !strings.Contains(again, `new=""`) {
		t.Error("the token was shown twice")
	}

	// Only the hash is kept once the reveal is taken.
	var hash string
	var reveal *string
	_ = f.st.DB.QueryRow(`SELECT token_hash, reveal FROM api_tokens`).Scan(&hash, &reveal)
	if hash != auth.HashToken(token) || reveal != nil {
		t.Errorf("stored hash %q (want %q), reveal %v", hash, auth.HashToken(token), reveal)
	}

	api := func(tok string) (int, string) {
		r := httptest.NewRequest("GET", "/api/thing", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		code, _, body := f.send(r)
		return code, body
	}
	if code, body := api(token); code != http.StatusOK || body != `{"user":"booktracker","token":true}` {
		t.Fatalf("token on an API route = %d %s", code, body)
	}

	// Browser-only routes refuse tokens, minting above all.
	for _, r := range []*http.Request{
		httptest.NewRequest("GET", "/", nil),
		httptest.NewRequest("GET", "/tokens", nil),
		formPost("/tokens", url.Values{"label": {"more"}}),
		formPost("/tokens/revoke", url.Values{"id": {"1"}}),
	} {
		r.Header.Set("Authorization", "Bearer "+token)
		if code, _, _ := f.send(r); code != http.StatusUnauthorized {
			t.Errorf("token on %s %s = %d, want 401", r.Method, r.URL.Path, code)
		}
	}

	// Errors come back as notices.
	if rec := alan.Do(formPost("/tokens", url.Values{"label": {"   "}})); rec.Header().Get("Location") != "/tokens?err=empty" {
		t.Errorf("empty label -> %q", rec.Header().Get("Location"))
	}
	if !strings.Contains(alan.Get("/tokens?err=empty").Body.String(), "needs a label") {
		t.Error("no notice for an empty label")
	}
	for _, id := range []string{"x", "99"} {
		if rec := alan.Do(formPost("/tokens/revoke", url.Values{"id": {id}})); rec.Header().Get("Location") != "/tokens?err=missing" {
			t.Errorf("revoke %q -> %q", id, rec.Header().Get("Location"))
		}
	}

	if rec := alan.Do(formPost("/tokens/revoke", url.Values{"id": {"1"}})); rec.Header().Get("Location") != "/tokens?saved=1" {
		t.Fatalf("revoke -> %q", rec.Header().Get("Location"))
	}
	if code, body := api(token); code != http.StatusUnauthorized || !strings.Contains(body, `"error":"authentication required"`) {
		t.Errorf("revoked token = %d %s", code, body)
	}
	if !strings.Contains(alan.Get("/tokens").Body.String(), "label=hermes live=false") {
		t.Error("the revoked token left the list")
	}
	if code, _ := api("not-a-token"); code != http.StatusUnauthorized {
		t.Errorf("unknown token = %d", code)
	}
}

func TestAPIKeyHeaderIsOptIn(t *testing.T) {
	for _, on := range []bool{false, true} {
		f := newApp(t, func(c *auth.Config) { c.APIKey = on })
		f.owner()
		token, _ := f.st.CreateAPIToken(t.Context(), 1, "3d")
		r := httptest.NewRequest("GET", "/api/thing", nil)
		r.Header.Set("X-Api-Key", token)
		want := http.StatusUnauthorized
		if on {
			want = http.StatusOK
		}
		if code, _, _ := f.send(r); code != want {
			t.Errorf("APIKey=%v: X-Api-Key = %d, want %d", on, code, want)
		}
		// A script's cross-site-looking POST is a script, not a browser.
		r = httptest.NewRequest("POST", "/api/thing", nil)
		r.Header.Set("X-Api-Key", token)
		r.Header.Set("Origin", "https://evil.example")
		want = http.StatusForbidden
		if on {
			want = http.StatusOK
		}
		if code, _, _ := f.send(r); code != want {
			t.Errorf("APIKey=%v: POST with X-Api-Key from another origin = %d, want %d", on, code, want)
		}
	}
}

func TestACookieUserWinsOverAToken(t *testing.T) {
	f := newApp(t, nil)
	alan, _ := f.owner()
	// A second user's token, sent by the owner's signed-in browser.
	if _, err := f.st.DB.Exec(`INSERT INTO users (handle, name, created_at) VALUES (x'01', 'other', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	token, _ := f.st.CreateAPIToken(t.Context(), 2, "other's")
	alan.Header.Set("Authorization", "Bearer "+token)
	if rec := alan.Get("/api/thing"); rec.Body.String() != `{"user":"booktracker","token":false}` {
		t.Errorf("signed-in browser with another's token acts as %s", rec.Body)
	}
}

type lookupFunc func(ctx context.Context, hash string) (auth.User, error)

func (f lookupFunc) UserByAPIToken(ctx context.Context, hash string) (auth.User, error) {
	return f(ctx, hash)
}

func TestTokenMiddlewareLooksUpTheHashAndNeverRejects(t *testing.T) {
	var got string
	h := auth.TokenMiddleware(lookupFunc(func(_ context.Context, hash string) (auth.User, error) {
		got = hash
		if hash == auth.HashToken("good") {
			return auth.User{ID: 7, Name: "x"}, nil
		}
		if hash == auth.HashToken("db-down") {
			return auth.User{}, errors.New("database is locked")
		}
		return auth.User{}, auth.ErrNoSuchToken
	}))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, ok := auth.UserFromContext(r.Context())
		w.Header().Set("X-User", u.Name)
		w.Header().Set("X-Offered", map[bool]string{true: "yes", false: "no"}[auth.OfferedToken(r.Context())])
		w.Header().Set("X-Token", map[bool]string{true: "yes", false: "no"}[ok && auth.AuthedByToken(r.Context())])
	}))
	for _, c := range []struct{ header, user, offered, byToken string }{
		{"", "", "no", "no"},
		{"Bearer good", "x", "yes", "yes"},
		{"bearer   good  ", "x", "yes", "yes"},
		{"Basic good", "", "no", "no"},
		{"Bearer nope", "", "yes", "no"},
		{"Bearer db-down", "", "yes", "no"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		if c.header != "" {
			r.Header.Set("Authorization", c.header)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != 200 || rec.Header().Get("X-User") != c.user || rec.Header().Get("X-Offered") != c.offered ||
			rec.Header().Get("X-Token") != c.byToken {
			t.Errorf("%q: %d user=%q offered=%s token=%s", c.header, rec.Code, rec.Header().Get("X-User"),
				rec.Header().Get("X-Offered"), rec.Header().Get("X-Token"))
		}
	}
	if got != auth.HashToken("db-down") {
		t.Errorf("the lookup got %q, not the token's hash", got)
	}
}

func TestTokenMuxOpensOnlyHandleTokenRoutes(t *testing.T) {
	m := auth.NewTokenMux()
	ok := func(w http.ResponseWriter, r *http.Request) {}
	m.HandleFunc("GET /page", ok)
	m.HandleToken("GET /api/a", ok)
	m.HandleToken("POST /api/b", ok)
	if got := strings.Join(m.TokenPatterns(), ","); got != "GET /api/a,POST /api/b" {
		t.Errorf("TokenPatterns = %s", got)
	}
}

func TestTokenHelpers(t *testing.T) {
	if got := auth.NormaliseTokenLabel("  " + strings.Repeat("é", 90) + " "); len([]rune(got)) != auth.TokenLabelMax {
		t.Errorf("label cut to %d runes", len([]rune(got)))
	}
	a, _ := auth.NewToken()
	b, _ := auth.NewToken()
	if a == b || len(a) != 43 {
		t.Errorf("tokens %q %q", a, b)
	}
	if h := auth.HashToken("abc"); h != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Errorf("HashToken = %s", h)
	}
	for s, want := range map[string]bool{
		auth.HashToken("x"):                  true,
		strings.ToUpper(auth.HashToken("x")): true,
		"abc":                                false,
		strings.Repeat("g", 64):              false,
	} {
		if auth.ValidTokenHash(s) != want {
			t.Errorf("ValidTokenHash(%q) != %v", s, want)
		}
	}
}
