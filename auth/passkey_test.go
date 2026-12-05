package auth_test

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/bonzofenix/appkit/auth"
	"github.com/bonzofenix/appkit/auth/authtest"
)

func TestPasskeyRegistrationAndSignIn(t *testing.T) {
	f := newApp(t, nil)
	alan := f.browser()

	if page := alan.Get("/login").Body.String(); page != "Create your passkey" {
		t.Fatalf("a fresh app's /login = %q", page)
	}
	if rec := alan.Post("/passkey/login/begin", nil); rec.Code != http.StatusConflict {
		t.Errorf("sign-in before any passkey = %d", rec.Code)
	}

	// First visit: nothing but the ceremony is needed to become the owner.
	key := f.key()
	if rec := alan.Register(key); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"redirect":"/"`) {
		t.Fatalf("first registration = %d %s", rec.Code, rec.Body)
	}
	if rec := alan.Get("/"); rec.Code != http.StatusOK || rec.Body.String() != "home of booktracker (1)" {
		t.Fatalf("after registering, / = %d %q", rec.Code, rec.Body)
	}
	if rec := alan.Get("/login"); rec.Code != http.StatusFound || rec.Header().Get("Location") != "/" {
		t.Errorf("a signed-in /login = %d -> %q, want a redirect home", rec.Code, rec.Header().Get("Location"))
	}

	// A stranger cannot register once the app has an owner, at either half.
	stranger := f.browser()
	if rec := stranger.Post("/passkey/register/begin", nil); rec.Code != http.StatusForbidden ||
		!strings.Contains(rec.Body.String(), "already has an owner") {
		t.Errorf("second registration = %d %s, want 403", rec.Code, rec.Body)
	}
	if rec := stranger.Post("/passkey/register/finish", []byte(`{}`)); rec.Code != http.StatusBadRequest {
		t.Errorf("a finish without a begin = %d, want 400", rec.Code)
	}
	if page := stranger.Get("/login").Body.String(); page != "Sign in with a passkey" {
		t.Errorf("an owned app's /login = %q", page)
	}
	var users int
	_ = f.st.DB.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&users)
	if users != 1 {
		t.Errorf("%d users, want 1", users)
	}

	// Sign out, then back in with the passkey.
	if rec := alan.Post("/logout", nil); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("logout = %d -> %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := alan.Get("/"); rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login" {
		t.Fatalf("after sign-out, / = %d -> %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := alan.SignIn(key); rec.Code != http.StatusOK {
		t.Fatalf("sign-in = %d %s", rec.Code, rec.Body)
	}
	if rec := alan.Get("/"); rec.Code != http.StatusOK {
		t.Errorf("after signing in, / = %d", rec.Code)
	}

	// Signed in, the owner can add a second passkey.
	second := f.key()
	if rec := alan.Register(second); rec.Code != http.StatusOK {
		t.Fatalf("adding a passkey = %d %s", rec.Code, rec.Body)
	}
	if a, _ := f.st.AccountByHandle(t.Context(), key.Handle); len(a.Credentials) != 2 {
		t.Errorf("owner has %d passkeys, want 2", len(a.Credentials))
	}
	if string(second.Handle) != string(key.Handle) {
		t.Error("the second passkey was given another user handle")
	}
	alan.Post("/logout", nil)
	if rec := alan.SignIn(second); rec.Code != http.StatusOK {
		t.Errorf("the second passkey cannot sign in: %d %s", rec.Code, rec.Body)
	}

	// The sign count the authenticator reported is stored.
	a, _ := f.st.AccountByHandle(t.Context(), key.Handle)
	for _, c := range a.Credentials {
		if string(c.ID) == string(second.CredID) && c.Authenticator.SignCount != second.Count {
			t.Errorf("stored sign count %d, authenticator at %d", c.Authenticator.SignCount, second.Count)
		}
	}
}

func TestACeremonyFinishesOnceAndOnlyAsItsKind(t *testing.T) {
	f := newApp(t, nil)
	_, key := f.owner()
	b := f.browser()

	begin := b.Post("/passkey/login/begin", nil)
	ceremony := b.Cookies["bt_ceremony"]
	if begin.Code != http.StatusOK || ceremony == nil {
		t.Fatalf("login begin = %d, ceremony cookie %v", begin.Code, ceremony)
	}
	if ceremony.Path != "/passkey/" || ceremony.SameSite != http.SameSiteStrictMode || !ceremony.HttpOnly {
		t.Errorf("ceremony cookie = %+v", ceremony)
	}
	answer := key.Login(begin.Body.Bytes())

	// A login ceremony cannot finish a registration.
	if rec := b.Post("/passkey/register/finish", []byte(`{}`)); rec.Code != http.StatusBadRequest {
		t.Errorf("register finish on a login ceremony = %d", rec.Code)
	}
	// ...and that attempt cleared the cookie, so the login finish fails too.
	if rec := b.Post("/passkey/login/finish", answer); rec.Code != http.StatusBadRequest {
		t.Errorf("finish after the ceremony was spent = %d", rec.Code)
	}

	// Replay: the same answer with the old cookie put back is refused, the
	// challenge having been used.
	b2 := f.browser()
	begin = b2.Post("/passkey/login/begin", nil)
	saved := b2.Cookies["bt_ceremony"]
	answer = key.Login(begin.Body.Bytes())
	if rec := b2.Post("/passkey/login/finish", answer); rec.Code != http.StatusOK {
		t.Fatalf("sign-in = %d %s", rec.Code, rec.Body)
	}
	b2.Cookies["bt_ceremony"] = saved
	delete(b2.Cookies, "bt_session")
	if rec := b2.Post("/passkey/login/finish", answer); rec.Code == http.StatusOK {
		t.Error("a replayed ceremony cookie signed in again")
	}

	// A ceremony cookie, which anyone can get from a begin, is not a session.
	b3 := f.browser()
	b3.Post("/passkey/login/begin", nil)
	b3.Cookies["bt_session"] = &http.Cookie{Name: "bt_session", Value: b3.Cookies["bt_ceremony"].Value}
	if rec := b3.Get("/"); rec.Code != http.StatusFound {
		t.Errorf("a ceremony cookie used as a session = %d", rec.Code)
	}
}

func TestAddingAPasskeyNeedsTheSameSessionAtFinish(t *testing.T) {
	f := newApp(t, nil)
	alan, _ := f.owner()
	second := f.key()
	begin := alan.Post("/passkey/register/begin", nil)
	if begin.Code != http.StatusOK {
		t.Fatalf("begin = %d", begin.Code)
	}
	ceremony := alan.Cookies["bt_ceremony"]
	// The browser signs out between begin and finish.
	thief := f.browser()
	thief.Cookies["bt_ceremony"] = ceremony
	rec := thief.Post("/passkey/register/finish", second.Register(begin.Body.Bytes()))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "Sign in again") {
		t.Errorf("finish without the begin's session = %d %s", rec.Code, rec.Body)
	}
	if a, _ := f.st.AccountByID(t.Context(), 1); len(a.Credentials) != 1 {
		t.Errorf("%d passkeys, want 1", len(a.Credentials))
	}
}

func TestAnAPITokenCannotBecomeAPasskey(t *testing.T) {
	f := newApp(t, nil)
	f.owner()
	token, err := f.st.CreateAPIToken(t.Context(), 1, "script")
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/passkey/register/begin", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	if code, _, body := f.send(r); code != http.StatusForbidden {
		t.Errorf("register begin with a token = %d %s, want 403 (the ceremonies never see token users)", code, body)
	}
}

func TestResetPasskeysReopensRegistrationAndKeepsTheOwner(t *testing.T) {
	f := newApp(t, nil)
	alan, old := f.owner()
	token, _ := f.st.CreateAPIToken(t.Context(), 1, "hermes")
	if n, err := f.st.ResetPasskeys(t.Context()); err != nil || n != 1 {
		t.Fatalf("reset = %d, %v", n, err)
	}
	// The old passkey no longer signs in, with the explanation.
	alan.Post("/logout", nil)
	if rec := alan.SignIn(old); rec.Code != http.StatusConflict {
		t.Errorf("sign-in with no passkeys = %d, want 409", rec.Code)
	}
	// Anyone may register again: the next passkey takes the owner over,
	// under the same handle, so the device replaces its stale passkey.
	fresh := f.key()
	if rec := alan.Register(fresh); rec.Code != http.StatusOK {
		t.Fatalf("registration after reset = %d %s", rec.Code, rec.Body)
	}
	if string(fresh.Handle) != string(old.Handle) {
		t.Error("registration after a reset made a new user handle")
	}
	if rec := alan.Get("/"); rec.Body.String() != "home of booktracker (1)" {
		t.Errorf("after reset the owner is %q, want user 1", rec.Body)
	}
	if rec := alan.SignIn(old); rec.Code != http.StatusUnauthorized ||
		!strings.Contains(rec.Body.String(), "passkeys were reset") {
		t.Errorf("the pre-reset passkey = %d %s, want 401", rec.Code, rec.Body)
	}
	r := httptest.NewRequest("GET", "/api/thing", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	if code, _, _ := f.send(r); code != http.StatusOK {
		t.Errorf("a token from before the reset = %d, want 200", code)
	}
}

func TestSimultaneousFirstRegistrationsHaveOneWinner(t *testing.T) {
	f := newApp(t, nil)
	const n = 6
	keys := make([]*authtest.Key, n)
	browsers := make([]*authtest.Browser, n)
	answers := make([][]byte, n)
	for i := range n {
		keys[i], browsers[i] = f.key(), f.browser()
		begin := browsers[i].Post("/passkey/register/begin", nil)
		if begin.Code != http.StatusOK {
			t.Fatalf("begin %d = %d", i, begin.Code)
		}
		answers[i] = keys[i].Register(begin.Body.Bytes())
	}
	codes := make([]int, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { codes[i] = browsers[i].Post("/passkey/register/finish", answers[i]).Code })
	}
	wg.Wait()
	won := 0
	for _, c := range codes {
		if c == http.StatusOK {
			won++
		}
	}
	var passkeys, users int
	_ = f.st.DB.QueryRow(`SELECT COUNT(*) FROM passkeys`).Scan(&passkeys)
	_ = f.st.DB.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&users)
	if won != 1 || passkeys != 1 || users != 1 {
		t.Errorf("codes %v: %d winners, %d passkeys, %d users; want 1 each", codes, won, passkeys, users)
	}
}

func TestLibraryMessages(t *testing.T) {
	f := newApp(t, func(c *auth.Config) { c.Messages = auth.LibraryMessages(auth.Messages{}) })
	f.owner()
	rec := f.browser().Post("/passkey/register/begin", nil)
	if !strings.Contains(rec.Body.String(), "This library already has an owner. Reload the page to sign in.") {
		t.Errorf("booktracker's wording lost: %s", rec.Body)
	}
}

// vector is booktracker_v016.json: what booktracker's own code wrote.
type vector struct {
	Secret         string    `json:"secret"`
	SessionCookie  string    `json:"session_cookie"`
	SessionUser    auth.User `json:"session_user"`
	CredentialJSON string    `json:"credential_json"`
	ECPrivateKey   string    `json:"ec_private_key"`
	CredentialID   string    `json:"credential_id"`
	UserHandle     string    `json:"user_handle"`
	SignCount      uint32    `json:"sign_count"`
	RPID           string    `json:"rp_id"`
	Origin         string    `json:"origin"`
}

func loadVector(t *testing.T) vector {
	t.Helper()
	raw, err := os.ReadFile("testdata/booktracker_v016.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestBooktrackersSessionCookiesStayValid(t *testing.T) {
	v := loadVector(t)
	m, err := auth.NewManager(auth.SessionConfig{Secret: v.Secret, Cookie: "bt_session"})
	if err != nil {
		t.Fatal(err)
	}
	u, err := m.Decode(v.SessionCookie)
	if err != nil || u != v.SessionUser {
		t.Fatalf("booktracker's cookie decodes to %+v, %v; want %+v", u, err, v.SessionUser)
	}
	other, _ := auth.NewManager(auth.SessionConfig{Secret: strings.Repeat("x", 32), Cookie: "bt_session"})
	if _, err := other.Decode(v.SessionCookie); err == nil {
		t.Error("a cookie verified under another secret")
	}
}

func TestPasskeysStoredByGoWebauthn016StillSignIn(t *testing.T) {
	v := loadVector(t)
	f := newApp(t, nil)
	handle, _ := base64.RawURLEncoding.DecodeString(v.UserHandle)
	credID, _ := base64.RawURLEncoding.DecodeString(v.CredentialID)
	// The rows exactly as booktracker's ClaimOwner wrote them.
	if _, err := f.st.DB.Exec(`INSERT INTO users (handle, name, created_at) VALUES (?, 'booktracker', '2026-01-02T03:04:05.123456789Z')`, handle); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.DB.Exec(`INSERT INTO passkeys (user_id, credential_id, credential, created_at) VALUES (1, ?, ?, '2026-01-02T03:04:05Z')`,
		credID, v.CredentialJSON); err != nil {
		t.Fatal(err)
	}
	der, _ := base64.StdEncoding.DecodeString(v.ECPrivateKey)
	priv, err := x509.ParseECPrivateKey(der)
	if err != nil {
		t.Fatal(err)
	}
	key := &authtest.Key{T: t, RPID: v.RPID, Origin: v.Origin, Priv: priv, CredID: credID, Handle: handle,
		Count: v.SignCount, Flags: authtest.FlagBE | authtest.FlagBS}
	b := f.browser()
	if rec := b.SignIn(key); rec.Code != http.StatusOK {
		t.Fatalf("sign-in with a v0.16 credential = %d %s", rec.Code, rec.Body)
	}
	if rec := b.Get("/"); rec.Body.String() != "home of booktracker (1)" {
		t.Errorf("signed in as %q", rec.Body)
	}
	infos, err := f.st.Passkeys(t.Context(), 1)
	if err != nil || len(infos) != 1 || !infos[0].Synced || infos[0].LastUsed.IsZero() {
		t.Errorf("passkeys after sign-in = %+v, %v", infos, err)
	}
	var raw string
	_ = f.st.DB.QueryRow(`SELECT credential FROM passkeys`).Scan(&raw)
	var c webauthn.Credential
	if err := json.Unmarshal([]byte(raw), &c); err != nil || c.Authenticator.SignCount != key.Count {
		t.Errorf("re-stored credential count %d, %v; want %d", c.Authenticator.SignCount, err, key.Count)
	}
}

func TestSessionLifetimeIsConfigurable(t *testing.T) {
	f := newApp(t, func(c *auth.Config) { c.SessionTTL = 365 * 24 * time.Hour; c.CookiePrefix = "gg" })
	b, _ := f.owner()
	c := b.Cookies["gg_session"]
	if c == nil {
		t.Fatal("no gg_session cookie")
	}
	if d := time.Until(c.Expires); d < 364*24*time.Hour {
		t.Errorf("session expires in %v, want a year", d)
	}
	if c.Path != "/" || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
		t.Errorf("session cookie = %+v", c)
	}
}
