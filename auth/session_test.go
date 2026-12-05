package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const testSecret = "0123456789abcdef0123456789abcdef"

func manager(t *testing.T, ttl time.Duration) *Manager {
	t.Helper()
	m, err := NewManager(SessionConfig{Secret: testSecret, Secure: true, TTL: ttl, Cookie: "bt_session"})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestSessionRoundTripAndTampering(t *testing.T) {
	m := manager(t, time.Hour)
	v, err := m.Encode(User{ID: 3, Name: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	if u, err := m.Decode(v); err != nil || u.ID != 3 || u.Name != "owner" {
		t.Fatalf("decode = %+v, %v", u, err)
	}
	other, _ := NewManager(SessionConfig{Secret: strings.Repeat("z", 32), Cookie: "bt_session"})
	if _, err := other.Decode(v); err == nil {
		t.Error("a cookie signed with another secret was accepted")
	}
	for name, bad := range map[string]string{
		"signature": v[:len(v)-2] + "xx",
		"payload":   "e30" + v[strings.IndexByte(v, '.'):], // {} under the old signature
		"no dot":    strings.ReplaceAll(v, ".", ""),
		"empty":     "",
	} {
		if _, err := m.Decode(bad); err == nil {
			t.Errorf("tampered %s accepted", name)
		}
	}
	expired := manager(t, time.Nanosecond)
	old, _ := expired.Encode(User{ID: 3})
	time.Sleep(1100 * time.Millisecond)
	if _, err := m.Decode(old); err == nil {
		t.Error("an expired session was accepted")
	}
	noUser, _ := m.seal(purposeSession, session{ExpiresAt: time.Now().Add(time.Hour).Unix()})
	if _, err := m.Decode(noUser); err == nil {
		t.Error("a session naming no user was accepted")
	}
	// A value sealed for another purpose never verifies as a session.
	cer, _ := m.seal(purposeCeremony, session{User: User{ID: 3}, ExpiresAt: time.Now().Add(time.Hour).Unix()})
	if _, err := m.Decode(cer); err == nil {
		t.Error("a ceremony-purpose value verified as a session")
	}
}

func TestCookiesAndMiddleware(t *testing.T) {
	m := manager(t, 2*time.Hour)
	rec := httptest.NewRecorder()
	if err := m.SetCookie(rec, User{ID: 1, Name: "plants"}); err != nil {
		t.Fatal(err)
	}
	c := rec.Result().Cookies()[0]
	if c.Name != "bt_session" || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" {
		t.Errorf("cookie = %+v", c)
	}
	if d := time.Until(c.Expires); d < time.Hour || d > 2*time.Hour {
		t.Errorf("cookie expires in %v", d)
	}
	var seen User
	h := m.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen, _ = UserFromContext(r.Context()) }))
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(c)
	h.ServeHTTP(httptest.NewRecorder(), r)
	if seen.ID != 1 {
		t.Errorf("middleware user = %+v", seen)
	}
	seen = User{}
	r = httptest.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: "bt_session", Value: "garbage.x"})
	h.ServeHTTP(httptest.NewRecorder(), r)
	if seen.ID != 0 {
		t.Error("a garbage cookie produced a user")
	}

	rec = httptest.NewRecorder()
	m.ClearCookie(rec)
	if c := rec.Result().Cookies()[0]; c.MaxAge >= 0 || c.Value != "" {
		t.Errorf("clear = %+v", c)
	}
	if m.TTL() != 2*time.Hour || m.CookieName() != "bt_session" {
		t.Error("accessors")
	}
}

func TestNewManagerValidates(t *testing.T) {
	if _, err := NewManager(SessionConfig{Secret: "short", Cookie: "x"}); err == nil || !strings.Contains(err.Error(), "openssl rand") {
		t.Errorf("short secret: %v", err)
	}
	if _, err := NewManager(SessionConfig{Secret: testSecret}); err == nil {
		t.Error("empty cookie name accepted")
	}
	m, err := NewManager(SessionConfig{Secret: testSecret, Cookie: "x"})
	if err != nil || m.TTL() != DefaultSessionTTL {
		t.Errorf("default TTL = %v, %v", m.TTL(), err)
	}
}
