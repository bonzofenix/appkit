package google_test

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/bonzofenix/appkit/auth/google"
)

// vector is what testdata/vectorgen/gen.sh recorded from an app's own
// internal/auth at origin/main.
type vector struct {
	App           string          `json:"app"`
	Commit        string          `json:"commit"`
	Secret        string          `json:"secret"`
	Value         string          `json:"value"`
	User          json.RawMessage `json:"user"`
	SetCookie     []string        `json:"set_cookie"`
	ClearCookie   []string        `json:"clear_cookie"`
	StartStatus   int             `json:"start_status"`
	StartLocation string          `json:"start_location"`
	StartCookie   []string        `json:"start_set_cookie"`
	Require       []struct {
		Method, Path, Location, Body, ContentType string
		Status                                    int
	} `json:"require"`
}

// appSpec is how each app configures this package (the README's adoption
// notes).
type appSpec struct {
	cookie  string
	require google.Require
	// token is phototracker's RequireToken.
	token google.Require
}

var apps = map[string]appSpec{
	"gymtracker":   {cookie: "gt_session", require: google.Require{Body: `{"error":"authentication required"}`}},
	"tangotracker": {cookie: "tt_session", require: google.Require{TokenOffered: offered}},
	"phototracker": {cookie: "pt_session", require: google.Require{TokenOffered: offered}, token: google.Require{Never: true}},
	"videotracker": {cookie: "vt_session", require: google.Require{GETOnly: true, APIPrefix: "/api/"}},
}

func loadVector(t *testing.T, app string) vector {
	t.Helper()
	b, err := os.ReadFile("testdata/" + app + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

var expiresAttr = regexp.MustCompile(`Expires=[^;]*; `)

// cookieShape drops the value and the Expires date, which depend on when
// the cookie was made.
func cookieShape(line string) string {
	name, rest, _ := strings.Cut(line, "=")
	_, attrs, _ := strings.Cut(rest, ";")
	return name + "=<v>;" + expiresAttr.ReplaceAllString(attrs, "Expires=<t>; ")
}

// TestAppSessionVectors: a cookie each app issued is accepted, carries the
// same user, and re-encodes to the same bytes; the cookies' attributes,
// the start redirect and the gate's answers are the app's.
func TestAppSessionVectors(t *testing.T) {
	for app, spec := range apps {
		t.Run(app, func(t *testing.T) {
			v := loadVector(t, app)
			s, err := google.NewSessions(google.SessionConfig{Cookie: spec.cookie, Secret: v.Secret, Secure: true})
			if err != nil {
				t.Fatal(err)
			}

			// The app's cookie decodes to the app's user.
			u, err := s.Decode(v.Value)
			if err != nil {
				t.Fatalf("decode %s's cookie: %v", app, err)
			}
			var want google.User
			if err := json.Unmarshal(v.User, &want); err != nil {
				t.Fatal(err)
			}
			if u != want {
				t.Errorf("user: %+v, want %+v", u, want)
			}

			// Re-encoding with the same expiry gives the same bytes.
			payload, _ := base64.RawURLEncoding.DecodeString(v.Value[:strings.LastIndexByte(v.Value, '.')])
			var p struct {
				Exp int64 `json:"exp"`
			}
			_ = json.Unmarshal(payload, &p)
			again, err := google.HMACCodec{Secret: []byte(v.Secret)}.Encode(u, time.Unix(p.Exp, 0))
			if err != nil || again != v.Value {
				t.Errorf("re-encoded:\n%s\nwant\n%s", again, v.Value)
			}

			// Another secret, or a flipped byte, is refused.
			other, _ := google.NewSessions(google.SessionConfig{Cookie: spec.cookie, Secret: strings.Repeat("x", 32)})
			if _, err := other.Decode(v.Value); err == nil {
				t.Error("cookie verified under another secret")
			}
			if _, err := s.Decode(v.Value[:len(v.Value)-1] + "A"); err == nil && !strings.HasSuffix(v.Value, "A") {
				t.Error("tampered signature verified")
			}

			// Set-Cookie and the clearing line are the app's.
			rec := httptest.NewRecorder()
			if err := s.SetCookie(rec, u); err != nil {
				t.Fatal(err)
			}
			if got, want := cookieShape(rec.Header().Get("Set-Cookie")), cookieShape(v.SetCookie[0]); got != want {
				t.Errorf("Set-Cookie: %s, want %s", got, want)
			}
			rec = httptest.NewRecorder()
			s.ClearCookie(rec)
			if got := rec.Header().Get("Set-Cookie"); got != v.ClearCookie[0] {
				t.Errorf("clear: %s, want %s", got, v.ClearCookie[0])
			}

			// The start redirect: same status, same parameters (plus PKCE and
			// the nonce), same state cookie.
			g, err := google.New(google.Config{ClientID: "cid", ClientSecret: "cs", RedirectURL: "https://app.example/auth/google/callback",
				Sessions: s, Allow: google.Allow{Anyone: true}})
			if err != nil {
				t.Fatal(err)
			}
			rec = httptest.NewRecorder()
			g.StartHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/auth/google", nil))
			if rec.Code != v.StartStatus {
				t.Errorf("start status %d, want %d", rec.Code, v.StartStatus)
			}
			gotURL, _ := url.Parse(rec.Header().Get("Location"))
			wantURL, _ := url.Parse(v.StartLocation)
			if gotURL.Host+gotURL.Path != wantURL.Host+wantURL.Path {
				t.Errorf("auth endpoint %s, want %s", gotURL, wantURL)
			}
			gq, wq := gotURL.Query(), wantURL.Query()
			for k := range wq {
				if k != "state" && gq.Get(k) != wq.Get(k) {
					t.Errorf("auth URL %s=%q, want %q", k, gq.Get(k), wq.Get(k))
				}
			}
			if gq.Get("code_challenge_method") != "S256" || gq.Get("code_challenge") == "" || gq.Get("nonce") == "" {
				t.Errorf("no PKCE or nonce: %s", gotURL)
			}
			gotState := cookieShape(rec.Header().Get("Set-Cookie"))
			wantState := cookieShape(v.StartCookie[0])
			if app == "videotracker" {
				// videotracker's state cookie said Max-Age=600, the others an
				// Expires ten minutes out: both last ten minutes.
				wantState = strings.Replace(wantState, "Max-Age=600; ", "Expires=<t>; ", 1)
			}
			if gotState != wantState {
				t.Errorf("state cookie %s, want %s", gotState, wantState)
			}
			if st := strings.TrimPrefix(strings.Split(rec.Header().Get("Set-Cookie"), ";")[0], spec.cookie[:3]+"oauth_state="); st != gq.Get("state") {
				t.Errorf("state cookie %q is not the URL's state %q", st, gq.Get("state"))
			}

			// The gate answers as the app's RequireAuth did.
			for _, rq := range v.Require {
				q := spec.require
				method := rq.Method
				if method == "GET(token)" {
					q, method = spec.token, "GET"
				}
				rec := httptest.NewRecorder()
				q.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(rec, httptest.NewRequest(method, rq.Path, nil))
				if rec.Code != rq.Status || rec.Header().Get("Location") != rq.Location || rec.Body.String() != rq.Body ||
					rec.Header().Get("Content-Type") != rq.ContentType {
					t.Errorf("%s %s: %d %q %q %q, want %d %q %q %q", rq.Method, rq.Path, rec.Code, rec.Header().Get("Location"),
						rec.Body.String(), rec.Header().Get("Content-Type"), rq.Status, rq.Location, rq.Body, rq.ContentType)
				}
			}
		})
	}
}
