package auth_test

import (
	"database/sql"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/bonzofenix/appkit/auth"
	"github.com/bonzofenix/appkit/auth/authtest"
	"github.com/bonzofenix/appkit/auth/sqlitestore"
)

const secret = "0123456789abcdef0123456789abcdef"

// openDB opens a fresh SQLite file the way the apps do (WAL, busy timeout,
// foreign keys) and creates the auth tables.
func openDB(t testing.TB) *sql.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "app.db")
	db, err := sql.Open("sqlite", "file:"+url.PathEscape(path)+
		"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(on)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := sqlitestore.New(db).Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	return db
}

// app is a minimal app wired the way booktracker's Routes is.
type app struct {
	t  testing.TB
	st *sqlitestore.Store
	a  *auth.Auth
	h  http.Handler
}

func newApp(t testing.TB, mod func(*auth.Config)) *app {
	t.Helper()
	st := sqlitestore.New(openDB(t))
	cfg := auth.Config{
		Name: "booktracker", RPID: "localhost", Origin: "http://localhost",
		Secret: secret, CookiePrefix: "bt",
		RenderLogin: func(w http.ResponseWriter, r *http.Request, p auth.LoginPage) {
			if p.HasOwner {
				fmt.Fprint(w, "Sign in with a passkey")
			} else {
				fmt.Fprint(w, "Create your passkey")
			}
		},
		RenderTokens: func(w http.ResponseWriter, r *http.Request, p auth.TokensPage) {
			fmt.Fprintf(w, "user=%s notice=%q error=%q new=%q\n", p.User.Name, p.Notice, p.Error, p.NewToken)
			for _, tk := range p.Tokens {
				fmt.Fprintf(w, "token id=%d label=%s live=%v\n", tk.ID, tk.Label, tk.Live())
			}
		},
	}
	if mod != nil {
		mod(&cfg)
	}
	a, err := auth.New(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	protected := auth.NewTokenMux()
	protected.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		u, _ := auth.UserFromContext(r.Context())
		fmt.Fprintf(w, "home of %s (%d)", u.Name, u.ID)
	})
	protected.HandleFunc("POST /things", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "posted") })
	protected.HandleToken("GET /api/thing", func(w http.ResponseWriter, r *http.Request) {
		u, _ := auth.UserFromContext(r.Context())
		fmt.Fprintf(w, `{"user":%q,"token":%v}`, u.Name, auth.AuthedByToken(r.Context()))
	})
	protected.HandleToken("POST /api/thing", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"ok":true}`) })
	a.TokenRoutes(protected)
	mux := http.NewServeMux()
	mux.Handle("/", a.Protect(protected))
	a.Routes(mux)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") })
	return &app{t: t, st: st, a: a, h: a.Handler(mux)}
}

func (f *app) browser() *authtest.Browser { return authtest.NewBrowser(f.h) }

func (f *app) key() *authtest.Key { return authtest.NewKey(f.t, "localhost", "http://localhost") }

// owner registers a first passkey and returns the signed-in browser.
func (f *app) owner() (*authtest.Browser, *authtest.Key) {
	f.t.Helper()
	b, k := f.browser(), f.key()
	if rec := b.Register(k); rec.Code != http.StatusOK {
		f.t.Fatalf("first registration = %d %s", rec.Code, rec.Body)
	}
	return b, k
}

func (f *app) send(r *http.Request) (int, http.Header, string) {
	rec := authtest.NewBrowser(f.h).Do(r)
	return rec.Code, rec.Header(), rec.Body.String()
}

func formPost(path string, form url.Values) *http.Request {
	r, _ := http.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}
