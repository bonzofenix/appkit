package sqlitestore_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	_ "modernc.org/sqlite"

	"github.com/bonzofenix/appkit/auth"
	"github.com/bonzofenix/appkit/auth/sqlitestore"
)

func open(t testing.TB, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+url.PathEscape(path)+
		"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(on)")
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func newStore(t testing.TB) *sqlitestore.Store {
	t.Helper()
	db := open(t, filepath.Join(t.TempDir(), "app.db"))
	t.Cleanup(func() { db.Close() })
	st := sqlitestore.New(db)
	if err := st.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(t.Context()); err != nil {
		t.Fatalf("Migrate is not idempotent: %v", err)
	}
	return st
}

func cred(id string, synced bool) *webauthn.Credential {
	c := &webauthn.Credential{ID: []byte(id), PublicKey: []byte("pk-" + id)}
	c.Flags.BackupState = synced
	return c
}

func TestOwnerLifecycle(t *testing.T) {
	ctx := t.Context()
	st := newStore(t)
	clock := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	st.Now = func() time.Time { return clock }

	if has, _ := st.HasOwner(ctx); has {
		t.Fatal("fresh store has an owner")
	}
	if h, err := st.OwnerHandle(ctx); h != nil || err != nil {
		t.Fatalf("fresh handle = %v, %v", h, err)
	}
	u, err := st.ClaimOwner(ctx, []byte("handle-1"), "plants", cred("a", true))
	if err != nil || u.ID != 1 || u.Name != "plants" {
		t.Fatalf("claim = %+v, %v", u, err)
	}
	if _, err := st.ClaimOwner(ctx, []byte("handle-2"), "plants", cred("b", false)); !errors.Is(err, auth.ErrAlreadyRegistered) {
		t.Errorf("second claim = %v", err)
	}
	if err := st.AddPasskey(ctx, 1, cred("b", false)); err != nil {
		t.Fatal(err)
	}
	a, err := st.AccountByHandle(ctx, []byte("handle-1"))
	if err != nil || a.ID != 1 || len(a.Credentials) != 2 {
		t.Fatalf("account = %+v, %v", a, err)
	}
	if _, err := st.AccountByHandle(ctx, []byte("nope")); !errors.Is(err, auth.ErrUnknownAccount) {
		t.Errorf("unknown handle = %v", err)
	}
	if _, err := st.AccountByID(ctx, 9); !errors.Is(err, sqlitestore.ErrNotFound) {
		t.Errorf("unknown id = %v", err)
	}

	clock = clock.Add(time.Hour)
	c := cred("a", true)
	c.Authenticator.SignCount = 9
	if err := st.UpdatePasskey(ctx, c); err != nil {
		t.Fatal(err)
	}
	list, err := st.Passkeys(ctx, 1)
	if err != nil || len(list) != 2 {
		t.Fatalf("passkeys = %+v, %v", list, err)
	}
	if !list[0].Synced || list[1].Synced || !list[0].LastUsed.Equal(clock) || !list[1].LastUsed.IsZero() ||
		!list[1].Created.Equal(clock.Add(-time.Hour)) {
		t.Errorf("passkeys = %+v", list)
	}
	// The timestamps are the apps' format: UTC RFC 3339.
	var created string
	_ = st.DB.QueryRow(`SELECT created_at FROM users`).Scan(&created)
	if created != "2026-12-05T10:00:00Z" {
		t.Errorf("created_at stored as %q", created)
	}

	if err := st.RemovePasskey(ctx, 1, 99); !errors.Is(err, sqlitestore.ErrNotFound) {
		t.Errorf("remove unknown = %v", err)
	}
	if err := st.RemovePasskey(ctx, 1, list[1].ID); err != nil {
		t.Fatal(err)
	}
	if err := st.RemovePasskey(ctx, 1, list[0].ID); !errors.Is(err, sqlitestore.ErrLastPasskey) {
		t.Errorf("remove last = %v", err)
	}

	// Reset keeps the user; a new claim takes it over under the given handle.
	tok, _ := st.CreateAPIToken(ctx, 1, "kept")
	if n, err := st.ResetPasskeys(ctx); n != 1 || err != nil {
		t.Fatalf("reset = %d, %v", n, err)
	}
	if h, _ := st.OwnerHandle(ctx); string(h) != "handle-1" {
		t.Errorf("handle after reset = %q", h)
	}
	if u, err := st.ClaimOwner(ctx, []byte("handle-1"), "plants", cred("c", false)); err != nil || u.ID != 1 {
		t.Errorf("reclaim = %+v, %v", u, err)
	}
	if u, err := st.UserByAPIToken(ctx, auth.HashToken(tok)); err != nil || u.ID != 1 {
		t.Errorf("token after reset = %+v, %v", u, err)
	}
}

func TestTokens(t *testing.T) {
	ctx := t.Context()
	st := newStore(t)
	if err := st.AddAPITokenHash(ctx, "early", auth.HashToken("x")); !errors.Is(err, sqlitestore.ErrNoOwner) {
		t.Errorf("token before an owner = %v", err)
	}
	st.ClaimOwner(ctx, []byte("h"), "gigs", cred("a", false))
	st.DB.Exec(`INSERT INTO users (handle, name, created_at) VALUES ('h2', 'other', '2026-01-01T00:00:00Z')`)

	if _, err := st.CreateAPIToken(ctx, 1, " \t "); !errors.Is(err, auth.ErrBadTokenLabel) {
		t.Errorf("blank label = %v", err)
	}
	t1, _ := st.CreateAPIToken(ctx, 1, "one")
	t2, _ := st.CreateAPIToken(ctx, 1, "two")
	other, _ := st.CreateAPIToken(ctx, 2, "other")

	// Newest reveal wins; every reveal is forgotten at once.
	if got, _ := st.TakeTokenReveal(ctx, 1); got != t2 {
		t.Errorf("reveal = %q, want the newest", got)
	}
	if got, _ := st.TakeTokenReveal(ctx, 1); got != "" {
		t.Errorf("second reveal = %q", got)
	}
	if got, _ := st.TakeTokenReveal(ctx, 2); got != other {
		t.Error("one user's reveal took another's")
	}
	var plaintexts int
	st.DB.QueryRow(`SELECT COUNT(*) FROM api_tokens WHERE reveal IS NOT NULL OR token_hash IN (?, ?, ?)`, t1, t2, other).Scan(&plaintexts)
	if plaintexts != 0 {
		t.Errorf("%d rows still hold a plaintext", plaintexts)
	}

	list, _ := st.APITokensFor(ctx, 1)
	if len(list) != 2 || list[0].Label != "two" || !list[0].Live() || list[0].Used() {
		t.Fatalf("list = %+v", list)
	}
	if u, err := st.UserByAPIToken(ctx, auth.HashToken(t1)); err != nil || u.Name != "gigs" {
		t.Errorf("lookup = %+v, %v", u, err)
	}
	if list, _ = st.APITokensFor(ctx, 1); !list[1].Used() {
		t.Error("a use was not recorded")
	}
	if _, err := st.UserByAPIToken(ctx, auth.HashToken("nope")); !errors.Is(err, auth.ErrNoSuchToken) {
		t.Errorf("unknown = %v", err)
	}

	// Revoking is scoped by user and happens once.
	otherID := int64(3)
	if err := st.RevokeAPIToken(ctx, 1, otherID); !errors.Is(err, auth.ErrNoSuchToken) {
		t.Errorf("revoking another's token = %v", err)
	}
	if err := st.RevokeAPIToken(ctx, 1, list[1].ID); err != nil {
		t.Fatal(err)
	}
	if err := st.RevokeAPIToken(ctx, 1, list[1].ID); !errors.Is(err, auth.ErrNoSuchToken) {
		t.Errorf("revoke twice = %v", err)
	}
	if _, err := st.UserByAPIToken(ctx, auth.HashToken(t1)); !errors.Is(err, auth.ErrNoSuchToken) {
		t.Errorf("revoked lookup = %v", err)
	}

	// Hashes minted elsewhere.
	h := strings.ToUpper(auth.HashToken("from-the-mac"))
	if err := st.AddAPITokenHash(ctx, "mac", h); err != nil {
		t.Fatal(err)
	}
	if err := st.AddAPITokenHash(ctx, "mac again", h); err != nil {
		t.Errorf("a repeated hash = %v", err)
	}
	if u, err := st.UserByAPIToken(ctx, auth.HashToken("from-the-mac")); err != nil || u.ID != 1 {
		t.Errorf("added hash lookup = %+v, %v", u, err)
	}
	for _, bad := range []string{"", "abc", strings.Repeat("z", 64)} {
		if err := st.AddAPITokenHash(ctx, "x", bad); err == nil {
			t.Errorf("hash %q accepted", bad)
		}
	}
	if err := st.AddAPITokenHash(ctx, " ", auth.HashToken("y")); !errors.Is(err, auth.ErrBadTokenLabel) {
		t.Errorf("blank label = %v", err)
	}
}

func TestCommands(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "app.db")
	opener := func(_ context.Context, p string) (*sql.DB, func(), error) {
		db := open(t, p)
		if err := sqlitestore.New(db).Migrate(ctx); err != nil {
			return nil, nil, err
		}
		return db, func() { db.Close() }, nil
	}
	var out bytes.Buffer
	if err := sqlitestore.ResetPasskeysCommand(ctx, &out, path, opener); err == nil || !strings.Contains(err.Error(), "DB_PATH") {
		t.Errorf("reset on a missing file = %v", err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("the missing database was created")
	}
	db, closeDB, _ := opener(ctx, path)
	st := sqlitestore.New(db)
	st.ClaimOwner(ctx, []byte("h"), "plants", cred("a", false))
	closeDB()

	if err := sqlitestore.AddTokenCommand(ctx, &out, path, opener, []string{"one"}, "plants add-token LABEL SHA256"); err == nil ||
		err.Error() != "usage: plants add-token LABEL SHA256" {
		t.Errorf("one arg = %v", err)
	}
	if err := sqlitestore.AddTokenCommand(ctx, &out, path, opener, []string{"mac", auth.HashToken("t")}, "u"); err != nil {
		t.Fatal(err)
	}
	if err := sqlitestore.ResetPasskeysCommand(ctx, &out, path, opener); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{`token "mac" registered (revoke it on /tokens)`, "Deleted 1 passkey(s) from " + path,
		"Registration is open again", "API tokens still work"} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q:\n%s", want, got)
		}
	}
}

// The tables an app created with its own 0001_init.sql (booktracker's,
// without IF NOT EXISTS) work unchanged, and Migrate leaves them alone.
func TestAppsOwnSchemaWorks(t *testing.T) {
	db := open(t, filepath.Join(t.TempDir(), "book.db"))
	defer db.Close()
	ddl := strings.ReplaceAll(strings.ReplaceAll(sqlitestore.Schema, "IF NOT EXISTS ", ""), "-- ", "-- app: ")
	if _, err := db.Exec(ddl); err != nil {
		t.Fatal(err)
	}
	st := sqlitestore.New(db)
	if err := st.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimOwner(t.Context(), []byte("h"), "booktracker", cred("a", false)); err != nil {
		t.Fatal(err)
	}
}
