// Package sqlitestore implements auth.Store over the SQLite tables
// booktracker, plants and gigs already have: users, passkeys and api_tokens
// (see Schema). Table and column names, the credential JSON and the
// timestamp format are theirs, so switching needs no data migration.
//
// It takes an open *sql.DB and imports no driver: the app keeps opening and
// migrating its own database.
package sqlitestore

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/bonzofenix/appkit/auth"
)

// Schema creates the three tables, exactly as booktracker's, plants' and
// gigs' 0001_init.sql do. An app with its own migrations keeps them; a new
// app runs this once.
const Schema = `
CREATE TABLE IF NOT EXISTS users (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    -- The WebAuthn user handle: random bytes handed to the authenticator at
    -- registration and returned by it at sign-in. UNIQUE and never shown.
    handle     BLOB    NOT NULL UNIQUE,
    name       TEXT    NOT NULL,
    created_at TEXT    NOT NULL
);

-- One row per registered passkey. credential is the go-webauthn Credential as
-- JSON: public key, sign count, flags. Nothing secret lives here.
CREATE TABLE IF NOT EXISTS passkeys (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id BLOB    NOT NULL UNIQUE,
    credential    TEXT    NOT NULL,
    created_at    TEXT    NOT NULL,
    last_used     TEXT
);

-- API tokens: sha256 at rest, plaintext held in reveal only until the /tokens
-- page has shown it once, revoked by timestamp rather than deleted.
CREATE TABLE IF NOT EXISTS api_tokens (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    label      TEXT    NOT NULL,
    token_hash TEXT    NOT NULL UNIQUE,
    created_at TEXT    NOT NULL,
    last_used  TEXT,
    revoked_at TEXT,
    reveal     TEXT
);
CREATE INDEX IF NOT EXISTS api_tokens_live_idx ON api_tokens(token_hash) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS api_tokens_user_idx ON api_tokens(user_id, created_at DESC);
`

// ErrNotFound is returned for a user or passkey id that is not there.
var ErrNotFound = errors.New("not found")

// ErrLastPasskey is returned by RemovePasskey for the user's only passkey:
// passkeys are the only way in, so removing it would lock the owner out.
var ErrLastPasskey = errors.New("cannot remove the last passkey")

// ErrNoOwner is returned by AddAPITokenHash before anyone has registered.
var ErrNoOwner = errors.New("no owner yet: create the first passkey on /login")

// Store is auth.Store over one SQLite database.
type Store struct {
	DB *sql.DB
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

var _ auth.Store = (*Store)(nil)

// New returns a Store over db, whose tables already exist.
func New(db *sql.DB) *Store { return &Store{DB: db} }

// Migrate creates the tables if they are missing (Schema). Apps with their
// own migrations do not call it.
func (s *Store) Migrate(ctx context.Context) error {
	if _, err := s.DB.ExecContext(ctx, Schema); err != nil {
		return fmt.Errorf("auth schema: %w", err)
	}
	return nil
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// ---- passkeys -------------------------------------------------------------

// HasOwner reports whether any passkey is registered. While none is, the
// login page offers first-visit registration to anyone.
func (s *Store) HasOwner(ctx context.Context) (bool, error) {
	var ok bool
	if err := s.DB.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM passkeys)`).Scan(&ok); err != nil {
		return false, fmt.Errorf("has owner: %w", err)
	}
	return ok, nil
}

// OwnerHandle returns the user's WebAuthn handle, or nil when nobody has
// registered yet.
func (s *Store) OwnerHandle(ctx context.Context) ([]byte, error) {
	var h []byte
	err := s.DB.QueryRowContext(ctx,
		`SELECT handle FROM users ORDER BY id LIMIT 1`).Scan(&h)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("owner handle: %w", err)
	}
	return h, nil
}

// ClaimOwner saves the first passkey and returns the app's one user. On a
// fresh database it creates that user. After ResetPasskeys the user is still
// there, with their API tokens, so it is kept (under the handle the ceremony
// used, normally its own from OwnerHandle).
//
// The passkey insert is conditional on the table being empty and shares a
// transaction with the user write, so two simultaneous first registrations
// cannot both succeed, whatever the connection pool's size.
func (s *Store) ClaimOwner(ctx context.Context, handle []byte, name string, cred *webauthn.Credential) (auth.User, error) {
	raw, err := json.Marshal(cred)
	if err != nil {
		return auth.User{}, fmt.Errorf("encode passkey: %w", err)
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return auth.User{}, fmt.Errorf("claim owner: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM passkeys)`).Scan(&exists); err != nil {
		return auth.User{}, fmt.Errorf("claim owner: %w", err)
	}
	if exists {
		return auth.User{}, auth.ErrAlreadyRegistered
	}
	now := timeValue(s.now())
	var id int64
	err = tx.QueryRowContext(ctx, `
		UPDATE users SET handle = ?1, name = ?2
		WHERE id = (SELECT MIN(id) FROM users)
		RETURNING id`, handle, name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		err = tx.QueryRowContext(ctx, `
			INSERT INTO users (handle, name, created_at) VALUES (?1, ?2, ?3)
			RETURNING id`, handle, name, now).Scan(&id)
	}
	if err != nil {
		return auth.User{}, fmt.Errorf("claim owner: %w", err)
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO passkeys (user_id, credential_id, credential, created_at)
		SELECT ?1, ?2, ?3, ?4 WHERE NOT EXISTS (SELECT 1 FROM passkeys)`,
		id, cred.ID, string(raw), now)
	if err != nil {
		return auth.User{}, fmt.Errorf("save passkey: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return auth.User{}, fmt.Errorf("save passkey: %w", err)
	} else if n != 1 {
		return auth.User{}, auth.ErrAlreadyRegistered
	}
	if err := tx.Commit(); err != nil {
		return auth.User{}, fmt.Errorf("claim owner: %w", err)
	}
	return auth.User{ID: id, Name: name}, nil
}

// ResetPasskeys deletes every passkey, which reopens first-visit
// registration. The user and their API tokens stay. It returns how many
// passkeys were deleted. This is the recovery path for a lost device; see
// ResetPasskeysCommand.
func (s *Store) ResetPasskeys(ctx context.Context) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM passkeys`)
	if err != nil {
		return 0, fmt.Errorf("reset passkeys: %w", err)
	}
	return res.RowsAffected()
}

// AddPasskey registers another passkey for an existing user.
func (s *Store) AddPasskey(ctx context.Context, userID int64, cred *webauthn.Credential) error {
	raw, err := json.Marshal(cred)
	if err != nil {
		return fmt.Errorf("encode passkey: %w", err)
	}
	if _, err := s.DB.ExecContext(ctx, `
		INSERT INTO passkeys (user_id, credential_id, credential, created_at)
		VALUES (?1, ?2, ?3, ?4)`,
		userID, cred.ID, string(raw), timeValue(s.now())); err != nil {
		return fmt.Errorf("save passkey: %w", err)
	}
	return nil
}

// UpdatePasskey stores a credential's state after a sign-in -- the sign
// count and flags the authenticator reported -- and marks it used.
func (s *Store) UpdatePasskey(ctx context.Context, cred *webauthn.Credential) error {
	raw, err := json.Marshal(cred)
	if err != nil {
		return fmt.Errorf("encode passkey: %w", err)
	}
	if _, err := s.DB.ExecContext(ctx, `
		UPDATE passkeys SET credential = ?1, last_used = ?2 WHERE credential_id = ?3`,
		string(raw), timeValue(s.now()), cred.ID); err != nil {
		return fmt.Errorf("update passkey: %w", err)
	}
	return nil
}

// AccountByID loads a user with their passkeys. ErrNotFound for no such user.
func (s *Store) AccountByID(ctx context.Context, id int64) (auth.Account, error) {
	return s.account(ctx, `SELECT id, handle, name FROM users WHERE id = ?1`, id)
}

// AccountByHandle loads the user a discoverable sign-in names.
func (s *Store) AccountByHandle(ctx context.Context, handle []byte) (auth.Account, error) {
	a, err := s.account(ctx, `SELECT id, handle, name FROM users WHERE handle = ?1`, handle)
	if errors.Is(err, ErrNotFound) {
		return auth.Account{}, fmt.Errorf("%w: %w", auth.ErrUnknownAccount, err)
	}
	return a, err
}

func (s *Store) account(ctx context.Context, query string, arg any) (auth.Account, error) {
	var a auth.Account
	err := s.DB.QueryRowContext(ctx, query, arg).Scan(&a.ID, &a.Handle, &a.Name)
	if errors.Is(err, sql.ErrNoRows) {
		return auth.Account{}, ErrNotFound
	}
	if err != nil {
		return auth.Account{}, fmt.Errorf("load account: %w", err)
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT credential FROM passkeys WHERE user_id = ?1 ORDER BY id`, a.ID)
	if err != nil {
		return auth.Account{}, fmt.Errorf("load passkeys: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return auth.Account{}, fmt.Errorf("load passkeys: %w", err)
		}
		var c webauthn.Credential
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			return auth.Account{}, fmt.Errorf("decode passkey: %w", err)
		}
		a.Credentials = append(a.Credentials, c)
	}
	return a, rows.Err()
}

// PasskeyInfo is one registered passkey as a settings page lists it.
type PasskeyInfo struct {
	ID       int64
	Created  time.Time
	LastUsed time.Time // zero when never used to sign in
	// Synced is whether the authenticator reported the passkey as backed up
	// (iCloud Keychain, Google Password Manager...) rather than bound to
	// one device. The WebAuthn record holds no authenticator name.
	Synced bool
}

// Passkeys lists a user's passkeys, oldest first.
func (s *Store) Passkeys(ctx context.Context, userID int64) ([]PasskeyInfo, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, credential, created_at, last_used FROM passkeys WHERE user_id = ?1 ORDER BY id`, userID)
	if err != nil {
		return nil, fmt.Errorf("list passkeys: %w", err)
	}
	defer rows.Close()
	var out []PasskeyInfo
	for rows.Next() {
		var (
			p   PasskeyInfo
			raw string
			c   webauthn.Credential
		)
		if err := rows.Scan(&p.ID, &raw, sqliteTime{&p.Created}, sqliteTime{&p.LastUsed}); err != nil {
			return nil, fmt.Errorf("list passkeys: %w", err)
		}
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			return nil, fmt.Errorf("decode passkey: %w", err)
		}
		p.Synced = c.Flags.BackupState
		out = append(out, p)
	}
	return out, rows.Err()
}

// RemovePasskey deletes one of a user's passkeys. It refuses the last one
// (ErrLastPasskey) and reports ErrNotFound for an id that is not theirs. The
// count and the delete share a transaction.
func (s *Store) RemovePasskey(ctx context.Context, userID, id int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("remove passkey: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var n int
	var found bool
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*), COALESCE(SUM(id = ?2), 0) FROM passkeys WHERE user_id = ?1`,
		userID, id).Scan(&n, &found); err != nil {
		return fmt.Errorf("remove passkey: %w", err)
	}
	switch {
	case !found:
		return ErrNotFound
	case n <= 1:
		return ErrLastPasskey
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM passkeys WHERE id = ?1 AND user_id = ?2`, id, userID); err != nil {
		return fmt.Errorf("remove passkey: %w", err)
	}
	return tx.Commit()
}

// ---- API tokens -----------------------------------------------------------

// CreateAPIToken mints a token and returns the plaintext. It is also parked
// in the reveal column, for the /tokens page to show once after its redirect.
func (s *Store) CreateAPIToken(ctx context.Context, userID int64, label string) (string, error) {
	label = auth.NormaliseTokenLabel(label)
	if label == "" {
		return "", fmt.Errorf("create token: empty label: %w", auth.ErrBadTokenLabel)
	}
	token, err := auth.NewToken()
	if err != nil {
		return "", fmt.Errorf("create token: %w", err)
	}
	if _, err := s.DB.ExecContext(ctx, `
		INSERT INTO api_tokens (user_id, label, token_hash, created_at, reveal)
		VALUES (?1, ?2, ?3, ?4, ?5)`,
		userID, label, auth.HashToken(token), timeValue(s.now()), token); err != nil {
		return "", fmt.Errorf("create token %q: %w", label, err)
	}
	return token, nil
}

// AddAPITokenHash registers a token minted elsewhere (the Mac's staged apply
// generates its tokens and hands over only their sha256), for the owner. The
// plaintext never reaches the server. A hash already present is left alone.
func (s *Store) AddAPITokenHash(ctx context.Context, label, hash string) error {
	label = auth.NormaliseTokenLabel(label)
	if label == "" {
		return fmt.Errorf("add token: empty label: %w", auth.ErrBadTokenLabel)
	}
	if !auth.ValidTokenHash(hash) {
		return fmt.Errorf("add token: want a sha256 in hex (64 characters)")
	}
	var uid int64
	err := s.DB.QueryRowContext(ctx, `SELECT id FROM users ORDER BY id LIMIT 1`).Scan(&uid)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNoOwner
	}
	if err != nil {
		return fmt.Errorf("add token: %w", err)
	}
	if _, err := s.DB.ExecContext(ctx, `
		INSERT INTO api_tokens (user_id, label, token_hash, created_at) VALUES (?1, ?2, ?3, ?4)
		ON CONFLICT (token_hash) DO NOTHING`, uid, label, strings.ToLower(hash), timeValue(s.now())); err != nil {
		return fmt.Errorf("add token %q: %w", label, err)
	}
	return nil
}

// APITokensFor lists one user's tokens, newest first, revoked ones included.
func (s *Store) APITokensFor(ctx context.Context, userID int64) ([]auth.APIToken, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT id, label, created_at, last_used, revoked_at
		FROM api_tokens WHERE user_id = ?1
		ORDER BY created_at DESC, id DESC`, userID)
	if err != nil {
		return nil, fmt.Errorf("tokens for user %d: %w", userID, err)
	}
	defer rows.Close()
	var out []auth.APIToken
	for rows.Next() {
		var t auth.APIToken
		if err := rows.Scan(&t.ID, &t.Label, sqliteTime{&t.CreatedAt},
			sqliteTime{&t.LastUsed}, sqliteTime{&t.RevokedAt}); err != nil {
			return nil, fmt.Errorf("tokens for user %d: %w", userID, err)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// TakeTokenReveal returns the newest freshly minted plaintext and clears
// every reveal the user holds, in one transaction, so a secret is shown once.
func (s *Store) TakeTokenReveal(ctx context.Context, userID int64) (string, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("take reveal: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var token string
	err = tx.QueryRowContext(ctx, `
		SELECT reveal FROM api_tokens
		WHERE user_id = ?1 AND reveal IS NOT NULL
		ORDER BY created_at DESC, id DESC LIMIT 1`, userID).Scan(&token)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("take reveal: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE api_tokens SET reveal = NULL WHERE user_id = ?1 AND reveal IS NOT NULL`,
		userID); err != nil {
		return "", fmt.Errorf("take reveal: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("take reveal: %w", err)
	}
	return token, nil
}

// RevokeAPIToken stops a token authenticating from the next request on.
// Scoped by user, so an id alone is not authority to revoke.
func (s *Store) RevokeAPIToken(ctx context.Context, userID, id int64) error {
	res, err := s.DB.ExecContext(ctx, `
		UPDATE api_tokens SET revoked_at = ?1, reveal = NULL
		WHERE id = ?2 AND user_id = ?3 AND revoked_at IS NULL`,
		timeValue(s.now()), id, userID)
	if err != nil {
		return fmt.Errorf("revoke token %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("revoke token %d: %w", id, err)
	}
	if n == 0 {
		return fmt.Errorf("token %d: %w", id, auth.ErrNoSuchToken)
	}
	return nil
}

// UserByAPIToken resolves a live token's hash to its owner and records the
// use. auth.ErrNoSuchToken covers unknown and revoked alike. The last_used
// write is best-effort: failing to record a use is no reason to refuse.
func (s *Store) UserByAPIToken(ctx context.Context, hash string) (auth.User, error) {
	var u auth.User
	var id int64
	err := s.DB.QueryRowContext(ctx, `
		SELECT t.id, u.id, u.name
		FROM api_tokens t JOIN users u ON u.id = t.user_id
		WHERE t.token_hash = ?1 AND t.revoked_at IS NULL`,
		hash).Scan(&id, &u.ID, &u.Name)
	if errors.Is(err, sql.ErrNoRows) {
		return auth.User{}, auth.ErrNoSuchToken
	}
	if err != nil {
		return auth.User{}, fmt.Errorf("user by token: %w", err)
	}
	if _, err := s.DB.ExecContext(ctx,
		`UPDATE api_tokens SET last_used = ?1 WHERE id = ?2`,
		timeValue(s.now()), id); err != nil {
		log.Printf("token %d: recording last_used: %v", id, err)
	}
	return u, nil
}

// ---- timestamps -----------------------------------------------------------

// timeValue is how the apps write a timestamp: UTC RFC 3339 with nanoseconds.
func timeValue(t time.Time) driver.Value {
	return t.UTC().Format(time.RFC3339Nano)
}

// sqliteTime scans a nullable TEXT timestamp; NULL or "" is the zero time.
type sqliteTime struct{ t *time.Time }

func (s sqliteTime) Scan(src any) error {
	switch v := src.(type) {
	case nil:
		*s.t = time.Time{}
		return nil
	case time.Time:
		*s.t = v
		return nil
	case []byte:
		return s.parse(string(v))
	case string:
		return s.parse(v)
	default:
		return fmt.Errorf("cannot scan %T into a timestamp", src)
	}
}

func (s sqliteTime) parse(v string) error {
	if v == "" {
		*s.t = time.Time{}
		return nil
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05Z", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, v); err == nil {
			*s.t = t
			return nil
		}
	}
	return fmt.Errorf("unparseable timestamp %q", v)
}
