package sqlitestore

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"os"
)

// Opener opens and migrates the app's database at path, the way the app
// does at boot (store.Open + Migrate), and returns a function closing it.
type Opener func(ctx context.Context, path string) (db *sql.DB, closeDB func(), err error)

// openExisting refuses a missing file: opening would create it, and a wrong
// DB_PATH would then act on an empty database while the real one is left
// untouched.
func openExisting(ctx context.Context, dbPath string, open Opener) (*Store, func(), error) {
	if _, err := os.Stat(dbPath); err != nil {
		return nil, nil, fmt.Errorf("%w (run from the app directory with its .env loaded, or set DB_PATH)", err)
	}
	db, closeDB, err := open(ctx, dbPath)
	if err != nil {
		return nil, nil, err
	}
	return New(db), closeDB, nil
}

// ResetPasskeysCommand is the `<app> reset-passkeys` subcommand: it deletes
// every passkey in the database at dbPath, which reopens first-visit
// registration on /login. The owner's user row, data and API tokens stay.
// This is the recovery path when the owner's devices are lost.
func ResetPasskeysCommand(ctx context.Context, out io.Writer, dbPath string, open Opener) error {
	st, closeDB, err := openExisting(ctx, dbPath, open)
	if err != nil {
		return err
	}
	defer closeDB()
	n, err := st.ResetPasskeys(ctx)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "Deleted %d passkey(s) from %s.\n"+
		"Registration is open again: create a passkey on /login now, before anyone else does.\n"+
		"API tokens still work. Browsers already signed in stay signed in until SESSION_SECRET changes.\n",
		n, dbPath)
	return err
}

// AddTokenCommand is the `<app> add-token LABEL SHA256` subcommand: it
// registers a token minted elsewhere, by its hash, for the owner. args are
// the arguments after the subcommand; usage is printed in the error when
// they are not exactly two.
func AddTokenCommand(ctx context.Context, out io.Writer, dbPath string, open Opener, args []string, usage string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: %s", usage)
	}
	st, closeDB, err := openExisting(ctx, dbPath, open)
	if err != nil {
		return err
	}
	defer closeDB()
	if err := st.AddAPITokenHash(ctx, args[0], args[1]); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "token %q registered (revoke it on /tokens)\n", args[0])
	return err
}
