// Package health is the /healthz handler the apps share.
//
// booktracker, plants and gigs probe the schema rather than just pinging the
// database: a query naming every column the app reads fails when a binary
// has been rolled back past a migration, so deploy/redeploy.sh rolls back
// instead of reporting a recovered deploy while every page errors.
package health

import (
	"context"
	"database/sql"
	"log"
	"net/http"
	"strconv"
	"strings"
)

// Check is one probe. An error makes the handler answer 503.
type Check func(ctx context.Context) error

// Handler answers 200 "ok" when every check passes, and 503 "database
// unavailable" (the detail logged, never shown) when one fails.
func Handler(checks ...Check) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, c := range checks {
			if err := c(r.Context()); err != nil {
				log.Printf("healthz: %v", err)
				http.Error(w, "database unavailable", http.StatusServiceUnavailable)
				return
			}
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte("ok\n"))
	})
}

// Ping checks that the database answers.
func Ping(db *sql.DB) Check {
	return func(ctx context.Context) error { return db.PingContext(ctx) }
}

// Query runs a query and reads nothing from it: it passes when the query
// compiles and runs. booktracker's join over the columns it reads is one.
func Query(db *sql.DB, query string, args ...any) Check {
	return func(ctx context.Context) error {
		rows, err := db.QueryContext(ctx, query, args...)
		if err != nil {
			return err
		}
		rows.Close()
		return rows.Err()
	}
}

// Table names a table and the columns the app reads from it.
type Table struct {
	Name    string
	Columns []string
}

// Columns builds plants' and gigs' probe from a list of tables: every column
// is selected through a LEFT JOIN ... ON 1 = 0, so the query reads no rows
// and fails only when a table or column is missing.
func Columns(db *sql.DB, tables ...Table) Check {
	return Query(db, ColumnsQuery(tables...))
}

// ColumnsQuery is the SQL Columns runs.
func ColumnsQuery(tables ...Table) string {
	var cols, joins []string
	for i, t := range tables {
		alias := "t" + strconv.Itoa(i)
		for _, c := range t.Columns {
			cols = append(cols, alias+"."+quote(c))
		}
		joins = append(joins, "LEFT JOIN "+quote(t.Name)+" "+alias+" ON 1 = 0")
	}
	if len(cols) == 0 {
		cols = []string{"1"}
	}
	return "SELECT " + strings.Join(cols, ", ") + " FROM (SELECT 1) one " + strings.Join(joins, " ")
}

func quote(ident string) string { return `"` + strings.ReplaceAll(ident, `"`, `""`) + `"` }

// AuthTables are the auth columns booktracker, plants and gigs probe.
var AuthTables = []Table{
	{"api_tokens", []string{"token_hash"}},
	{"passkeys", []string{"credential"}},
	{"users", []string{"handle"}},
}
