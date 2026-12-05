package health_test

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/bonzofenix/appkit/health"
)

func TestHealthProbesTheSchema(t *testing.T) {
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE plants (id INTEGER, water_at TEXT); CREATE TABLE readings (ts TEXT, "seq" INTEGER);
		CREATE TABLE users (handle BLOB); CREATE TABLE passkeys (credential TEXT); CREATE TABLE api_tokens (token_hash TEXT)`); err != nil {
		t.Fatal(err)
	}
	get := func(h http.Handler) (int, string) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
		return rec.Code, rec.Body.String()
	}
	tables := append([]health.Table{{"plants", []string{"id", "water_at"}}, {"readings", []string{"ts", "seq"}}}, health.AuthTables...)
	if code, body := get(health.Handler(health.Ping(db), health.Columns(db, tables...))); code != 200 || body != "ok\n" {
		t.Errorf("healthy = %d %q", code, body)
	}
	// A binary expecting a column a rolled-back schema lacks.
	if code, body := get(health.Handler(health.Columns(db, health.Table{"plants", []string{"photo_pos"}}))); code != 503 || body != "database unavailable\n" {
		t.Errorf("missing column = %d %q", code, body)
	}
	if code, _ := get(health.Handler(health.Query(db, `SELECT * FROM nope`))); code != 503 {
		t.Errorf("missing table = %d", code)
	}
	if code, _ := get(health.Handler()); code != 200 {
		t.Errorf("no checks = %d", code)
	}
	db.Close()
	if code, _ := get(health.Handler(health.Ping(db))); code != 503 {
		t.Errorf("closed db = %d", code)
	}
	if q := health.ColumnsQuery(); q != "SELECT 1 FROM (SELECT 1) one " {
		t.Errorf("empty query = %q", q)
	}
}
