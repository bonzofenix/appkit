#!/bin/sh
# gen.sh wrote ../<app>.json: a session cookie, its Set-Cookie lines, the
# start redirect and RequireAuth's answers, made by each app's own
# internal/auth at origin/main. appkit's tests must keep accepting them.
#
# It lives under testdata, so the go tool ignores it. Run it from an empty
# directory with the four repos checked out under ~/workspace:
#
#   sh gen.sh <appkit>/auth/google/testdata
set -eu
out=$1
work=$(pwd)

gen() {
	app=$1 user=$2 extra=$3
	d=$work/$app
	mkdir -p "$d/auth"
	(cd ~/workspace/"$app" && git archive origin/main internal/auth) | tar -x -C "$d"
	mv "$d"/internal/auth/*.go "$d/auth/" && rm -f "$d"/auth/*_test.go
	printf 'module vector\n\ngo 1.26\n' >"$d/go.mod"
	cat >"$d/main.go" <<EOF
package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"time"

	"vector/auth"
)

type req struct{ Method, Path string; Status int; Location, Body, ContentType string }

func main() {
	secret := "appkit-vector-secret-0123456789abcdef"
	ttl := time.Until(time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC))
	m := auth.NewManager(secret, true, ttl)
	u := $user
	v, err := m.Encode(u)
	if err != nil {
		panic(err)
	}
	set := httptest.NewRecorder()
	_ = m.SetCookie(set, u)
	clr := httptest.NewRecorder()
	m.ClearCookie(clr)
	start := httptest.NewRecorder()
	_ = m.StartGoogle(start, httptest.NewRequest("GET", "/auth/google", nil), auth.OAuthConfig{ClientID: "cid", ClientSecret: "cs", RedirectURL: "https://app.example/auth/google/callback"})
	var reqs []req
	h := auth.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	for _, mp := range [][2]string{{"GET", "/x"}, {"HEAD", "/x"}, {"POST", "/x"}, {"GET", "/api/x"}} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(mp[0], mp[1], nil))
		reqs = append(reqs, req{mp[0], mp[1], rec.Code, rec.Header().Get("Location"), rec.Body.String(), rec.Header().Get("Content-Type")})
	}
	$extra
	out := map[string]any{
		"secret": secret, "value": v, "user": u,
		"set_cookie": set.Header().Values("Set-Cookie"), "clear_cookie": clr.Header().Values("Set-Cookie"),
		"start_status": start.Code, "start_location": start.Header().Get("Location"), "start_set_cookie": start.Header().Values("Set-Cookie"),
		"require": reqs,
	}
	e := json.NewEncoder(os.Stdout)
	e.SetIndent("", "  ")
	_ = e.Encode(out)
}
EOF
	(cd "$d" && go run .) >"$out/$app.json.raw"
	commit=$(cd ~/workspace/"$app" && git rev-parse --short origin/main)
	python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); json.dump({"app":sys.argv[2],"commit":sys.argv[3],**d},open(sys.argv[4],"w"),indent=2,ensure_ascii=False)' \
		"$out/$app.json.raw" "$app" "$commit" "$out/$app.json"
	rm "$out/$app.json.raw"
}

gen gymtracker 'auth.User{ID: 7, Email: "alan@example.com", Name: "Alan Morán"}' ''
gen tangotracker 'auth.User{ID: 7, Email: "partner@example.com", Name: "Partner <P>", PartnerID: 3}' ''
gen phototracker 'auth.User{ID: 7, Email: "alan@example.com", Name: "Alan"}' 'rt := auth.RequireToken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})); rec := httptest.NewRecorder(); rt.ServeHTTP(rec, httptest.NewRequest("GET", "/api/whoami", nil)); reqs = append(reqs, req{"GET(token)", "/api/whoami", rec.Code, rec.Header().Get("Location"), rec.Body.String(), rec.Header().Get("Content-Type")})'
gen videotracker 'auth.User{Email: "Alan@Example.com", Name: "Alan"}' ''
