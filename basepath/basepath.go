// Package basepath lets an app served under a path prefix (/plants, /gigs)
// answer whether or not the proxy in front strips the prefix.
//
// `tailscale serve --set-path=/plants` strips it; a proxy that does not, or
// a request made straight to the app's port with the public path, keeps it.
// Strip removes it from incoming paths, so the mux routes as if the app were
// at /. Putting the prefix back on outgoing URLs (HTML, redirects, cookie
// paths) is ui.WithBase's job in trackerui; this package has no UI and does
// not import trackerui.
//
//	return ui.WithBase(base, basepath.Strip(base, auth.Handler(mux)))
package basepath

import (
	"net/http"
	"strings"
)

// Clean normalises a base path: "" or "/" is "", anything else gets a
// leading slash and loses trailing ones ("plants/" -> "/plants").
func Clean(base string) string {
	base = strings.Trim(strings.TrimSpace(base), "/")
	if base == "" {
		return ""
	}
	return "/" + base
}

// Strip serves base/... as /..., and passes every other path through
// unchanged: plants' and gigs' stripBase. An empty base returns next as is.
func Strip(base string, next http.Handler) http.Handler {
	base = Clean(base)
	if base == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p := r.URL.Path; p == base || strings.HasPrefix(p, base+"/") {
			r2 := r.Clone(r.Context())
			r2.URL.Path = strings.TrimPrefix(p, base)
			if r2.URL.Path == "" {
				r2.URL.Path = "/"
			}
			r2.URL.RawPath = ""
			r = r2
		}
		next.ServeHTTP(w, r)
	})
}

// Join puts base in front of an app-relative path, for the few URLs an app
// builds outside anything ui.WithBase rewrites (a JSON body, an email).
func Join(base, path string) string {
	base = Clean(base)
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return base + path
}
