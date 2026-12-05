package basepath_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bonzofenix/appkit/basepath"
)

func TestStripServesBothShapes(t *testing.T) {
	var seen string
	h := basepath.Strip("/plants/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.URL.Path + "|" + r.URL.RawPath
	}))
	for in, want := range map[string]string{
		"/plants":              "/|",
		"/plants/":             "/|",
		"/plants/plant/3":      "/plant/3|",
		"/plant/3":             "/plant/3|", // a proxy that already stripped it
		"/plantsandmore":       "/plantsandmore|",
		"/plants/a%2Fb":        "/a/b|",
		"/static/plants.css":   "/static/plants.css|",
		"/plants/static/ui.js": "/static/ui.js|",
	} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", in, nil))
		if seen != want {
			t.Errorf("%s -> %q, want %q", in, seen, want)
		}
	}
	next := http.NotFoundHandler()
	if got := basepath.Strip("", next); got == nil {
		t.Error("empty base")
	}
}

func TestStripLeavesTheOriginalRequestAlone(t *testing.T) {
	h := basepath.Strip("/gigs", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	r := httptest.NewRequest("GET", "/gigs/manifest", nil)
	h.ServeHTTP(httptest.NewRecorder(), r)
	if r.URL.Path != "/gigs/manifest" {
		t.Errorf("caller's request mutated to %s", r.URL.Path)
	}
}

func TestCleanAndJoin(t *testing.T) {
	for in, want := range map[string]string{"": "", "/": "", "plants": "/plants", "/plants/": "/plants", " /a/b/ ": "/a/b"} {
		if got := basepath.Clean(in); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
	for _, c := range [][3]string{{"/books", "/", "/books/"}, {"", "/x", "/x"}, {"books", "x", "/books/x"}, {"/b", "", "/b/"}} {
		if got := basepath.Join(c[0], c[1]); got != c[2] {
			t.Errorf("Join(%q, %q) = %q, want %q", c[0], c[1], got, c[2])
		}
	}
}
