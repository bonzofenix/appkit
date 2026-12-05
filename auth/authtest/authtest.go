// Package authtest drives the passkey ceremonies without a browser: a
// software authenticator holding one P-256 passkey, and a cookie-keeping
// client for an http.Handler. booktracker's passkey tests, moved here so every
// app can use them.
package authtest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

var b64 = base64.RawURLEncoding

// Authenticator flags.
const (
	FlagUP = 0x01 // user present
	FlagUV = 0x04 // user verified
	FlagBE = 0x08 // backup eligible
	FlagBS = 0x10 // backed up
	FlagAT = 0x40 // attested credential data follows
)

// Key is a software authenticator: one P-256 passkey for one relying party.
type Key struct {
	T      testing.TB
	RPID   string
	Origin string
	Priv   *ecdsa.PrivateKey
	CredID []byte
	// Handle is the user handle the relying party gave at registration; a
	// sign-in returns it.
	Handle []byte
	// Count is the signature counter, bumped on every use.
	Count uint32
	// Flags are added to UP|UV on every response (FlagBE|FlagBS for a synced
	// passkey).
	Flags byte
}

// NewKey makes a fresh passkey for rpID, used from origin.
func NewKey(t testing.TB, rpID, origin string) *Key {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	return &Key{T: t, RPID: rpID, Origin: origin, Priv: priv, CredID: id}
}

func (k *Key) clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]string{"type": typ, "challenge": challenge, "origin": k.Origin})
	return b
}

func (k *Key) authData(flags byte, attested []byte) []byte {
	rp := sha256.Sum256([]byte(k.RPID))
	k.Count++
	var buf bytes.Buffer
	buf.Write(rp[:])
	buf.WriteByte(flags | k.Flags)
	_ = binary.Write(&buf, binary.BigEndian, k.Count)
	buf.Write(attested)
	return buf.Bytes()
}

// Register answers a registration begin response with a "none" attestation.
func (k *Key) Register(begin []byte) []byte {
	k.T.Helper()
	var opts struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
			User      struct {
				ID string `json:"id"`
			} `json:"user"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(begin, &opts); err != nil {
		k.T.Fatalf("register begin: %v (%s)", err, begin)
	}
	k.Handle, _ = b64.DecodeString(opts.PublicKey.User.ID)

	cose, err := webauthncbor.Marshal(webauthncose.EC2PublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{KeyType: int64(webauthncose.EllipticKey), Algorithm: int64(webauthncose.AlgES256)},
		Curve:         1,
		XCoord:        k.Priv.X.FillBytes(make([]byte, 32)),
		YCoord:        k.Priv.Y.FillBytes(make([]byte, 32)),
	})
	if err != nil {
		k.T.Fatal(err)
	}
	var attested bytes.Buffer
	attested.Write(make([]byte, 16)) // AAGUID
	_ = binary.Write(&attested, binary.BigEndian, uint16(len(k.CredID)))
	attested.Write(k.CredID)
	attested.Write(cose)

	att, err := webauthncbor.Marshal(map[string]any{
		"fmt": "none", "attStmt": map[string]any{}, "authData": k.authData(FlagUP|FlagUV|FlagAT, attested.Bytes()),
	})
	if err != nil {
		k.T.Fatal(err)
	}
	out, _ := json.Marshal(map[string]any{
		"id": b64.EncodeToString(k.CredID), "rawId": b64.EncodeToString(k.CredID), "type": "public-key",
		"response": map[string]string{
			"clientDataJSON":    b64.EncodeToString(k.clientData("webauthn.create", opts.PublicKey.Challenge)),
			"attestationObject": b64.EncodeToString(att),
		},
	})
	return out
}

// Login answers a login begin response with a signed assertion.
func (k *Key) Login(begin []byte) []byte {
	k.T.Helper()
	var opts struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(begin, &opts); err != nil {
		k.T.Fatalf("login begin: %v (%s)", err, begin)
	}
	cd := k.clientData("webauthn.get", opts.PublicKey.Challenge)
	ad := k.authData(FlagUP|FlagUV, nil)
	cdHash := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.Priv, digest[:])
	if err != nil {
		k.T.Fatal(err)
	}
	out, _ := json.Marshal(map[string]any{
		"id": b64.EncodeToString(k.CredID), "rawId": b64.EncodeToString(k.CredID), "type": "public-key",
		"response": map[string]string{
			"clientDataJSON":    b64.EncodeToString(cd),
			"authenticatorData": b64.EncodeToString(ad),
			"signature":         b64.EncodeToString(sig),
			"userHandle":        b64.EncodeToString(k.Handle),
		},
	})
	return out
}

// Browser carries cookies between requests to h, as a browser would. It
// ignores cookie paths: every cookie goes with every request.
type Browser struct {
	H       http.Handler
	Cookies map[string]*http.Cookie
	// Header is added to every request (Sec-Fetch-Site, Origin...).
	Header http.Header
}

// NewBrowser returns a Browser with an empty cookie jar.
func NewBrowser(h http.Handler) *Browser {
	return &Browser{H: h, Cookies: map[string]*http.Cookie{}, Header: http.Header{}}
}

// Get sends a GET.
func (b *Browser) Get(path string) *httptest.ResponseRecorder {
	return b.Do(httptest.NewRequest(http.MethodGet, path, nil))
}

// Post sends a POST with a JSON body (nil for none).
func (b *Browser) Post(path string, body []byte) *httptest.ResponseRecorder {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	r := httptest.NewRequest(http.MethodPost, path, rd)
	r.Header.Set("Content-Type", "application/json")
	return b.Do(r)
}

// Do sends r with the jar's cookies and keeps the ones the response sets.
func (b *Browser) Do(r *http.Request) *httptest.ResponseRecorder {
	for k, vs := range b.Header {
		for _, v := range vs {
			r.Header.Add(k, v)
		}
	}
	for _, c := range b.Cookies {
		r.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	b.H.ServeHTTP(rec, r)
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(b.Cookies, c.Name)
		} else {
			b.Cookies[c.Name] = c
		}
	}
	return rec
}

// Register runs a whole registration with k: begin, authenticator, finish.
// It returns the finish response.
func (b *Browser) Register(k *Key) *httptest.ResponseRecorder {
	k.T.Helper()
	begin := b.Post("/passkey/register/begin", nil)
	if begin.Code != http.StatusOK {
		return begin
	}
	return b.Post("/passkey/register/finish", k.Register(begin.Body.Bytes()))
}

// SignIn runs a whole sign-in with k and returns the finish response.
func (b *Browser) SignIn(k *Key) *httptest.ResponseRecorder {
	k.T.Helper()
	begin := b.Post("/passkey/login/begin", nil)
	if begin.Code != http.StatusOK {
		return begin
	}
	return b.Post("/passkey/login/finish", k.Login(begin.Body.Bytes()))
}
