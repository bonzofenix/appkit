# appkit

The server-side Go the apps used to copy between each other: passkey sign-in,
sessions and API tokens (`auth`), S3/R2 file storage (`blob`), and two small
HTTP helpers (`basepath`, `health`).

It is the Go sibling of [trackerui](https://github.com/bonzofenix/trackerui):
trackerui is the UI (templates, CSS, JS, `ui.WithBase`, `ui.StaticHandler`,
the manifest); appkit has no UI. **appkit never imports trackerui and
trackerui never imports appkit.** Static-file and manifest mounting stays in
trackerui (`ui.Mount` in the reuse audit), not here.

```
go get github.com/bonzofenix/appkit@latest
```

One version of each dependency for every app: go-webauthn v0.18.2,
aws-sdk-go-v2 v1.48.2 / s3 v1.117.0. Tests use modernc.org/sqlite v1.58.0.

## Packages

### `auth`: passkeys, sessions, API tokens

booktracker's `internal/auth` (which plants and gigs copied), generalised.
Cookie format, cookie names, routes, JSON shapes and token rules are
unchanged, so an app that switches keeps its signed-in browsers, passkeys and
tokens.

```go
st := sqlitestore.New(db) // the users, passkeys and api_tokens tables the app already has
a, err := auth.New(auth.Config{
    Name: "plants", RPID: cfg.RPID, Origin: cfg.RPOrigin,
    Secret: cfg.SessionSecret, Secure: cfg.SecureCookies(),
    CookiePrefix: "pl",                      // pl_session, pl_ceremony: keep the app's names
    SessionTTL:   30 * 24 * time.Hour,       // gigs: 365 days
    Gate:         auth.Gate{JSONBody: auth.OKFalseJSONBody},
    Messages:     auth.SpanishTokenMessages(auth.Messages{}),
    RenderLogin:  s.renderLogin,  // func(w, r, auth.LoginPage{HasOwner})
    RenderTokens: s.renderTokens, // func(w, r, auth.TokensPage{User, Tokens, NewToken, Notice, Error})
    Fail:         s.fail,
}, st)

protected := auth.NewTokenMux()            // routes refuse API tokens unless HandleToken
protected.HandleFunc("GET /{$}", s.plantsPage)
protected.HandleToken("GET /api/plants", s.apiList)
a.TokenRoutes(protected)                   // GET /tokens, POST /tokens, POST /tokens/revoke

mux := http.NewServeMux()
mux.Handle("/", a.Protect(protected))      // token middleware + gate, around the protected routes only
a.Routes(mux)                              // GET /login, POST /logout, POST /passkey/{register,login}/{begin,finish}
mux.Handle("GET /healthz", health.Handler(health.Columns(db, tables...)))
// ...static files, manifest (trackerui)

return ui.WithBase(base, basepath.Strip(base, a.Handler(mux))) // session cookie, then same-origin check
```

| Piece | What it is |
|---|---|
| `auth.New(Config, Store) (*Auth, error)` | Sessions + passkeys + tokens + pages, wired. Refuses a secret under 32 characters (same message as the apps' boot check). |
| `Auth.Routes(mux)`, `Auth.TokenRoutes(m)`, `Auth.Protect(h)`, `Auth.Handler(h)` | The routes the apps expose today, same paths and methods. |
| `NewManager(SessionConfig)` | HMAC-signed stateless session cookie: `Encode`, `Decode`, `SetCookie`, `ClearCookie`, `Middleware`. |
| `NewPasskeys(PasskeyConfig, *Manager, PasskeyStore)` | WebAuthn ceremonies, discoverable credentials, first passkey = owner, signed ceremony cookie. |
| `Gate{LoginPath, Base, JSONPath, JSONBody, NavigationOnly}.Wrap(h)`, `RequireAuth(h)` | 302 to /login for a browser GET, 401 for everything else; JSON 401 on JSON paths. `RequireAuth` is booktracker's. |
| `TokenAuth{Lookup, APIKey}.Middleware`, `TokenMiddleware(lookup)` | Loads the user behind `Authorization: Bearer` (and `X-Api-Key` when `APIKey`). Never rejects. A cookie user wins over a header. |
| `NewTokenMux()` | Default-deny for tokens at registration; `HandleToken` opens a route; `TokenPatterns()` for docs contract tests. |
| `SameOrigin{Origin, APIKey, Refuse}.Wrap(h)` | Refuses cross-site/cross-origin writes (Sec-Fetch-Site, Origin); token requests are scripts and pass. |
| `HashToken`, `NewToken`, `NormaliseTokenLabel`, `ValidTokenHash` | sha256-hex at rest, 32 random bytes base64url, 80-rune labels. |
| `Messages`, `DefaultMessages`, `LibraryMessages`, `SpanishTokenMessages` | Every string the handlers show. |
| `auth/sqlitestore` | `Store` over the existing tables (`Schema` is the apps' DDL), plus `ResetPasskeys`, `AddAPITokenHash`, `Passkeys`, `RemovePasskey`, and the CLI helpers `ResetPasskeysCommand` and `AddTokenCommand`. Imports no driver: give it the app's `*sql.DB`. |
| `auth/authtest` | A software authenticator (`NewKey`, `Register`, `Login`) and a cookie-keeping `Browser` (`Register(key)`, `SignIn(key)`), to test the ceremonies through an app's real handler. |

`Config.Base` is only for an app whose responses nothing rewrites. Under
`ui.WithBase` leave it empty: WithBase prefixes Location headers and cookie
paths itself, and setting both prefixes twice. The JSON `redirect` the
ceremonies return is always app-relative; `passkey.js` adds the base.

Recovery is unchanged: `<app> reset-passkeys` deletes every passkey, keeps the
user and the tokens, and the next passkey registered on /login takes the owner
over under the same user handle.

```go
case "reset-passkeys":
    err = sqlitestore.ResetPasskeysCommand(ctx, os.Stdout, cfg.DBPath, openDB)
case "add-token":
    err = sqlitestore.AddTokenCommand(ctx, os.Stdout, cfg.DBPath, openDB, os.Args[2:], "plants add-token LABEL SHA256")
```

### `blob`: S3/R2 storage

3d-models' interface and `Mem`, plus phototracker's presigned PUT and
verification, booktracker's named downloads with a local-disk fallback, and
tangotracker's multipart upload, batch delete and Range reads.

```go
type Store interface {
    Head(ctx, key) (Info, bool, error)                             // Info{Key, Size, SHA256, ContentType, Modified}
    Put(ctx, key, body, size, contentType, sha256hex) error         // size -1 = unknown; > part size goes multipart
    Get(ctx, key) (io.ReadCloser, error)                            // ErrNotFound
    GetRange(ctx, key, rangeHeader) (*Object, error)                // HTTP Range passed through; ErrInvalidRange
    Delete(ctx, key) error                                          // missing key is fine
    DeleteMany(ctx, keys) (refused []string, err error)             // batches of 1000, refusals returned
    Copy(ctx, src, dst) error                                       // server-side, metadata kept
    List(ctx, prefix) ([]Info, error)                               // paginated, key order
    PresignGet(ctx, key, ttl, ...GetOption) (string, error)         // WithDownloadName(name)
    PresignPut(ctx, key, contentType, ttl, sha256hex) (*PresignedPut, error)
}
```

| Piece | What it is |
|---|---|
| `Open(Config, ...Option) (*S3, error)` | One bucket. `WithPartSize` (16 MiB), `WithConcurrency` (1; tango uses 3), `WithPathStyle`, `WithHTTPClient`. Region `auto` signs as us-east-1. |
| `ConfigFromEnv(get, prefixes...)`, `LoadEnvFile(path)` | `BUCKET`, `ENDPOINT`, `REGION`, `ACCESS_KEY_ID`, `SECRET_ACCESS_KEY`, optionally prefixed (`R2_3D_`). |
| `NewMem()` | In-memory store with 3d's test knobs (`FailPut`, `Corrupt`) and `RefuseDelete`. |
| `NewLocal(dir)` | Files on disk (booktracker without a bucket). Cannot presign: `ErrNotPresignable`. |
| `Verify(ctx, st, key, size, sha256hex)` | After a client's upload: Head, compare size, compare sha256 metadata (or hash the bytes when none is recorded). `ErrNotFound`, `ErrSizeMismatch`, `ErrHashMismatch`. |
| `ServeDownload(w, r, st, key, DownloadOptions{Filename, ContentType, TTL})` | 302 to a presigned URL saving under Filename; streams (with ranges, for a file) from a store that cannot presign. Writes nothing on error. |
| `ServeRange(w, r, st, key, defaultType)` | Proxies an object honouring Range, for media that cannot use a presigned URL. |
| `ContentKey(prefix, sha, ext, shard)`, `CheckKey`, `SumHex`, `HashReader`, `HashFile`, `PutFile`, `ParseRange`, `DownloadDisposition` | Helpers. |
| `blob/blobtest.New(t, opts...)` | An httptest S3: PUT/GET/HEAD/DELETE, Range, copy, ListObjectsV2 with paging, batch delete with refusals, multipart, presigned URL expiry and signed-header checks, failure injection. v0.2: checks `x-amz-checksum-sha256` on PUT (400 BadDigest), returns it with `x-amz-checksum-mode: ENABLED`, stores and serves Cache-Control, `Now` for expiry. |

v0.2 (gigs' blob; every option is opt-in, v0.1 calls behave as before):

| Piece | What it is |
|---|---|
| `PresignPut(..., sha, SignChecksum(), SignCacheControl(cc))` | `SignChecksum` signs the sha256 as `x-amz-checksum-sha256` (instead of `x-amz-meta-sha256`): the bucket hashes the body and refuses other bytes. The sha must be 64 hex. `SignCacheControl` signs the Cache-Control the object is stored with. `PresignedPut.Expires`, and `.Headers()` as `map[string]string` (gigs' JSON). |
| `Open(cfg, WithChecksumMode())` | `Head` asks for the checksum and fills `Info.ChecksumSHA256` (hex). `Verify` accepts it as well as the metadata sha256 (both must match when both exist; neither: it downloads and hashes, as before). |
| `PresignGet(ctx, key, 2*time.Hour, WithWindow(time.Hour))` | Signed as of the start of the UTC window: one URL per object per window, valid for ttl from the window's start (ttl must exceed the window), so a browser's cache keeps hitting. |
| `Send(ctx, client, up, body, size) (sha256hex, error)` | Streams exactly size bytes into a presigned PUT with its signed headers, hashing as it goes, no buffering. `ErrHashMismatch` (BadDigest, XAmzContentSHA256Mismatch, or a 2xx for bytes that are not the signed checksum), `ErrSizeMismatch` (short, long, IncompleteBody), the body's own read error wrapped; never the URL in an error. |
| `Local.Receive(ctx, key, r, sha, max) (n, error)`, `Local.SweepTemp(now, age)` | gigs' `Disk.Receive`: temp file, fsync, sha256 check, size cap (`ErrTooLarge`), 0644, rename. Nothing lands unless every check passed. |
| `Open(cfg, WithKeyPrefix("audio/"), WithCacheControl(cc))` | Every key under a fixed prefix in the bucket (stripped from List and DeleteMany's refusals; List sees only the prefix); Put and multipart store the Cache-Control. `S3.KeyPrefix()`. |

Keys stay the app's. `ContentKey` reproduces the content-addressed shapes in
use (`video/<sha>.mp4`, `original/ab/cd/<sha>.raf`, `originals/<sha>.epub`);
anything else (tango's `KeyFor`, `NoteKey` and placeholders, 3d's
`<kind>/<name>` and `blob_index`) stays in the app. No existing object moves.

Multipart uploads are appkit's own (CreateMultipartUpload, UploadPart,
Complete, Abort on failure) rather than the SDK's deprecated upload manager;
they follow the manager's CRC32 checksum scheme that tango and book use with R2
today. Files are read in place (io.ReaderAt); other bodies hold one part per
concurrent upload in memory.

### `basepath`

`Strip(base, h)` serves `/plants/...` as `/...` and passes already-stripped
paths through (plants' and gigs' `stripBase`). `Clean`, `Join`. The outgoing
half (rewriting URLs) is `ui.WithBase`.

### `health`

`Handler(checks...)` answers `ok` or 503 `database unavailable` (detail
logged). `Ping(db)`, `Query(db, sql)` (booktracker's join), `Columns(db,
tables...)` (plants' and gigs' `LEFT JOIN ... ON 1 = 0` probe), `AuthTables`.

## Adopting it

Nothing here changes an app until its own PR. Per app:

### booktracker
- Delete `internal/auth/` (auth.go, passkey.go, token.go and their tests: the
  ceremony tests move to `authtest`), `internal/store/store_passkeys.go`,
  `store_tokens.go` (+ test), `internal/api/tokens.go`, `login`/`logout` in
  `internal/api/auth.go`, `sameOrigin` in `server.go`, `internal/blob/` and
  `blobtest`.
- `main.go`: `auth.New(auth.Config{Name: "booktracker", CookiePrefix: "bt",
  Messages: auth.LibraryMessages(auth.Messages{}), ...}, sqlitestore.New(st.DB))`;
  the secret check moves into `auth.New`; `reset-passkeys` calls
  `ResetPasskeysCommand`.
- `Routes`: `a.TokenRoutes(protected)`, `mux.Handle("/", a.Protect(protected))`,
  `a.Routes(mux)`, `ui.WithBase(s.Base, a.Handler(mux))`. Settings'
  remove-passkey uses `sqlitestore.Store.RemovePasskey`/`Passkeys`
  (`sqlitestore.ErrLastPasskey`, `ErrNotFound`). Templates: `.APITokens`
  becomes the `TokensPage.Tokens` the render func maps.
- `healthz`: `health.Handler(health.Query(db, <its join>))`.
- Blob: `blob.Open(cfg.Bucket)` (`S3Config` becomes `blob.Config`, same
  fields) or `blob.NewLocal`; `Put(ctx, k, r, ct)` becomes
  `Put(ctx, k, r, -1, ct, "")`; `Open` becomes `Get`; `serveFile` becomes
  `blob.ServeDownload(w, r, s.Blob, f.Key, blob.DownloadOptions{Filename, ContentType, TTL: presignTTL})`
  with its own error answers. SDK v1.45 goes to v1.48.

### plants
- Delete `internal/auth/`, `store_passkeys.go`, `store_tokens.go`
  (`AddAPITokenHash` is in sqlitestore), `web/tokens.go`, most of
  `web/login.go`, `stripBase`, `sameOrigin`; `healthz` becomes
  `health.Columns(db, <plants tables>, health.AuthTables...)`.
- Config: `CookiePrefix: "pl"`, `Gate: auth.Gate{JSONBody: auth.OKFalseJSONBody}`,
  `Messages: auth.SpanishTokenMessages(auth.Messages{})`.
- `Routes` returns `ui.WithBase(s.Base, basepath.Strip(s.Base, a.Handler(mux)))`.
- CLI: `reset-passkeys` and `add-token` call the sqlitestore commands
  (same output). go-webauthn v0.16 goes to v0.18.

### gigs
- Same deletions as plants.
- Config: `CookiePrefix: "gg"`, `SessionTTL: 365 * 24 * time.Hour`,
  `Gate: auth.Gate{JSONBody: auth.OKFalseJSONBody, NavigationOnly: true, JSONPath: jsonPath}`
  (keep its `jsonPath`: /api/, /manifest, /select, /lyrics.json),
  `RefuseCrossOrigin` writing its JSON 403 (map `auth.CrossOriginRefused` to
  `"bad origin"` to keep the body identical), Spanish token messages.
- Next, with `gigs push`: `PresignPut` for audio uploads (instead of
  `PUT /api/audio/{name}` through the server) and `ServeRange` for the player.

### 3d-models (blob now; auth later)
- Delete `internal/blob/{blob.go, s3.go, mem.go}`; keep `Key(kind, name)`
  (or build on `blob.CheckKey`), `server/blobfs.go` and `cmd/blobmig`.
- Renames: `PresignedGet` to `PresignGet`; `GetRange(ctx, k, off, n)` to
  `GetRange(ctx, k, fmt.Sprintf("bytes=%d-%d", off, off+n-1))` and `.Body`;
  the `Ranger` assertion goes (every store has ranges); `ConfigFromEnv(os.Getenv, "R2_3D_")`
  and `LoadEnvFile` are the same; `Mem.SumHex` is `blob.SumHex`.
- `Mem.Put` now fails when the body is not `size` bytes (pass -1 when unknown).
- auth stays its own for now (one-time-code registration, static API token).
  When it moves: `Config.APIKey: true` keeps `X-Api-Key` working for printq
  and printwatch, and `add-token` registers the existing token's hash.

### phototracker
- Delete `internal/blob/store.go` except `OriginalKey`/`WebKey`/`ThumbKey`,
  which become one-liners over `ContentKey("original"|"web"|"thumb", h, ext, true)`
  (identical keys).
- `Head` returns `Info`: `info.Size`. `PresignedPut(ctx, k, ct, ttl)` becomes
  `PresignPut(ctx, k, ct, ttl, "")` and the response sends `.URL` (and may send
  `.Header`). `apiConfirm` becomes `blob.Verify(ctx, s.Blob, key, photo.Size, "")`
  with `ErrNotFound`/`ErrSizeMismatch` answered 409 as today. To also check
  the sha256: pass it to `PresignPut` and have the client send
  `x-amz-meta-sha256` (a client change), then to `Verify`.
- `Put(ctx, k, r, ct)` becomes `Put(ctx, k, r, -1, ct, "")`. SDK v1.47 goes
  to v1.48.

### tangotracker
- Delete `internal/blob/store.go`'s client, `Head`, `Copy`, `PutFile`,
  `PresignedURL`, `Get`, `stream.go`, and `mirror.go`'s `List`, `Fetch`,
  `PutBytes`, `Delete`; keep the key functions (`ContentKey` can back
  `ContentKey`/`WebKey`/`SpriteKey`), `KeyFor`, `NoteKey` and the placeholder
  format.
- `blob.Open(cfg, blob.WithConcurrency(3))`; `PutFile(ctx, k, path, ct)` is
  `blob.PutFile(ctx, s.Blob, k, path, ct, "")`; `Head` returns `Info`;
  `PresignedURL` is `PresignGet`; `Delete(keys)` is `DeleteMany`; `List`
  returns `[]Info` (same Key/Size/Modified); `GetRange` is the same call, but
  sets no `video/mp4` default (`ServeRange(w, r, st, key, "video/mp4")` does).
- `Get`/`GetRange` now report `ErrNotFound`; `Copy` URL-encodes the source
  key (tango sent it raw).

### gigs blob (v0.2)

- `blob.OpenS3(c.S3)` becomes `blob.Open(c.S3, blob.WithKeyPrefix("audio/"),
  blob.WithChecksumMode(), blob.WithCacheControl(CacheControl))` (`S3Config`
  is `blob.Config`, same fields); `blob.NewDisk(dir)` becomes `blob.NewLocal(dir)`.
  Keep `CacheControl`, `ContentType`, `AudioName` and the `Presigner` split in
  the app (`*blob.S3` vs `*blob.Local`).
- `p.PresignPut(ctx, name, ctype, sha, uploadTTL)` becomes
  `st.PresignPut(ctx, name, ctype, uploadTTL, sha, blob.SignChecksum(), blob.SignCacheControl(CacheControl))`;
  the response is `{"url": up.URL, "headers": up.Headers(), "expires_at": up.Expires}`
  (same three signed headers: Content-Type, Cache-Control, X-Amz-Checksum-Sha256;
  the presigned URL is byte-identical to gigs' own).
- `p.PresignGet(ctx, name)` becomes `st.PresignGet(ctx, name, 2*GetWindow, blob.WithWindow(GetWindow))`
  (same `X-Amz-Date` at the window start, same `X-Amz-Expires=7200`).
- `Stat` becomes `Head`; the R2 checksum is `Info.ChecksumSHA256` (gigs put it
  in `SHA256`). The confirm becomes `blob.Verify(ctx, st, name, bytes, sha)`,
  which uses it, or hashes the file on disk.
- `blob.Send(ctx, client, up, io.TeeReader(body, h), n)` becomes
  `sum, err := blob.Send(ctx, client, up, body, n)` (it hashes; `sum` replaces
  `h`); `blob.ErrDigest` is `blob.ErrHashMismatch`, and a cut body is the
  wrapped read error (the idleReader's) as before.
- `d.Receive(name, r, want, max)` becomes `l.Receive(ctx, name, r, want, max)`;
  `ErrTooLarge` keeps its name, `ErrDigest` is `ErrHashMismatch`.
  `SweepTemp` sweeps appkit's `.put-` files: sweep gigs' old `.tmp_` ones once
  before switching (`Local.List` would list them).
- `List(ctx)` becomes `List(ctx, "")`, keys without the prefix; gigs skips
  names with a `/` itself, as it did.
- `Disk.Open` (file + info) becomes `Local.Get` (an `*os.File`) or `blob.ServeRange`.

## Behaviour that differs from the source apps

Auth (security-sensitive; each is covered by a test):

1. **Ceremony challenges are single-use.** The ceremony cookie is still
   stateless and cleared on finish, but booktracker/plants/gigs accepted the
   same cookie and authenticator answer replayed within the 5 minutes (the
   tests showed it). appkit remembers spent challenges in memory until they
   expire. A restart forgets them, which reopens only that 5-minute window.
2. **go-webauthn v0.16.0 to v0.18.2** for booktracker, plants and gigs. Stored
   credentials load and sign in (tested with a credential and session cookie
   written by booktracker's own code under v0.16, `auth/testdata`). v0.18
   moves the legacy `attestationType: "none"` to `attestationFormat` when it
   loads a record, and re-stores it so after the next sign-in. Rolling a binary
   back to v0.16 after that reads the new JSON with `attestationType` empty;
   this only feeds the exclusion list on adding a passkey.
3. JSON 401s carry `Cache-Control: no-store` for booktracker and plants too
   (gigs already did).
4. `GET /tokens` is sent with `Cache-Control: no-store` (it shows a secret).
5. `ClaimOwner` inserts the first passkey only if the table is still empty,
   inside the transaction, instead of relying on a one-connection pool. Same
   outcome, also safe with a larger pool (tested with 6 simultaneous
   registrations).
6. A store's "no such token" must be `auth.ErrNoSuchToken`. Any other lookup
   error is logged (the request still continues unauthenticated, as before).
7. `X-Api-Key` is accepted only with `Config.APIKey`; off by default, so
   nothing changes for the three apps.
8. gigs' cross-origin 403 body comes from its `RefuseCrossOrigin` func; it
   gets "cross-origin request refused" and must map it to "bad origin" to stay
   byte-identical.
9. Default 500 text on the pages is "Something went wrong on the server."
   unless the app passes `Fail` (all three should).

Unchanged: cookie names, format and signing (sessions survive the switch),
cookie attributes, ceremony routes and JSON, the 32-character secret rule,
first-owner and reset semantics, token format, hashing, show-once reveal,
revocation and default-deny TokenMux, same-origin rules, login/logout
redirects.

Blob:

1. Multipart is appkit's code, not the SDK upload manager. It is tested
   against the fake only: **upload one file over 16 MiB to the real R2 bucket
   before switching tango or book.**
2. `Copy` URL-encodes the source key (3d did; tango sent it raw).
3. `Get`, `GetRange` and `Copy` wrap `ErrNotFound`; tango's and photo's `Get`
   did not. `Delete` ignores a missing key everywhere.
4. `Mem.Put` checks `size`. `List` is sorted by key for every store.
5. Bodies up to the part size that are not seekable are buffered (at most
   16 MiB), as the manager did.

Blob (v0.2):

1. `Store.PresignPut` gained a variadic `...PutOption`. Calls compile
   unchanged; a type outside appkit that implements `Store` must add the
   parameter (none existed: gigs uses only `auth`).
2. gigs' server-side `Put` asked the SDK for no checksum; appkit's sends the
   SDK's default CRC32 (R2 accepts it). Presigned URLs are identical.

## Development

```
make test   # go test ./...
make vet    # go vet + gofmt check
```

CI (`.github/workflows/ci.yml`) runs build, test (failing on any skipped
test), `go vet` and `gofmt`, as in plants.
