# Authika Go backend SDK

Use Go 1.21 or newer. The module needs only golang-jwt/jwt v5.4.0. It is a
pre-release without a human security review, so do not use it for real
identities yet.

## Local installation

Extract this SDK next to your application. From your application module run

```sh
go mod edit -replace github.com/authika-io/authika-go=../authika-go
go get github.com/authika-io/authika-go
```

## Sign in

```go
// Once per realm. Issuer and audience come from trusted configuration.
client, err := authika.New("https://login.example.com/realms/demo", "web")
if err != nil { return err }
signIn, err := client.SignIn(authika.SignInOptions{RedirectURI: "https://app.example.com/callback"})
if err != nil { return err }

// Login route: remember the handle for this browser and redirect to the address.
address, handle, err := signIn.Start(ctx)

// Callback route: pass the handle and the raw query of the request.
session, err := signIn.Finish(ctx, handle, request.URL.RawQuery)
if err != nil { return err }
fmt.Println(session.Identity().Issuer, session.Identity().Subject)

accessToken, err := session.Refresh(ctx)
err = session.SignOut(ctx)
```

- Keep the handle in an `HttpOnly`, `Secure`, `SameSite=Lax` cookie or in the server-side
  session. It ties the callback to the browser that started it.
- `Finish` uses up the sign-in, even when it fails. Start again after any error.
- A failed refresh ends the session, because the issuer may already have used up
  the token. Simultaneous calls share one request.
- Save the session on the server after every refresh and protect it like a
  password. Only one process may refresh it at a time.
- Sign-out ends local access at once. `ErrUnavailable` then means that the issuer
  did not confirm it.
- `Store` takes a shared store with an atomic `Take` when several processes run.
  The default `MemoryStore` keeps up to 10000 pending sign-ins for ten minutes.
- `ClientSecret` authenticates an application that has a secret. `Scope` starts
  with `openid`, the default.

## Standard web servers

The package `authika-go/web` handles the routes of a `net/http` server. Routers with
standard handlers, such as chi, work too.

```go
app, err := web.New(signIn, web.Options{})
if err != nil { return err }
mux.HandleFunc("/login", app.Login)
mux.HandleFunc("/callback", app.Callback)
mux.HandleFunc("/logout", app.Logout)
mux.Handle("/", app.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	person, _ := web.Identity(r.Context())
	fmt.Fprintln(w, person.Subject)
})))
```

- The first three routes start a sign-in, finish it and end the session. The callback
  belongs at the path of the redirect URI. Sign-out accepts only POST.
- `Require` sends browsers without a session to `/login` and answers everyone
  else with 401. A refused sign-in is 403, an unavailable issuer 503.
- The browser gets a new random ID for every session. The cookies are `HttpOnly` and
  `SameSite=Lax`, and with an HTTPS redirect URI also `Secure` and bound to the host.
- Sessions with their tokens stay on the server for one hour at most (`Lifetime`).
  A sign-out elsewhere takes effect here only after that. `client.UserInfo` checks at once.
- Several processes need a shared `Sessions` store and a shared `TransactionStore`.
- Sites below the same domain can still send a sign-out for a visitor, because
  `SameSite` does not separate them.
- `app.Session(r)` returns the whole session, for example for its access token. Do
  not refresh it there, because other requests can use the same one.

A complete server is in `examples/web`.

## Check tokens yourself

Use this when other code handles the redirect and the code exchange.

Create the callback **once** when starting login. Store it privately with a
high-entropy nonce and the initiating browser's authorization state. Check state
and issuer and exchange the authorization code using PKCE before passing the ID
and access tokens from that response to the saved callback.

```go
import "github.com/authika-io/authika-go"

// Once per realm. Issuer and audience come from trusted configuration.
client, err := authika.New("https://login.example.com/realms/demo", "web")
if err != nil { return err }
complete, err := client.Callback(expectedNonce)
if err != nil { return err }

// Later, after retrieving the saved transaction and completing PKCE:
identity, err := complete(request.Context(), idToken, accessToken)
if err != nil { return err }
// Use both identity.Issuer and identity.Subject for the account key.
```

The call checks the ID token first. Only then does it send the access token to
the issuer and require the same person. `client.UserInfo(ctx, accessToken)`
checks again later that the session is alive.

- `ErrDenied` means that the sign-in is invalid, `ErrUnavailable` that the
  issuer gave no usable answer. Your own cancellation returns `context.Canceled`
  or `context.DeadlineExceeded`. Start a new authorization after any error.
- Creating the callback again with an old nonce defeats its in-memory replay
  guard. Several replicas need a shared store that consumes each transaction
  atomically.
- Never log tokens or transaction state.

| Option | Meaning |
| --- | --- |
| `WithTimeout(limit)` | Limit for each request, five seconds by default and at most ten |
| `WithKeys(jwks)` | One to three trusted keys, which replace the lookup at the issuer |

The issuer needs HTTPS. HTTP works only on `127.0.0.1` and `[::1]`. Its
endpoints come from the discovery document. They are read once and must lie
below the issuer. Requests use no redirects, proxies or retries.

ID tokens need RS256, the exact issuer, a sole audience, the nonce, a subject and
a lifetime of at most 300 seconds. Issue times up to 60 seconds ahead are
accepted, because clocks differ. The shared rules are in the
[SDK contract](https://github.com/authika-io/authika/blob/main/docs/sdk-contract.md).

Keys are cached for 60 seconds. Lookups start at most every five seconds, also
for unknown key IDs, and concurrent callers share one. All keys of a rotation
are accepted. An outage leaves unexpired keys usable, and an empty or malformed
key set clears the cache at once, so sign-in fails closed. A revoked key can stay
trusted for up to 60 seconds when nothing triggers a lookup. Cancelling one
caller does not affect others waiting for the same lookup.

`NewDemo` accepts only the two
[synthetic issuers](https://github.com/authika-io/authika/blob/main/docs/oidc-demo.md)
on port 8081 with their web clients.

## Machine clients

A service without a person gets its own access tokens, and an API checks the
tokens of its callers. In both cases the audience is the client ID of your own
service. So far only the
[synthetic issuer](https://github.com/authika-io/authika/blob/main/docs/oidc-demo.md)
offers this, not the sign-in service.

```go
service, err := authika.New(issuer, "east-service")
if err != nil { return err }
tokens, err := service.ServiceTokens(clientSecret, "demo.read")
if err != nil { return err }
accessToken, err := tokens.Get(ctx)

api, err := authika.New(issuer, "east-inspector")
if err != nil { return err }
inspector, err := api.Inspector(apiSecret)
if err != nil { return err }
caller, err := inspector.Authorize(ctx, request.Header.Get("Authorization"), "demo.read")
```

- `Get` keeps the token until 30 seconds before it expires, or half of a
  shorter life. Simultaneous calls share one request. An outage leaves an unexpired token usable, and a
  failed request is repeated after five seconds at the earliest.
- `Authorize` checks the `Authorization` header and one scope. `Inspect` only
  returns what the issuer says about a token: active, client ID and scopes.
- `ErrDenied` means that the token or scope is missing. `ErrUnavailable` means that
  the issuer gave no clear answer, so grant nothing. Refused credentials of the
  API itself also count as unavailable.
- Inspections are never cached, so a revocation counts at once.

## Admin client

The client manages users and clients of one realm in the
[administration example](https://github.com/authika-io/authika/blob/main/docs/m1-admin.md)
on port 8082. Read the credential from a protected file and never log it.

```go
admin, err := authika.NewAdmin("east", credential)
if err != nil { return err }
users := admin.Users()
record, err := users.Create(ctx, "alice", "demo")
if err != nil { return err }
record, err = users.Disable(ctx, "alice", record.Version)
if err != nil { return err }
err = users.Each(ctx, 100, func(user authika.Entry) error {
	fmt.Println(user.ID, user.Enabled)
	return nil
})
```

- Use the narrowest credential. `east-view` can only read. The platform
  operator and credentials of other realms are refused before any request.
- Pages hold up to 100 records in ID order. A page that does not advance is
  rejected, so iteration always ends.
- Reads and listings are tried at most three times with a short backoff.
  Writes are sent once. After `unavailable` or a cancellation a write may
  have been applied, so read the record before trying again.
- Use `errors.As` with `*authika.AdminError`. Its `Code` is `invalid`, `unauthorized`, `denied`, `not_found`, `conflict`,
  `unavailable` or `invalid_response`.
  Cancellation and deadlines return the context's own error.

- `WithTimeout` and `WithRetryDelay` change the limits of five seconds per
  request and 100 ms before the second attempt.

Endpoint, limits and error codes come from the generated contract file. Change
the [specification](https://github.com/authika-io/authika/tree/main/api)
and regenerate it instead of editing that file.

## Verification and limits

Run `go test -race ./...` and `go vet ./...`. The Authika repository runs
`cmd/live`, `cmd/live-admin`, `cmd/cases` and `cmd/flow` against running issuers with
synthetic input on stdin.

A human security review remains a prerequisite for broader use.
