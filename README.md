# Authika Go backend SDK

This pre-release module supports the [synthetic Authika issuer](https://github.com/authika-io/authika/blob/main/docs/oidc-demo.md) on an isolated developer machine. Use Go 1.21 or newer. Anyone with local access can obtain a demo identity. Never use these identities for real access control.

## Local installation

Extract this SDK next to your application. From your application module run

```sh
go mod edit -replace github.com/authika-io/authika-go=../authika-go
go get github.com/authika-io/authika-go
```

The module pins golang-jwt/jwt v5.4.0. The client application needs no Authika server source files.

## Authorization callback

Create the callback **once** when starting login. Store it privately with a high-entropy nonce and the initiating browser's authorization state. Check state and issuer and exchange the authorization code using PKCE before passing the ID and access tokens from that response to the saved callback.

```go
import "github.com/authika-io/authika-go"

client, err := authika.NewDemo("http://127.0.0.1:8081/east", "east-web")
if err != nil { return err }
complete, err := client.Callback(expectedNonce)
if err != nil { return err }

// Later, after retrieving the saved transaction and completing PKCE:
identity, err := complete(request.Context(), idToken, accessToken)
if err != nil { return err }
// Use both identity.Issuer and identity.Subject for the account key.
```

Only east/east-web and west/west-web are supported. Each attempt verifies RS256, key ID, issuer, audience, synthetic subject, nonce, issuance and expiry, then corroborates the subject through UserInfo. No redirects or proxy environment settings are used. The maximum transaction duration is five seconds. A shorter caller deadline takes precedence.

Share one client per realm. Keys are cached for 60 seconds. Lookups start at most every five seconds, also for unknown key IDs, and concurrent callers share one. Both keys of a rotation are accepted. An outage leaves unexpired keys usable, and an empty or malformed key set clears the cache at once, so sign-in fails closed. A revoked key can stay trusted for up to 60 seconds when nothing triggers a lookup. Cancelling one caller does not affect others waiting for the same lookup.

Use `client.UserInfo(ctx, accessToken)` to check a session again. Stop on any error. Errors are sanitized and may be compared with `authika.ErrDenied`, `authika.ErrUnavailable`, `context.Canceled` and `context.DeadlineExceeded`. Never log tokens or transaction state. Retry a failed login with a new transaction. Recreating the callback with an old nonce defeats its in-memory replay guard.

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

Endpoint, limits and error codes come from the generated contract file. Change
the [specification](https://github.com/authika-io/authika/tree/main/api)
and regenerate it instead of editing that file.

## Verification and limits

Run `go test ./...` and `go vet ./...`. The tests cover cancellation, timeouts, concurrent replay, malformed tokens, expired tokens, incorrect nonce, audience and key, transport failures and realm isolation. The integration runner `go run ./cmd/live` expects one JSON transaction from the synthetic SDK harness on stdin and returns a nonzero status on failure.

Issue [#152](https://github.com/authika-io/authika/issues/152) tracks durable transaction handling and human security review. `go run ./cmd/live-admin` exercises a running administration example.
