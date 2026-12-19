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

Only east/east-web and west/west-web are supported. Each attempt loads the realm's current public key, verifies RS256, key ID, issuer, audience, synthetic subject, nonce, issuance and expiry, then corroborates the subject through UserInfo. No redirects or proxy environment settings are used. The maximum transaction duration is five seconds. A shorter caller deadline takes precedence.

Use `client.UserInfo(ctx, accessToken)` to check a session again. Stop on any error. Errors are sanitized and may be compared with `authika.ErrDenied`, `authika.ErrUnavailable`, `context.Canceled` and `context.DeadlineExceeded`. Never log tokens or transaction state. Retry a failed login with a new transaction. Recreating the callback with an old nonce defeats its in-memory replay guard.

## Verification and limits

Run `go test ./...` and `go vet ./...`. The tests cover cancellation, timeouts, concurrent replay, malformed tokens, expired tokens, incorrect nonce, audience and key, transport failures and realm isolation. The integration runner `go run ./cmd/live` expects one JSON transaction from the synthetic SDK harness on stdin and returns a nonzero status on failure.

Issue [#152](https://github.com/authika-io/authika/issues/152) remains open for the admin API contract, durable transaction handling and human security review. This client exposes only UserInfo and login verification. The local demo has no administrative HTTP API.
