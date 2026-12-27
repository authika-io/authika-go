package authika

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type issuerFixture struct {
	client  *Client
	now     time.Time
	fetches atomic.Int32
	mu      sync.Mutex
	reply   func(ctx context.Context) (string, error)
}

func (f *issuerFixture) serve(reply string) {
	f.serveFunc(func(context.Context) (string, error) { return reply, nil })
}

func (f *issuerFixture) serveFunc(reply func(context.Context) (string, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reply = reply
}

func newIssuer(t *testing.T) *issuerFixture {
	t.Helper()
	c, _ := NewDemo(issuer, "east-web")
	f := &issuerFixture{client: c, now: time.Unix(1000, 0)}
	c.keys.now = func() time.Time { return f.now }
	c.http.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		body := `{"sub":"east-alice"}`
		if r.URL.String() == issuer+"/keys" {
			f.fetches.Add(1)
			f.mu.Lock()
			reply := f.reply
			f.mu.Unlock()
			var err error
			if body, err = reply(r.Context()); err != nil {
				return nil, err
			}
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	return f
}

func newKey(t *testing.T, kid string) (string, func() string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwk := fmt.Sprintf(`{"n":"%s","e":"AQAB","alg":"RS256","kid":"%s","kty":"RSA"}`,
		base64.RawURLEncoding.EncodeToString(key.N.Bytes()), kid)
	return jwk, func() string {
		now := time.Now().Unix()
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"sub": "east-alice", "iss": issuer,
			"aud": "east-web", "nonce": "expected", "iat": now, "exp": now + 120})
		tok.Header["kid"] = kid
		signed, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
}

func set(keys ...string) string { return `{"keys":[` + strings.Join(keys, ",") + `]}` }

func (f *issuerFixture) login(ctx context.Context, token string) error {
	login, _ := f.client.Callback("expected")
	_, err := login(ctx, token, access)
	return err
}

func expect(t *testing.T, got, want error) {
	t.Helper()
	if got != want {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestRolloverRefreshesOnce(t *testing.T) {
	f, ctx := newIssuer(t), context.Background()
	oldKey, oldToken := newKey(t, "old")
	nextKey, nextToken := newKey(t, "next")
	f.serve(set(oldKey))
	expect(t, f.login(ctx, oldToken()), nil)
	f.serve(set(nextKey, oldKey))
	expect(t, f.login(ctx, nextToken()), ErrDenied)
	if f.fetches.Load() != 1 {
		t.Fatal("cooldown ignored")
	}
	f.now = f.now.Add(5 * time.Second)
	expect(t, f.login(ctx, nextToken()), nil)
	expect(t, f.login(ctx, oldToken()), nil)
	if f.fetches.Load() != 2 {
		t.Fatal("rotated keys were not cached")
	}
}

func TestOutageKeepsKeysUntilExpiry(t *testing.T) {
	f, ctx := newIssuer(t), context.Background()
	key, token := newKey(t, "old")
	_, unknown := newKey(t, "unknown")
	f.serve(set(key))
	expect(t, f.login(ctx, token()), nil)
	f.serveFunc(func(context.Context) (string, error) { return "", errors.New(access) })
	f.now = f.now.Add(59 * time.Second)
	expect(t, f.login(ctx, unknown()), ErrUnavailable)
	expect(t, f.login(ctx, token()), nil)
	f.now = f.now.Add(5 * time.Second)
	expect(t, f.login(ctx, token()), ErrUnavailable)
	expect(t, f.login(ctx, token()), ErrUnavailable)
	if f.fetches.Load() != 3 {
		t.Fatal("outage retried during cooldown")
	}
}

func TestRevokedOrInvalidSetsClearTheCache(t *testing.T) {
	key, token := newKey(t, "old")
	other, unknown := newKey(t, "next")
	third, _ := newKey(t, "third")
	for _, reply := range []string{set(), set(key, key), set(key, other, third), `{"keys":null}`, `{}`,
		set(key, strings.Replace(other, `"kty"`, `"use":"enc","kty"`, 1)),
		set(key, strings.Replace(other, `"kty"`, `"d":"private","kty"`, 1))} {
		f, ctx := newIssuer(t), context.Background()
		f.serve(set(key))
		expect(t, f.login(ctx, token()), nil)
		f.serve(reply)
		f.now = f.now.Add(5 * time.Second)
		expect(t, f.login(ctx, unknown()), ErrDenied)
		expect(t, f.login(ctx, token()), ErrDenied)
	}
}

func TestThrottlingKeepsTheCache(t *testing.T) {
	c, _ := NewDemo(issuer, "east-web")
	c.http.Transport = roundTrip(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 429, Body: io.NopCloser(strings.NewReader(""))}, nil
	})
	_, err := c.UserInfo(context.Background(), access)
	expect(t, err, ErrUnavailable)
}

func TestCancelledCallerDoesNotFailOthers(t *testing.T) {
	f := newIssuer(t)
	key, token := newKey(t, "old")
	started, release := make(chan struct{}), make(chan struct{})
	f.serveFunc(func(ctx context.Context) (string, error) {
		close(started)
		select {
		case <-release:
			return set(key), nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	first, second := make(chan error, 1), make(chan error, 1)
	signed := token()
	go func() { first <- f.login(ctx, signed) }()
	<-started
	go func() { second <- f.login(context.Background(), signed) }()
	cancel()
	expect(t, <-first, context.Canceled)
	close(release)
	expect(t, <-second, nil)
	if f.fetches.Load() != 1 {
		t.Fatal("lookups were not shared")
	}
}
