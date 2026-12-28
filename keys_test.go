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
	c.now = func() time.Time { return f.now }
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

func newKey(t *testing.T, kid string) (string, func() string) { return sizedKey(t, kid, 2048) }

func sizedKey(t *testing.T, kid string, bits int) (string, func() string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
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
	fourth, _ := newKey(t, "fourth")
	for _, reply := range []string{set(), set(key, key), set(key, other, third, fourth), `{"keys":null}`, `{}`, `[1]`, "<html>",
		set(key) + strings.Repeat(" ", maxBody),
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

func TestKeySizesAndFields(t *testing.T) {
	ctx := context.Background()
	for bits, want := range map[int]error{2048: nil, 3072: nil, 4096: nil, 2040: ErrDenied, 4104: ErrDenied} {
		f := newIssuer(t)
		key, token := sizedKey(t, "k", bits)
		f.serve(set(key))
		expect(t, f.login(ctx, token()), want)
	}
	key, token := newKey(t, "k")
	for change, want := range map[string]error{`"key_ops":["verify"],"x5t":"abc",`: nil, `"key_ops":["sign"],`: ErrDenied,
		`"key_ops":"verify",`: ErrDenied, `"p":"AQAB",`: ErrDenied} {
		f := newIssuer(t)
		f.serve(set(strings.Replace(key, `{`, `{`+change, 1)))
		expect(t, f.login(ctx, token()), want)
	}
	f := newIssuer(t)
	f.serve(set(strings.Replace(key, `"alg":"RS256",`, "", 1)))
	expect(t, f.login(ctx, token()), nil)
	for _, n := range []string{"", "AAAA", strings.Repeat("A", 342), strings.Repeat("_", 341) + "8"} {
		if importKeys(map[string]any{"keys": []any{map[string]any{"kid": "k", "kty": "RSA", "e": "AQAB", "n": n}}}) != nil {
			t.Fatal("accepted modulus", n)
		}
	}
}

func TestOtherStatusesKeepTheCache(t *testing.T) {
	for _, status := range []int{302, 401, 404, 429, 503} {
		f, ctx := newIssuer(t), context.Background()
		key, token := newKey(t, "old")
		_, unknown := newKey(t, "next")
		f.serve(set(key))
		expect(t, f.login(ctx, token()), nil)
		inner := f.client.http.Transport
		f.client.http.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			if strings.HasSuffix(r.URL.Path, "/keys") {
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(""))}, nil
			}
			return inner.RoundTrip(r)
		})
		f.now = f.now.Add(5 * time.Second)
		expect(t, f.login(ctx, unknown()), ErrUnavailable)
		expect(t, f.login(ctx, token()), nil)
	}
}

func TestPinnedKeysReplaceTheLookup(t *testing.T) {
	key, token := newKey(t, "old")
	_, unknown := newKey(t, "next")
	f, ctx := newIssuer(t), context.Background()
	pinned, err := NewDemo(issuer, "east-web", WithKeys([]byte(set(key))), WithTimeout(time.Second))
	expect(t, err, nil)
	pinned.http.Transport, f.client = f.client.http.Transport, pinned
	expect(t, f.login(ctx, token()), nil)
	expect(t, f.login(ctx, unknown()), ErrDenied)
	if f.fetches.Load() != 0 {
		t.Fatal("pinned keys were looked up")
	}
}

func TestDiscoveryMustMatchTheIssuer(t *testing.T) {
	const realm = "https://login.example.test/realms/demo"
	metadata := `{"issuer":"` + realm + `","jwks_uri":"` + realm + `/keys","userinfo_endpoint":"` + realm + `/userinfo"}`
	key, _ := newKey(t, "one")
	for _, tc := range []struct {
		reply string
		want  error
	}{
		{metadata, ErrDenied}, // The fixture signs for another issuer.
		{strings.Replace(metadata, `demo","jwks`, `other","jwks`, 1), ErrUnavailable},
		{strings.Replace(metadata, realm+"/keys", "https://other.example.test/keys", 1), ErrUnavailable},
		{strings.Replace(metadata, "/keys", "/../other/keys", 1), ErrUnavailable},
		{strings.Replace(metadata, "demo/userinfo", "demo2/userinfo", 1), ErrUnavailable},
		{"<html>", ErrUnavailable}, {"", ErrUnavailable},
	} {
		c, err := New(realm, "web")
		expect(t, err, nil)
		now, requests := time.Unix(1000, 0), 0
		c.now = func() time.Time { return now }
		c.http.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			requests++
			body := map[string]string{realm + "/.well-known/openid-configuration": tc.reply, realm + "/keys": set(key),
				realm + "/userinfo": `{"sub":"person","name":"x"}`}[r.URL.String()]
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})
		_, token := newKey(t, "one")
		login, _ := c.Callback("expected")
		_, err = login(context.Background(), token(), access)
		expect(t, err, tc.want)
		before := requests
		id, err := c.UserInfo(context.Background(), access)
		if tc.want == ErrDenied {
			if err != nil || id != (Identity{realm, "person"}) || requests != before+1 {
				t.Fatal("endpoints were not kept", id, err)
			}
			continue
		}
		expect(t, err, ErrUnavailable)
		if requests != before {
			t.Fatal("discovery repeated during cooldown")
		}
		now = now.Add(5 * time.Second)
		tc.reply = metadata
		_, err = c.UserInfo(context.Background(), access)
		expect(t, err, nil)
	}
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
