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
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (fn roundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

const issuer = "http://127.0.0.1:8081/east"

var access = strings.Repeat("A", 43)

func fixture(t *testing.T) (*Client, func(string, string, int64) string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := NewDemo(issuer, "east-web")
	jwks := fmt.Sprintf(`{"keys":[{"n":"%s","e":"AQAB","alg":"RS256","kid":"one","kty":"RSA"}]}`, base64.RawURLEncoding.EncodeToString(key.N.Bytes()))
	c.http.Transport = roundTrip(func(req *http.Request) (*http.Response, error) {
		body := jwks
		switch req.URL.String() {
		case issuer + "/keys":
			if req.Header.Get("Authorization") != "" {
				t.Error("unexpected authorization")
			}
		case issuer + "/userinfo":
			if req.Header.Get("Authorization") != "Bearer "+access {
				t.Error("incorrect authorization")
			}
			body = `{"sub":"east-alice"}`
		default:
			t.Error("unexpected route")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	return c, func(aud, kid string, exp int64) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"sub": "east-alice", "iss": issuer, "aud": aud, "nonce": "expected", "iat": exp - 120, "exp": exp})
		tok.Header["kid"] = kid
		signed, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
}

func TestOneUse(t *testing.T) {
	c, sign := fixture(t)
	token := sign("east-web", "one", time.Now().Unix()+120)
	login, _ := c.Callback("expected")
	done := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			id, err := login(context.Background(), token, access)
			if err == nil && id != (Identity{issuer, "east-alice"}) {
				t.Error("wrong identity")
			}
			done <- err
		}()
	}
	a, b := <-done, <-done
	if !(a == nil && b == ErrDenied || b == nil && a == ErrDenied) {
		t.Fatalf("outcomes %v, %v", a, b)
	}
}

func TestReject(t *testing.T) {
	c, sign := fixture(t)
	exp := time.Now().Unix() + 120
	valid := sign("east-web", "one", exp)
	for _, tc := range []struct{ token, nonce string }{
		{"bad", "expected"}, {valid, "wrong"}, {valid + "A", "expected"},
		{sign("west-web", "one", exp), "expected"},
		{sign("east-web", "unknown", exp), "expected"},
		{sign("east-web", "one", exp-120), "expected"},
	} {
		login, _ := c.Callback(tc.nonce)
		if _, err := login(context.Background(), tc.token, access); err != ErrDenied {
			t.Fatal("expected rejection")
		}
	}
	if _, err := NewDemo(issuer, "west-web"); err != ErrDenied {
		t.Fatal("cross-realm config")
	}
}

func TestCancellation(t *testing.T) {
	c, _ := NewDemo(issuer, "east-web")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	login, _ := c.Callback("nonce")
	if _, err := login(ctx, "a", access); err != context.Canceled {
		t.Fatal(err)
	}
	if _, err := login(context.Background(), "a", access); err != ErrDenied {
		t.Fatal("reused callback")
	}
	c.http.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	ctx, stop := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer stop()
	if _, err := c.UserInfo(ctx, access); err != context.DeadlineExceeded {
		t.Fatal(err)
	}
}

func TestTransport(t *testing.T) {
	c, _ := NewDemo(issuer, "east-web")
	c.http.Transport = roundTrip(func(*http.Request) (*http.Response, error) { return nil, errors.New(access) })
	if _, err := c.UserInfo(context.Background(), access); err != ErrUnavailable {
		t.Fatal("leaked upstream error")
	}
	for _, code := range []int{200, 302, 401} {
		c.http.Transport = roundTrip(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(`{"sub":"west-alice"}`))}, nil
		})
		if _, err := c.UserInfo(context.Background(), access); err != ErrDenied {
			t.Fatal("unexpected success")
		}
	}
}
