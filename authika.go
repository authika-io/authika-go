// Package authika verifies transactions against Authika's synthetic loopback issuer.
package authika

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var (
	ErrDenied      = errors.New("authika: login rejected")
	ErrUnavailable = errors.New("authika: issuer unavailable")
)

type Client struct {
	issuer, audience, subject string
	http                      *http.Client
}

// NewDemo accepts only the known issuer and audience pairs.
func NewDemo(issuer, audience string) (*Client, error) {
	for _, realm := range []string{"east", "west"} {
		if issuer == "http://127.0.0.1:8081/"+realm && audience == realm+"-web" {
			return &Client{issuer, audience, realm + "-alice", &http.Client{
				Transport:     &http.Transport{DisableCompression: true, MaxResponseHeaderBytes: 16384},
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			}}, nil
		}
	}
	return nil, ErrDenied
}

type Identity struct{ Issuer, Subject string }

// Login consumes its transaction on the first attempt, even on cancellation.
type Login func(ctx context.Context, idToken, accessToken string) (Identity, error)

// Callback binds a single authorization transaction to a server-generated nonce.
func (c *Client) Callback(nonce string) (Login, error) {
	if c == nil || c.http == nil || len(nonce) == 0 || len(nonce) > 256 {
		return nil, ErrDenied
	}
	var used atomic.Bool
	return func(ctx context.Context, idToken, accessToken string) (Identity, error) {
		if used.Swap(true) || ctx == nil || len(idToken) > 8192 || len(accessToken) != 43 {
			return Identity{}, ErrDenied
		}
		if _, ok := decode(accessToken); !ok {
			return Identity{}, ErrDenied
		}
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if ctx.Err() != nil {
			return Identity{}, ctx.Err()
		}
		var claims struct {
			jwt.RegisteredClaims
			Nonce string `json:"nonce"`
		}
		var lookupErr error
		token, err := jwt.ParseWithClaims(idToken, &claims, func(t *jwt.Token) (any, error) {
			kid, ok := t.Header["kid"].(string)
			if !ok || kid == "" || len(t.Header) != 3 || t.Header["typ"] != "JWT" || t.Method != jwt.SigningMethodRS256 {
				return nil, ErrDenied
			}
			var key *rsa.PublicKey
			key, lookupErr = c.key(ctx, kid)
			return key, lookupErr
		}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(c.issuer), jwt.WithAudience(c.audience), jwt.WithSubject(c.subject), jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithStrictDecoding())
		if lookupErr != nil {
			return Identity{}, lookupErr
		}
		if err != nil || !token.Valid || len(claims.Audience) != 1 || claims.Nonce != nonce || claims.IssuedAt == nil || claims.ExpiresAt == nil {
			return Identity{}, ErrDenied
		}
		lifetime := claims.ExpiresAt.Sub(claims.IssuedAt.Time)
		if lifetime <= 0 || lifetime > 120*time.Second {
			return Identity{}, ErrDenied
		}
		info, err := c.UserInfo(ctx, accessToken)
		if err != nil {
			return Identity{}, err
		}
		if info.Subject != claims.Subject || !time.Now().Before(claims.ExpiresAt.Time) {
			return Identity{}, ErrDenied
		}
		return info, nil
	}, nil
}

func decode(value string) ([]byte, bool) {
	data, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return data, err == nil && base64.RawURLEncoding.EncodeToString(data) == value
}

func (c *Client) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	var set struct {
		Keys []struct{ Kty, Alg, Kid, N, E, Use string }
	}
	if err := c.get(ctx, "/keys", "", &set); err != nil {
		return nil, err
	}
	if len(set.Keys) != 1 {
		return nil, ErrDenied
	}
	k := set.Keys[0]
	if k.Kid != kid || k.Kty != "RSA" || k.Alg != "RS256" || k.E != "AQAB" || (k.Use != "" && k.Use != "sig") {
		return nil, ErrDenied
	}
	b, ok := decode(k.N)
	if !ok || len(b) != 256 || b[0] < 128 || b[255]%2 == 0 {
		return nil, ErrDenied
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(b), E: 65537}, nil
}

// UserInfo checks an opaque access token at this client's fixed issuer.
func (c *Client) UserInfo(ctx context.Context, access string) (Identity, error) {
	if c == nil || c.http == nil || ctx == nil || len(access) != 43 {
		return Identity{}, ErrDenied
	}
	if _, ok := decode(access); !ok {
		return Identity{}, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var profile struct{ Sub string }
	if err := c.get(ctx, "/userinfo", access, &profile); err != nil {
		return Identity{}, err
	}
	if profile.Sub != c.subject {
		return Identity{}, ErrDenied
	}
	return Identity{c.issuer, profile.Sub}, nil
}

func (c *Client) get(ctx context.Context, path, access string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.issuer+path, nil)
	if err != nil {
		return ErrDenied
	}
	if access != "" {
		req.Header.Set("Authorization", "Bearer "+access)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 {
		return ErrUnavailable
	}
	if resp.StatusCode != http.StatusOK {
		return ErrDenied
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16385))
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil || len(body) > 16384 {
		return ErrUnavailable
	}
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	if decoder.Decode(out) != nil || decoder.Decode(new(any)) != io.EOF {
		return ErrDenied
	}
	return nil
}
