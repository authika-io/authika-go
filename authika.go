// Package authika checks sign-ins of an Authika realm and manages the records
// of the synthetic administration example.
package authika

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	maxBody          = 16384
	maxTokenLifetime = 300
	clockSkew        = 60
)

var (
	// ErrDenied means that the configuration, token or session was rejected.
	ErrDenied = errors.New("authika: login rejected")
	// ErrUnavailable means that the issuer gave no usable answer.
	ErrUnavailable = errors.New("authika: issuer unavailable")

	// HTTPS, or HTTP to a literal loopback address. No query, dot segment or trailing slash.
	issuerPattern = regexp.MustCompile(`^(https://[a-z0-9]([a-z0-9.-]*[a-z0-9])?|http://(127\.0\.0\.1|\[::1\]))` +
		`(:[0-9]{1,5})?(/[A-Za-z0-9_-]+)*$`)
	accessPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)
)

// Client checks sign-ins of one realm. Create it once and share it.
type Client struct {
	issuer, audience string
	http             *http.Client
	timeout          time.Duration
	now              func() time.Time
	pinned           map[string]*rsa.PublicKey
	discovery        discovery
	keys             keyCache
}

// directHTTP ignores proxy settings and never follows redirects.
func directHTTP() *http.Client {
	return &http.Client{
		Transport:     &http.Transport{DisableCompression: true, MaxResponseHeaderBytes: 16384},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// New accepts the issuer of a realm and a client ID from trusted
// configuration. The issuer needs HTTPS, except on 127.0.0.1 and [::1].
func New(issuer, audience string, options ...Option) (*Client, error) {
	s, ok := apply(options)
	if _, valid := isText(audience); !ok || !valid || s.delayed || len(issuer) > 512 || !issuerPattern.MatchString(issuer) {
		return nil, ErrDenied
	}
	c := &Client{issuer: issuer, audience: audience, http: directHTTP(), timeout: s.timeout, now: time.Now}
	if s.pinned {
		var jwks map[string]any
		if json.Unmarshal(s.jwks, &jwks) != nil {
			return nil, ErrDenied
		}
		if c.pinned = importKeys(jwks); len(c.pinned) == 0 {
			return nil, ErrDenied
		}
	}
	return c, nil
}

// NewDemo accepts only the two synthetic issuers, each with its own web client.
func NewDemo(issuer, audience string, options ...Option) (*Client, error) {
	for _, realm := range []string{"east", "west"} {
		if issuer == "http://127.0.0.1:8081/"+realm && audience == realm+"-web" {
			c, err := New(issuer, audience, options...)
			if err == nil {
				c.discovery.known = &endpoints{keys: issuer + "/keys", userinfo: issuer + "/userinfo",
					authorization: issuer + "/authorize", token: issuer + "/token", revocation: issuer + "/revoke"}
			}
			return c, err
		}
	}
	return nil, ErrDenied
}

// Identity is a verified person. Use both fields together as the account key.
type Identity struct{ Issuer, Subject string }

// Login consumes its transaction on the first attempt, even on cancellation.
type Login func(ctx context.Context, idToken, accessToken string) (Identity, error)

// Callback binds a single authorization transaction to a server-generated nonce.
func (c *Client) Callback(nonce string) (Login, error) {
	if _, ok := isText(nonce); !ok || c == nil || c.http == nil {
		return nil, ErrDenied
	}
	var used atomic.Bool
	return func(ctx context.Context, idToken, accessToken string) (Identity, error) {
		if used.Swap(true) || ctx == nil {
			return Identity{}, ErrDenied
		}
		if ctx.Err() != nil {
			return Identity{}, ctx.Err()
		}
		if !accessPattern.MatchString(accessToken) {
			return Identity{}, ErrDenied
		}
		subject, err := c.check(ctx, idToken, nonce)
		if err != nil {
			return Identity{}, err
		}
		info, err := c.UserInfo(ctx, accessToken)
		if err != nil {
			return Identity{}, err
		}
		if info.Subject != subject {
			return Identity{}, ErrDenied
		}
		return info, nil
	}, nil
}

func (c *Client) check(ctx context.Context, idToken, nonce string) (string, error) {
	if len(idToken) > 8192 {
		return "", ErrDenied
	}
	var lookupErr error
	claims := jwt.MapClaims{}
	_, err := jwt.ParseWithClaims(idToken, claims, func(t *jwt.Token) (any, error) {
		kid, ok := isText(t.Header["kid"])
		if !ok || len(t.Header) != 3 || t.Header["typ"] != "JWT" || t.Method != jwt.SigningMethodRS256 {
			return nil, ErrDenied
		}
		var key *rsa.PublicKey
		key, lookupErr = c.key(ctx, kid)
		return key, lookupErr
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithStrictDecoding(), jwt.WithJSONNumber(), jwt.WithoutClaimsValidation())
	if lookupErr != nil {
		return "", lookupErr
	}
	if err != nil {
		return "", ErrDenied
	}
	audience := claims["aud"]
	if list, ok := audience.([]any); ok && len(list) == 1 {
		audience = list[0]
	}
	sole, _ := audience.(string)
	subject, valid := isText(claims["sub"])
	issued, issuedOK := seconds(claims["iat"])
	expires, expiresOK := seconds(claims["exp"])
	now := time.Now().Unix()
	if value, present := claims["nbf"]; present {
		if starts, ok := seconds(value); !ok || starts > now+clockSkew {
			return "", ErrDenied
		}
	}
	if !valid || !issuedOK || !expiresOK || claims["iss"] != c.issuer || sole != c.audience || claims["nonce"] != nonce ||
		issued > now+clockSkew || expires <= now || expires <= issued || expires-issued > maxTokenLifetime {
		return "", ErrDenied
	}
	return subject, nil
}

func seconds(value any) (int64, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	result, err := number.Int64()
	return result, err == nil && result >= 0
}

func decode(value string) ([]byte, bool) {
	data, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return data, err == nil && base64.RawURLEncoding.EncodeToString(data) == value
}

// UserInfo checks that an access token still belongs to a live session.
func (c *Client) UserInfo(ctx context.Context, access string) (Identity, error) {
	if c == nil || c.http == nil || ctx == nil || !accessPattern.MatchString(access) {
		return Identity{}, ErrDenied
	}
	if ctx.Err() != nil {
		return Identity{}, ctx.Err()
	}
	endpoints, err := c.endpoints(ctx)
	if err != nil {
		return Identity{}, err
	}
	profile, err := c.get(ctx, endpoints.userinfo, access)
	if err != nil {
		return Identity{}, err
	}
	subject, ok := isText(profile["sub"])
	if !ok {
		return Identity{}, ErrDenied
	}
	return Identity{c.issuer, subject}, nil
}

// get returns the JSON object of a 200 answer, or nil when it is too large or
// something else. The caller's own cancellation is reported as such.
func (c *Client) get(ctx context.Context, url, access string) (map[string]any, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	if access != "" {
		req.Header.Set("Authorization", "Bearer "+access)
	}
	return c.send(ctx, req, http.StatusUnauthorized, http.StatusForbidden)
}

func (c *Client) send(parent context.Context, req *http.Request, refusals ...int) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(parent, c.timeout)
	defer cancel()
	failed := func() (map[string]any, error) {
		if parent.Err() != nil {
			return nil, parent.Err()
		}
		return nil, ErrUnavailable
	}
	resp, err := c.http.Do(req.WithContext(ctx))
	if err != nil {
		return failed()
	}
	defer resp.Body.Close()
	for _, status := range refusals {
		if resp.StatusCode == status {
			return nil, ErrDenied
		}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, ErrUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return failed()
	}
	var result map[string]any
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	if len(body) > maxBody || decoder.Decode(&result) != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, nil
	}
	return result, nil
}
