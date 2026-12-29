package authika

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const renewalMargin = 30 * time.Second

var (
	scopesPattern = regexp.MustCompile(`^[!#-\[\]-~]+( [!#-\[\]-~]+)*$`)
	bearerPattern = regexp.MustCompile(`^(?i:bearer) ([A-Za-z0-9_-]{1,256})$`)
)

// sender sends authenticated forms of one application to the issuer.
type sender struct {
	client *Client
	secret string
}

// post sends a form once. A lost answer may have consumed the code or token.
func (s sender) post(ctx context.Context, address string, form url.Values) (map[string]any, error) {
	if address == "" {
		return nil, ErrUnavailable
	}
	if s.secret == "" {
		form.Set("client_id", s.client.audience)
	}
	request, err := http.NewRequest(http.MethodPost, address, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, ErrUnavailable
	}
	// Without this the transport may repeat a request on a reused connection.
	request.GetBody = nil
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if s.secret != "" {
		// Both parts are form-encoded before they are joined (RFC 6749 section 2.3.1).
		request.SetBasicAuth(url.QueryEscape(s.client.audience), s.secret)
	}
	return s.client.send(ctx, request, http.StatusBadRequest, http.StatusUnauthorized)
}

// scopes splits a list. It reports false for a malformed one.
func scopes(value any) ([]string, bool) {
	text, _ := value.(string)
	if len(text) > 1024 || !scopesPattern.MatchString(text) {
		return nil, false
	}
	return strings.Split(text, " "), true
}

func includes(list []string, name string) bool {
	for _, item := range list {
		if item == name {
			return true
		}
	}
	return false
}

// ServiceTokens holds access tokens of a machine client. Create it once and
// share it.
type ServiceTokens struct {
	sender    sender
	scope     string
	requested []string
	turn      chan struct{} // Holds one token while no request is running.

	token               string
	until, renew, retry time.Time
	failure             error
}

// ServiceTokens gets access tokens for this machine client. The audience of
// the client is its client ID.
func (c *Client) ServiceTokens(secret, scope string) (*ServiceTokens, error) {
	requested, ok := scopes(scope)
	if c == nil || c.http == nil || !ok || !accessPattern.MatchString(secret) {
		return nil, ErrDenied
	}
	s := &ServiceTokens{sender: sender{c, secret}, scope: scope, requested: requested, turn: make(chan struct{}, 1)}
	s.turn <- struct{}{}
	return s, nil
}

// Get returns a live access token. Simultaneous callers share one request.
func (s *ServiceTokens) Get(ctx context.Context) (string, error) {
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-s.turn:
	}
	defer func() { s.turn <- struct{}{} }()
	now := s.sender.client.now()
	if now.Before(s.renew) {
		return s.token, nil
	}
	if !now.Before(s.retry) {
		s.failure = s.request(ctx, now)
		if s.failure == nil {
			return s.token, nil
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		s.retry = now.Add(keyCooldown)
	}
	if errors.Is(s.failure, ErrDenied) {
		s.until = time.Time{}
	}
	// An outage leaves an unexpired token usable.
	if s.sender.client.now().Before(s.until) {
		return s.token, nil
	}
	return "", s.failure
}

func (s *ServiceTokens) request(ctx context.Context, now time.Time) error {
	found, err := s.sender.client.endpoints(ctx)
	if err != nil {
		return err
	}
	answer, err := s.sender.post(ctx, found.token, url.Values{"grant_type": {"client_credentials"}, "scope": {s.scope}})
	if err != nil {
		return err
	}
	kind, _ := answer["token_type"].(string)
	token, _ := answer["access_token"].(string)
	life, _ := answer["expires_in"].(float64)
	if !strings.EqualFold(kind, "bearer") || !accessPattern.MatchString(token) || life < 1 || life > 1e9 ||
		life != math.Trunc(life) {
		return ErrDenied
	}
	if answer["scope"] != nil {
		granted, _ := scopes(answer["scope"])
		for _, name := range s.requested {
			if !includes(granted, name) {
				return ErrDenied
			}
		}
	}
	lifetime := time.Duration(life) * time.Second
	margin := lifetime / 2
	if margin > renewalMargin {
		margin = renewalMargin
	}
	s.token, s.until, s.renew, s.retry = token, now.Add(lifetime), now.Add(lifetime-margin), time.Time{}
	return nil
}

// Inspection is what the issuer says about an access token. An inactive one
// has no other data.
type Inspection struct {
	Active   bool
	ClientID string
	Scopes   []string
}

// Inspector checks tokens of requests to an API. Results are never cached, so
// a revocation counts at once.
type Inspector struct{ sender sender }

// Inspector checks access tokens of requests to this API. The audience of the
// client is its client ID.
func (c *Client) Inspector(secret string) (*Inspector, error) {
	if c == nil || c.http == nil || !accessPattern.MatchString(secret) {
		return nil, ErrDenied
	}
	return &Inspector{sender{c, secret}}, nil
}

// Inspect asks the issuer about a token. An unclear answer is ErrUnavailable.
func (i *Inspector) Inspect(ctx context.Context, token string) (Inspection, error) {
	if !accessPattern.MatchString(token) {
		return Inspection{}, nil
	}
	found, err := i.sender.client.endpoints(ctx)
	if err != nil {
		return Inspection{}, err
	}
	answer, err := i.sender.post(ctx, found.introspection, url.Values{"token": {token}})
	if errors.Is(err, ErrDenied) {
		// Refused credentials say nothing about the token.
		err = ErrUnavailable
	}
	if err != nil {
		return Inspection{}, err
	}
	active, ok := answer["active"].(bool)
	if ok && !active {
		return Inspection{}, nil
	}
	client, clientOK := isText(answer["client_id"])
	granted, scopesOK := scopes(answer["scope"])
	if !ok || !clientOK || !scopesOK && answer["scope"] != nil {
		return Inspection{}, ErrUnavailable
	}
	return Inspection{true, client, granted}, nil
}

// Authorize checks the Authorization header of a request and one required
// scope. It returns ErrDenied when either is missing.
func (i *Inspector) Authorize(ctx context.Context, header, scope string) (Inspection, error) {
	match := bearerPattern.FindStringSubmatch(header)
	if match == nil {
		return Inspection{}, ErrDenied
	}
	found, err := i.Inspect(ctx, match[1])
	if err != nil {
		return Inspection{}, err
	}
	if !found.Active || !includes(found.Scopes, scope) {
		return Inspection{}, ErrDenied
	}
	return found, nil
}
