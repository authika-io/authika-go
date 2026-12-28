package authika

import (
	"context"
	"crypto/rsa"
	"errors"
	"math/big"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	keyLifetime = 60 * time.Second
	keyCooldown = 5 * time.Second
	maxKeys     = 3
)

var errCooling = errors.New("authika: lookup is cooling down")

// throttle shares one attempt between concurrent callers and starts at most
// one per cooldown.
type throttle struct {
	mu      sync.Mutex
	retry   time.Time
	pending *attempt
}

type attempt struct {
	done chan struct{}
	err  error
}

func (t *throttle) run(ctx context.Context, now time.Time, work func(context.Context) error) error {
	t.mu.Lock()
	if t.pending == nil {
		if now.Before(t.retry) {
			t.mu.Unlock()
			return errCooling
		}
		t.retry = now.Add(keyCooldown)
		current := &attempt{done: make(chan struct{})}
		t.pending = current
		// Detach the shared request so that one cancelled caller cannot fail the rest.
		go func() {
			err := work(context.Background())
			t.mu.Lock()
			defer t.mu.Unlock()
			current.err, t.pending = err, nil
			close(current.done)
		}()
	}
	pending := t.pending
	t.mu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-pending.done:
		return pending.err
	}
}

type endpoints struct{ keys, userinfo, authorization, token, revocation, endSession, introspection string }

// discovery holds the endpoints of a configured issuer. They are read once and
// only accepted below the issuer.
type discovery struct {
	throttle throttle
	mu       sync.Mutex
	known    *endpoints
}

var pathBelow = regexp.MustCompile(`^(/[A-Za-z0-9_-]+)+$`)

func (c *Client) below(value any) (string, bool) {
	url, ok := value.(string)
	if !ok || !strings.HasPrefix(url, c.issuer) || !pathBelow.MatchString(url[len(c.issuer):]) {
		return "", false
	}
	return url, true
}

func (c *Client) endpoints(ctx context.Context) (endpoints, error) {
	d := &c.discovery
	read := func() *endpoints {
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.known
	}
	if known := read(); known != nil {
		return *known, nil
	}
	err := d.throttle.run(ctx, c.now(), func(ctx context.Context) error {
		data, err := c.get(ctx, c.issuer+"/.well-known/openid-configuration", "")
		if err != nil {
			return ErrUnavailable
		}
		keys, keysOK := c.below(data["jwks_uri"])
		userinfo, userinfoOK := c.below(data["userinfo_endpoint"])
		if data["issuer"] != c.issuer || !keysOK || !userinfoOK {
			return ErrUnavailable
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		found := endpoints{keys: keys, userinfo: userinfo}
		// These are empty when the issuer does not offer them below itself.
		found.authorization, _ = c.below(data["authorization_endpoint"])
		found.token, _ = c.below(data["token_endpoint"])
		found.revocation, _ = c.below(data["revocation_endpoint"])
		found.endSession, _ = c.below(data["end_session_endpoint"])
		found.introspection, _ = c.below(data["introspection_endpoint"])
		d.known = &found
		return nil
	})
	if known := read(); known != nil {
		return *known, nil
	}
	if err == errCooling {
		err = ErrUnavailable
	}
	return endpoints{}, err
}

// keyCache shares one realm's public keys between logins. Lookups start at
// most once per cooldown, including for unknown key IDs.
type keyCache struct {
	throttle throttle
	mu       sync.Mutex
	keys     map[string]*rsa.PublicKey
	until    time.Time
}

func (k *keyCache) find(kid string, now time.Time) (key *rsa.PublicKey, fresh bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !now.Before(k.until) {
		return nil, false
	}
	return k.keys[kid], true
}

func (c *Client) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	if c.pinned != nil {
		if key := c.pinned[kid]; key != nil {
			return key, nil
		}
		return nil, ErrDenied
	}
	now := c.now()
	if key, _ := c.keys.find(kid, now); key != nil {
		return key, nil
	}
	err := c.keys.throttle.run(ctx, now, func(ctx context.Context) error {
		endpoints, err := c.endpoints(ctx)
		if err != nil {
			return ErrUnavailable
		}
		// An outage leaves unexpired keys usable. Any 200 answer replaces them,
		// so an empty or unreadable set takes effect at once.
		data, err := c.get(ctx, endpoints.keys, "")
		if err != nil {
			return ErrUnavailable
		}
		c.keys.mu.Lock()
		defer c.keys.mu.Unlock()
		c.keys.keys, c.keys.until = importKeys(data), now.Add(keyLifetime)
		return nil
	})
	if err != nil && err != errCooling {
		return nil, err
	}
	key, fresh := c.keys.find(kid, now)
	if key != nil {
		return key, nil
	}
	if fresh {
		return nil, ErrDenied
	}
	return nil, ErrUnavailable
}

func isText(value any) (string, bool) {
	text, ok := value.(string)
	return text, ok && len(text) > 0 && len(text) <= 256
}

// importKeys accepts up to three keys, as published during a rotation. It
// returns nil for the whole set if any member is unexpected.
func importKeys(data map[string]any) map[string]*rsa.PublicKey {
	set, ok := data["keys"].([]any)
	if !ok || len(set) > maxKeys {
		return nil
	}
	keys := make(map[string]*rsa.PublicKey, len(set))
	for _, member := range set {
		k, _ := member.(map[string]any)
		kid, ok := isText(k["kid"])
		if !ok || keys[kid] != nil || k["kty"] != "RSA" || k["e"] != "AQAB" {
			return nil
		}
		if alg, given := k["alg"]; given && alg != "RS256" {
			return nil
		}
		if use, given := k["use"]; given && use != "sig" {
			return nil
		}
		if operations, given := k["key_ops"]; given {
			list, _ := operations.([]any)
			verifies := false
			for _, operation := range list {
				verifies = verifies || operation == "verify"
			}
			if !verifies {
				return nil
			}
		}
		for _, private := range []string{"d", "p", "q", "dp", "dq", "qi", "oth"} {
			if _, given := k[private]; given {
				return nil
			}
		}
		text, _ := k["n"].(string)
		raw, ok := decode(text)
		n := new(big.Int).SetBytes(raw)
		if !ok || n.BitLen() < 2048 || n.BitLen() > 4096 || n.Bit(0) == 0 {
			return nil
		}
		keys[kid] = &rsa.PublicKey{N: n, E: 65537}
	}
	return keys
}
