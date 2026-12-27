package authika

import (
	"context"
	"crypto/rsa"
	"math/big"
	"sync"
	"time"
)

const (
	keyLifetime = 60 * time.Second
	keyCooldown = 5 * time.Second
)

// keyCache shares one realm's public keys between logins. Lookups start at
// most once per cooldown, including for unknown key IDs.
type keyCache struct {
	now func() time.Time

	mu      sync.Mutex
	keys    map[string]*rsa.PublicKey
	until   time.Time
	retry   time.Time
	pending *lookup
}

type lookup struct {
	done chan struct{}
	err  error
}

type jwk struct{ Kty, Alg, Kid, N, E, Use string }

func (c *Client) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	cache := &c.keys
	cache.mu.Lock()
	now := cache.now()
	fresh := now.Before(cache.until)
	if key := cache.keys[kid]; fresh && key != nil {
		cache.mu.Unlock()
		return key, nil
	}
	if cache.pending == nil {
		if now.Before(cache.retry) {
			cache.mu.Unlock()
			if fresh {
				return nil, ErrDenied
			}
			return nil, ErrUnavailable
		}
		cache.retry = now.Add(keyCooldown)
		cache.pending = &lookup{done: make(chan struct{})}
		// Detach the shared request so that one cancelled caller cannot fail the rest.
		go c.refresh(cache.pending, now)
	}
	pending := cache.pending
	cache.mu.Unlock()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-pending.done:
	}
	if pending.err != nil {
		return nil, pending.err
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if key := cache.keys[kid]; key != nil {
		return key, nil
	}
	return nil, ErrDenied
}

func (c *Client) refresh(pending *lookup, started time.Time) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var set struct{ Keys []jwk }
	err := c.get(ctx, "/keys", "", &set)
	if err == context.DeadlineExceeded {
		err = ErrUnavailable
	}

	cache := &c.keys
	cache.mu.Lock()
	defer cache.mu.Unlock()
	// An outage leaves unexpired keys usable. Any answer replaces them, so an
	// empty or invalid set takes effect at once.
	if err != ErrUnavailable {
		cache.keys, cache.until = nil, started.Add(keyLifetime)
		if err == nil {
			cache.keys, err = importKeys(set.Keys)
		}
	}
	pending.err = err
	cache.pending = nil
	close(pending.done)
}

// importKeys accepts one key, or two while a rotation overlaps, and rejects
// the whole set if any member is unexpected.
func importKeys(set []jwk) (map[string]*rsa.PublicKey, error) {
	if len(set) == 0 || len(set) > 2 {
		return nil, ErrDenied
	}
	keys := make(map[string]*rsa.PublicKey, len(set))
	for _, k := range set {
		if k.Kid == "" || keys[k.Kid] != nil || k.Kty != "RSA" || k.Alg != "RS256" || k.E != "AQAB" ||
			(k.Use != "" && k.Use != "sig") {
			return nil, ErrDenied
		}
		b, ok := decode(k.N)
		if !ok || len(b) != 256 || b[0] < 128 || b[255]%2 == 0 {
			return nil, ErrDenied
		}
		keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(b), E: 65537}
	}
	return keys, nil
}
