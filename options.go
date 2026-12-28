package authika

import "time"

const (
	defaultTimeout    = 5 * time.Second
	defaultRetryDelay = 100 * time.Millisecond
	maxTimeout        = 10 * time.Second
	maxRetryDelay     = time.Second
)

// Option changes a client at construction.
type Option func(*settings)

type settings struct {
	timeout, retryDelay time.Duration
	jwks                []byte
	pinned, delayed     bool
}

// WithTimeout limits each request to at most ten seconds. The default is five.
// A shorter deadline of the caller's context takes precedence.
func WithTimeout(limit time.Duration) Option { return func(s *settings) { s.timeout = limit } }

// WithKeys pins a trusted JSON Web Key Set with one to three keys. It replaces
// the key lookup at the issuer. NewAdmin refuses it.
func WithKeys(jwks []byte) Option { return func(s *settings) { s.jwks, s.pinned = jwks, true } }

// WithRetryDelay sets the first pause between attempts of an administration
// read, at most one second. Each further pause doubles. New and NewDemo refuse it.
func WithRetryDelay(delay time.Duration) Option {
	return func(s *settings) { s.retryDelay, s.delayed = delay, true }
}

func apply(options []Option) (settings, bool) {
	s := settings{timeout: defaultTimeout, retryDelay: defaultRetryDelay}
	for _, option := range options {
		if option == nil {
			return s, false
		}
		option(&s)
	}
	return s, s.timeout > 0 && s.timeout <= maxTimeout && s.retryDelay >= 0 && s.retryDelay <= maxRetryDelay
}
