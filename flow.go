package authika

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	pendingLifetime = 10 * time.Minute
	maxPending      = 10000
)

var scopePattern = regexp.MustCompile(`^openid( [a-z_]+)*$`)

// Pending is a started sign-in. Treat it as a secret.
type Pending struct{ State, Nonce, Verifier string }

// TransactionStore keeps pending sign-ins. Several processes need a shared
// store. Take must return and remove the value in one atomic step, and report
// false for a missing or expired key.
type TransactionStore interface {
	Put(ctx context.Context, key string, value Pending, lifetime time.Duration) error
	Take(ctx context.Context, key string) (Pending, bool, error)
}

// MemoryStore keeps up to 10000 pending sign-ins of one process. The zero
// value is ready for use.
type MemoryStore struct {
	mu      sync.Mutex
	entries map[string]storedPending
	order   []string
}

type storedPending struct {
	value Pending
	until time.Time
}

// Put implements TransactionStore.
func (m *MemoryStore) Put(_ context.Context, key string, value Pending, lifetime time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if m.entries == nil {
		m.entries = map[string]storedPending{}
	}
	// Entries expire in insertion order because every one has the same lifetime.
	for len(m.order) > 0 {
		entry, present := m.entries[m.order[0]]
		if present && entry.until.After(now) && len(m.order) < maxPending {
			break
		}
		delete(m.entries, m.order[0])
		m.order = m.order[1:]
	}
	m.entries[key] = storedPending{value, now.Add(lifetime)}
	m.order = append(m.order, key)
	return nil
}

// Take implements TransactionStore.
func (m *MemoryStore) Take(_ context.Context, key string) (Pending, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.entries[key]
	delete(m.entries, key)
	if !ok || !entry.until.After(time.Now()) {
		return Pending{}, false, nil
	}
	return entry.value, true, nil
}

// SignInOptions describes one application.
type SignInOptions struct {
	// RedirectURI must equal the registered address.
	RedirectURI string
	// ClientSecret is empty for a public client.
	ClientSecret string
	// Scope starts with openid, which is also the default.
	Scope string
	// Store defaults to a MemoryStore.
	Store TransactionStore
}

// SignIn handles whole sign-ins. Create it once and share it.
type SignIn struct {
	client  *Client
	options SignInOptions
}

func isRedirect(value string) bool {
	u, err := url.Parse(value)
	if err != nil || len(value) > 2048 || strings.ContainsAny(value, "# \\") || u.User != nil || u.Hostname() == "" {
		return false
	}
	return u.Scheme == "https" || u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")
}

// SignIn accepts the configuration of an application registered as the
// client's audience.
func (c *Client) SignIn(options SignInOptions) (*SignIn, error) {
	if options.Scope == "" {
		options.Scope = "openid"
	}
	if options.Store == nil {
		options.Store = &MemoryStore{}
	}
	if c == nil || c.http == nil || !isRedirect(options.RedirectURI) || len(options.Scope) > 256 || !scopePattern.MatchString(options.Scope) ||
		options.ClientSecret != "" && !accessPattern.MatchString(options.ClientSecret) {
		return nil, ErrDenied
	}
	return &SignIn{c, options}, nil
}

func random() (string, error) {
	var data [32]byte
	_, err := rand.Read(data[:])
	return base64.RawURLEncoding.EncodeToString(data[:]), err
}

// Start creates a sign-in for one browser. Redirect it to the address and keep
// the handle in an HttpOnly, SameSite=Lax cookie.
func (s *SignIn) Start(ctx context.Context) (address, handle string, err error) {
	found, err := s.client.endpoints(ctx)
	if err != nil {
		return "", "", err
	}
	if found.authorization == "" {
		return "", "", ErrUnavailable
	}
	var values [4]string
	for i := range values {
		if values[i], err = random(); err != nil {
			return "", "", ErrUnavailable
		}
	}
	pending := Pending{values[1], values[2], values[3]}
	if s.options.Store.Put(ctx, values[0], pending, pendingLifetime) != nil {
		return "", "", failure(ctx)
	}
	challenge := sha256.Sum256([]byte(pending.Verifier))
	query := url.Values{"client_id": {s.client.audience}, "redirect_uri": {s.options.RedirectURI},
		"response_type": {"code"}, "scope": {s.options.Scope}, "state": {pending.State}, "nonce": {pending.Nonce},
		"code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}}
	return found.authorization + "?" + query.Encode(), values[0], nil
}

func failure(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return ErrUnavailable
}

// only returns the value of a parameter that must occur exactly once.
func only(query url.Values, name string) (string, bool) {
	values := query[name]
	return strings.Join(values, ""), len(values) == 1 && values[0] != "" && len(values[0]) <= 2048
}

// Finish takes the handle of this browser and the raw query of the callback.
// It consumes the sign-in even when it fails.
func (s *SignIn) Finish(ctx context.Context, handle, query string) (*Session, error) {
	if !accessPattern.MatchString(handle) {
		return nil, ErrDenied
	}
	pending, ok, err := s.options.Store.Take(ctx, handle)
	if err != nil {
		return nil, failure(ctx)
	}
	fields, err := url.ParseQuery(query)
	state, stateOK := only(fields, "state")
	issuer, issuerOK := only(fields, "iss")
	code, codeOK := only(fields, "code")
	if !ok || err != nil || !stateOK || !issuerOK || !codeOK || issuer != s.client.issuer || fields.Has("error") ||
		subtle.ConstantTimeCompare([]byte(state), []byte(pending.State)) != 1 {
		return nil, ErrDenied
	}
	verify, err := s.client.Callback(pending.Nonce)
	if err != nil {
		return nil, err
	}
	answer, access, refresh, err := s.tokens(ctx, url.Values{"grant_type": {"authorization_code"}, "code": {code},
		"code_verifier": {pending.Verifier}, "redirect_uri": {s.options.RedirectURI}})
	if err != nil {
		return nil, err
	}
	id, _ := answer["id_token"].(string)
	identity, err := verify(ctx, id, access)
	if err != nil {
		return nil, err
	}
	return s.session(identity, id, access, refresh), nil
}

// post sends a form once. A lost answer may have consumed the code or token.
func (s *SignIn) post(ctx context.Context, address string, form url.Values) (map[string]any, error) {
	if address == "" {
		return nil, ErrUnavailable
	}
	if s.options.ClientSecret == "" {
		form.Set("client_id", s.client.audience)
	}
	request, err := http.NewRequest(http.MethodPost, address, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, ErrUnavailable
	}
	// Without this the transport may repeat a request on a reused connection.
	request.GetBody = nil
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if s.options.ClientSecret != "" {
		request.SetBasicAuth(s.client.audience, s.options.ClientSecret)
	}
	return s.client.send(ctx, request, http.StatusBadRequest, http.StatusUnauthorized)
}

func (s *SignIn) tokens(ctx context.Context, form url.Values) (answer map[string]any, access, refresh string, err error) {
	found, err := s.client.endpoints(ctx)
	if err != nil {
		return nil, "", "", err
	}
	if answer, err = s.post(ctx, found.token, form); err != nil {
		return nil, "", "", err
	}
	kind, _ := answer["token_type"].(string)
	access, _ = answer["access_token"].(string)
	refresh, _ = answer["refresh_token"].(string)
	if !strings.EqualFold(kind, "bearer") || !accessPattern.MatchString(access) || !accessPattern.MatchString(refresh) {
		return nil, "", "", ErrDenied
	}
	return answer, access, refresh, nil
}

// SavedSession is plain data for a server-side session store. Protect it like
// a password.
type SavedSession struct{ Issuer, Audience, Subject, IDToken, AccessToken, RefreshToken string }

// Session is a signed-in person. Goroutines can share it.
type Session struct {
	identity Identity
	signIn   *SignIn
	turn     chan struct{} // Holds one token while no request is running.

	mu     sync.Mutex
	saved  SavedSession
	count  int
	closed bool
}

func (s *SignIn) session(identity Identity, id, access, refresh string) *Session {
	session := &Session{identity: identity, signIn: s, turn: make(chan struct{}, 1),
		saved: SavedSession{identity.Issuer, s.client.audience, identity.Subject, id, access, refresh}}
	session.turn <- struct{}{}
	return session
}

// Resume continues with data from Session.Save. Only one holder may refresh at
// a time.
func (s *SignIn) Resume(saved SavedSession) (*Session, error) {
	if saved.Issuer != s.client.issuer || saved.Audience != s.client.audience || saved.Subject == "" ||
		!accessPattern.MatchString(saved.AccessToken) || !accessPattern.MatchString(saved.RefreshToken) {
		return nil, ErrDenied
	}
	return s.session(Identity{saved.Issuer, saved.Subject}, saved.IDToken, saved.AccessToken, saved.RefreshToken), nil
}

// Identity returns the verified person.
func (s *Session) Identity() Identity { return s.identity }

// Save returns the current tokens, or ErrDenied after the session ended.
func (s *Session) Save() (SavedSession, error) {
	saved, _, open := s.read()
	if !open {
		return SavedSession{}, ErrDenied
	}
	return saved, nil
}

// AccessToken returns the current access token, or an empty string after the
// session ended.
func (s *Session) AccessToken() string {
	saved, _, open := s.read()
	if !open {
		return ""
	}
	return saved.AccessToken
}

func (s *Session) read() (SavedSession, int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saved, s.count, !s.closed
}

func (s *Session) end() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
}

// Refresh returns a new access token. Simultaneous callers share one request.
// Any failure ends the session, because the issuer may have used up the token.
// Cancelling the context while waiting for another caller does not.
func (s *Session) Refresh(ctx context.Context) (string, error) {
	_, seen, _ := s.read()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-s.turn:
	}
	defer func() { s.turn <- struct{}{} }()
	saved, count, open := s.read()
	if !open {
		return "", ErrDenied
	}
	if count != seen {
		return saved.AccessToken, nil
	}
	_, access, refresh, err := s.signIn.tokens(ctx, url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {saved.RefreshToken}})
	if err == nil && refresh == saved.RefreshToken {
		err = ErrDenied
	}
	if err != nil {
		s.end()
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saved.AccessToken, s.saved.RefreshToken = access, refresh
	s.count++
	if s.closed {
		return "", ErrDenied
	}
	return access, nil
}

// SignOut ends local access at once, then the session at the issuer.
func (s *Session) SignOut(ctx context.Context) error {
	if _, _, open := s.read(); !open {
		return nil
	}
	s.end()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.turn:
	}
	defer func() { s.turn <- struct{}{} }()
	saved, _, _ := s.read()
	found, err := s.signIn.client.endpoints(ctx)
	if err == nil {
		_, err = s.signIn.post(ctx, found.revocation, url.Values{"token": {saved.RefreshToken}})
	}
	return err
}

// SignOutURL returns the address that also ends the browser session at the
// issuer. The return address is optional and must be registered.
func (s *Session) SignOutURL(ctx context.Context, returnTo string) (string, error) {
	found, err := s.signIn.client.endpoints(ctx)
	if err != nil {
		return "", err
	}
	if found.endSession == "" {
		return "", ErrUnavailable
	}
	s.mu.Lock()
	query := url.Values{"id_token_hint": {s.saved.IDToken}}
	s.mu.Unlock()
	if returnTo != "" {
		if !isRedirect(returnTo) {
			return "", ErrDenied
		}
		query.Set("post_logout_redirect_uri", returnTo)
	}
	return found.endSession + "?" + query.Encode(), nil
}
