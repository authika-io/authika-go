// Package web signs people in at standard net/http servers. It also fits
// routers that use standard handlers, such as chi.
package web

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/authika-io/authika-go"
)

const maxSessions = 100000

var (
	idPattern   = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	pathPattern = regexp.MustCompile(`^/([!-.0-\[\]-~][!-\[\]-~]*)?$`)

	// ErrOptions means that an option is invalid.
	ErrOptions = errors.New("authika/web: invalid options")
)

// SessionStore keeps signed-in sessions on the server. It holds tokens, so
// protect it like a password. Several processes need a shared store.
type SessionStore interface {
	Put(ctx context.Context, id string, session authika.SavedSession, lifetime time.Duration) error
	// Get reports false for a missing or expired session.
	Get(ctx context.Context, id string) (authika.SavedSession, bool, error)
	Delete(ctx context.Context, id string) error
}

// MemoryStore keeps the sessions of one process. The zero value is ready for
// use. It holds 100000 sessions and drops the oldest beyond that.
type MemoryStore struct {
	mu      sync.Mutex
	entries map[string]entry
	order   []string
}

type entry struct {
	session authika.SavedSession
	until   time.Time
}

// Put implements SessionStore.
func (m *MemoryStore) Put(_ context.Context, id string, session authika.SavedSession, lifetime time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if m.entries == nil {
		m.entries = map[string]entry{}
	}
	// Entries expire in insertion order because every one has the same lifetime.
	for len(m.order) > 0 {
		oldest, present := m.entries[m.order[0]]
		if present && oldest.until.After(now) && len(m.order) < maxSessions {
			break
		}
		delete(m.entries, m.order[0])
		m.order = m.order[1:]
	}
	m.entries[id] = entry{session, now.Add(lifetime)}
	m.order = append(m.order, id)
	return nil
}

// Get implements SessionStore.
func (m *MemoryStore) Get(_ context.Context, id string) (authika.SavedSession, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	found, ok := m.entries[id]
	if !ok || !found.until.After(time.Now()) {
		return authika.SavedSession{}, false, nil
	}
	return found.session, true, nil
}

// Delete implements SessionStore.
func (m *MemoryStore) Delete(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.entries, id)
	return nil
}

// Options changes the defaults.
type Options struct {
	// LoginPath is where Require sends browsers without a session. The default is /login.
	LoginPath string
	// HomePath follows a sign-in and a sign-out. The default is /.
	HomePath string
	// SignOutURL is a registered address. When it is set, a sign-out also ends
	// the browser session at the issuer and returns there.
	SignOutURL string
	// Lifetime limits a session, one hour by default. A sign-out elsewhere
	// takes effect here only after it.
	Lifetime time.Duration
	// Sessions defaults to a MemoryStore.
	Sessions SessionStore
}

// App handles the sign-ins of one application. Create it once and share it.
type App struct {
	signIn          *authika.SignIn
	options         Options
	secure          bool
	pending, cookie string
}

// New accepts a configured sign-in. Its redirect URI must lead to Callback.
func New(signIn *authika.SignIn, options Options) (*App, error) {
	if options.LoginPath == "" {
		options.LoginPath = "/login"
	}
	if options.HomePath == "" {
		options.HomePath = "/"
	}
	if options.Lifetime == 0 {
		options.Lifetime = time.Hour
	}
	if options.Sessions == nil {
		options.Sessions = &MemoryStore{}
	}
	if signIn == nil || options.Lifetime < 0 || !pathPattern.MatchString(options.LoginPath) ||
		!pathPattern.MatchString(options.HomePath) {
		return nil, ErrOptions
	}
	app := &App{signIn: signIn, options: options, pending: "authika-pending", cookie: "authika-session"}
	// Browsers accept this prefix only from the same host over HTTPS.
	if app.secure = strings.HasPrefix(signIn.RedirectURI(), "https:"); app.secure {
		app.pending, app.cookie = "__Host-"+app.pending, "__Host-"+app.cookie
	}
	return app, nil
}

// Login starts a sign-in and redirects to the issuer.
func (a *App) Login(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r, http.MethodGet) {
		return
	}
	address, handle, err := a.signIn.Start(r.Context())
	if err != nil {
		refuse(w, err)
		return
	}
	a.set(w, a.pending, handle, 600)
	redirect(w, address)
}

// Callback finishes a sign-in. Each one works once.
func (a *App) Callback(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r, http.MethodGet) {
		return
	}
	handle, _ := read(r, a.pending)
	if handle != "" {
		a.set(w, a.pending, "", -1)
	}
	session, err := a.signIn.Finish(r.Context(), handle, r.URL.RawQuery)
	if err != nil {
		refuse(w, err)
		return
	}
	saved, err := session.Save()
	if err != nil {
		refuse(w, err)
		return
	}
	// A new ID for every sign-in, so that nobody can fix it in advance.
	id, err := random()
	if err == nil {
		err = a.options.Sessions.Put(r.Context(), id, saved, a.options.Lifetime)
	}
	if err != nil {
		refuse(w, authika.ErrUnavailable)
		return
	}
	if old, ok := read(r, a.cookie); ok {
		_ = a.options.Sessions.Delete(r.Context(), old)
	}
	a.set(w, a.cookie, id, int(a.options.Lifetime.Round(time.Second)/time.Second))
	redirect(w, a.options.HomePath)
}

// Logout ends the session here and at the issuer. It needs POST, so that a
// link or an image cannot sign people out.
func (a *App) Logout(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r, http.MethodPost) {
		return
	}
	address := a.options.HomePath
	if session, ok := a.Session(r); ok {
		id, _ := read(r, a.cookie)
		if a.options.Sessions.Delete(r.Context(), id) != nil {
			refuse(w, authika.ErrUnavailable)
			return
		}
		// The local session is gone, also when the issuer does not answer.
		_ = session.SignOut(r.Context())
		if a.options.SignOutURL != "" {
			if found, err := session.SignOutURL(r.Context(), a.options.SignOutURL); err == nil {
				address = found
			}
		}
	}
	a.set(w, a.cookie, "", -1)
	redirect(w, address)
}

type identityKey struct{}

// Identity returns the person that Require found.
func Identity(ctx context.Context) (authika.Identity, bool) {
	person, ok := ctx.Value(identityKey{}).(authika.Identity)
	return person, ok
}

// Require lets only signed-in people pass. It sends browsers to the login path
// and answers everyone else with 401.
func (a *App) Require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, ok := a.Session(r)
		if ok {
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), identityKey{}, session.Identity())))
			return
		}
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && strings.Contains(r.Header.Get("Accept"), "text/html") {
			redirect(w, a.options.LoginPath)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "Sign-in required", http.StatusUnauthorized)
	})
}

// Session returns the session of a request, for example for its access token.
// Do not refresh it, because other requests can use the same one.
func (a *App) Session(r *http.Request) (*authika.Session, bool) {
	id, ok := read(r, a.cookie)
	if !ok || !idPattern.MatchString(id) {
		return nil, false
	}
	saved, ok, err := a.options.Sessions.Get(r.Context(), id)
	if err != nil || !ok {
		return nil, false
	}
	session, err := a.signIn.Resume(saved)
	return session, err == nil
}

func random() (string, error) {
	var data [32]byte
	_, err := rand.Read(data[:])
	return base64.RawURLEncoding.EncodeToString(data[:]), err
}

// read returns a cookie that occurs exactly once.
func read(r *http.Request, name string) (value string, ok bool) {
	for _, cookie := range r.Cookies() {
		if cookie.Name == name {
			if ok {
				return "", false
			}
			value, ok = cookie.Value, true
		}
	}
	return value, ok
}

func (a *App) set(w http.ResponseWriter, name, value string, seconds int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: seconds, HttpOnly: true,
		Secure: a.secure, SameSite: http.SameSiteLaxMode})
}

func allow(w http.ResponseWriter, r *http.Request, method string) bool {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == method {
		return true
	}
	w.Header().Set("Allow", method)
	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	return false
}

func redirect(w http.ResponseWriter, address string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", address)
	w.WriteHeader(http.StatusSeeOther)
}

func refuse(w http.ResponseWriter, err error) {
	if errors.Is(err, authika.ErrDenied) {
		http.Error(w, "Sign-in failed", http.StatusForbidden)
		return
	}
	http.Error(w, "Sign-in is unavailable", http.StatusServiceUnavailable)
}
