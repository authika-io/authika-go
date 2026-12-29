package authika

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const callback = "https://app.example.test/callback"

// flowIssuer has one-use codes and rotating refresh tokens.
type flowIssuer struct {
	t      *testing.T
	url    string
	signIn *SignIn

	mu     sync.Mutex
	grants map[string]url.Values
	forms  []url.Values
	auth   string
	serial int
	status int
	change map[string]any
}

func newFlow(t *testing.T, options SignInOptions) *flowIssuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &flowIssuer{t: t, grants: map[string]url.Values{}}
	reply := func(w http.ResponseWriter, value any) { _ = json.NewEncoder(w).Encode(value) }
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch strings.TrimPrefix(r.URL.Path, "/realms/demo") {
		case "/.well-known/openid-configuration":
			reply(w, map[string]string{"issuer": f.url, "jwks_uri": f.url + "/keys", "userinfo_endpoint": f.url + "/userinfo",
				"authorization_endpoint": f.url + "/authorize", "token_endpoint": f.url + "/token",
				"revocation_endpoint": f.url + "/revoke", "end_session_endpoint": f.url + "/logout"})
		case "/keys":
			_, _ = fmt.Fprintf(w, `{"keys":[{"kty":"RSA","kid":"local","e":"AQAB","n":"%s"}]}`,
				base64.RawURLEncoding.EncodeToString(key.N.Bytes()))
		case "/userinfo":
			reply(w, map[string]string{"sub": "alice"})
		default:
			f.token(w, r, key)
		}
	}))
	t.Cleanup(server.Close)
	f.url = server.URL + "/realms/demo"
	client, err := New(f.url, "web")
	if err != nil {
		t.Fatal(err)
	}
	options.RedirectURI = callback
	if f.signIn, err = client.SignIn(options); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *flowIssuer) token(w http.ResponseWriter, r *http.Request, key *rsa.PrivateKey) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_ = r.ParseForm()
	f.forms, f.auth = append(f.forms, r.PostForm), r.Header.Get("Authorization")
	if f.status != 0 {
		w.WriteHeader(f.status)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/revoke") {
		return
	}
	credential := r.PostForm.Get("code") + r.PostForm.Get("refresh_token")
	grant, known := f.grants[credential]
	delete(f.grants, credential)
	proof := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	first := r.PostForm.Has("code")
	if !known || first && base64.RawURLEncoding.EncodeToString(proof[:]) != grant.Get("code_challenge") {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	f.serial++
	refresh := fmt.Sprint("refresh", f.serial)
	f.grants[refresh] = grant
	answer := map[string]any{"token_type": "Bearer", "access_token": fmt.Sprint("access", f.serial), "refresh_token": refresh}
	if first {
		now := time.Now().Unix()
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"iss": f.url, "aud": "web", "sub": "alice",
			"nonce": grant.Get("nonce"), "iat": now, "exp": now + 300})
		token.Header["kid"] = "local"
		answer["id_token"], _ = token.SignedString(key)
	}
	for name, value := range f.change {
		answer[name] = value
	}
	_ = json.NewEncoder(w).Encode(answer)
}

// approve acts as the browser and returns the query of the callback.
func (f *flowIssuer) approve(address string, change ...string) string {
	parsed, _ := url.Parse(address)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.serial++
	code := fmt.Sprint("code", f.serial)
	f.grants[code] = parsed.Query()
	query := url.Values{"code": {code}, "state": {parsed.Query().Get("state")}, "iss": {f.url}}
	for i := 0; i < len(change); i += 2 {
		query.Set(change[i], change[i+1])
	}
	return query.Encode()
}

func (f *flowIssuer) start() (string, string) {
	f.t.Helper()
	address, handle, err := f.signIn.Start(context.Background())
	expect(f.t, err, nil)
	return address, handle
}

func (f *flowIssuer) session() *Session {
	f.t.Helper()
	address, handle := f.start()
	session, err := f.signIn.Finish(context.Background(), handle, f.approve(address))
	expect(f.t, err, nil)
	return session
}

func (f *flowIssuer) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.forms)
}

func TestWholeSignIn(t *testing.T) {
	f, ctx := newFlow(t, SignInOptions{}), context.Background()
	session := f.session()
	if session.Identity() != (Identity{f.url, "alice"}) {
		t.Fatal("wrong identity")
	}
	first := session.AccessToken()
	var group sync.WaitGroup
	for i := 0; i < 4; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			if token, err := session.Refresh(ctx); err != nil || token == first {
				t.Error("refresh failed", err)
			}
		}()
	}
	group.Wait()
	// Late callers may start a second refresh, but each token is used once.
	if session.AccessToken() == first || f.count() < 2 {
		t.Fatal("not refreshed")
	}
	saved, err := session.Save()
	expect(t, err, nil)
	resumed, err := f.signIn.Resume(saved)
	expect(t, err, nil)
	address, err := resumed.SignOutURL(ctx, "https://app.example.test/bye")
	if err != nil || !strings.HasPrefix(address, f.url+"/logout?id_token_hint=") {
		t.Fatal(address, err)
	}
	before := f.count()
	expect(t, resumed.SignOut(ctx), nil)
	expect(t, resumed.SignOut(ctx), nil)
	_, err = resumed.Refresh(ctx)
	expect(t, err, ErrDenied)
	_, err = resumed.Save()
	expect(t, err, ErrDenied)
	if f.count() != before+1 || resumed.AccessToken() != "" {
		t.Fatal("sign-out")
	}
	saved.Issuer += "2"
	_, err = f.signIn.Resume(saved)
	expect(t, err, ErrDenied)
}

func TestWaitingRefreshesShareOneRequest(t *testing.T) {
	f, ctx := newFlow(t, SignInOptions{}), context.Background()
	session := f.session()
	<-session.turn
	results := make(chan string, 4)
	for i := 0; i < 4; i++ {
		go func() {
			token, _ := session.Refresh(ctx)
			results <- token
		}()
	}
	cancelled, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	_, err := session.Refresh(cancelled)
	expect(t, err, context.DeadlineExceeded)
	session.turn <- struct{}{}
	token := <-results
	for i := 0; i < 3; i++ {
		if other := <-results; other != token || token == "" {
			t.Fatal("not shared")
		}
	}
	if f.count() != 2 {
		t.Fatal("repeated", f.count())
	}
}

func TestForgedAndRepeatedCallbacks(t *testing.T) {
	f, ctx := newFlow(t, SignInOptions{}), context.Background()
	other, _ := f.start()
	parsed, _ := url.Parse(other)
	for _, change := range [][]string{{"state", "wrong"}, {"state", parsed.Query().Get("state")}, {"iss", f.url + "2"},
		{"iss", ""}, {"code", ""}, {"error", "access_denied"}} {
		address, handle := f.start()
		for _, query := range []string{f.approve(address, change...), f.approve(address)} {
			_, err := f.signIn.Finish(ctx, handle, query)
			expect(t, err, ErrDenied)
		}
	}
	address, handle := f.start()
	_, err := f.signIn.Finish(ctx, handle, f.approve(address)+"&state=x")
	expect(t, err, ErrDenied)
	address, handle = f.start()
	query := f.approve(address)
	for _, wrong := range []string{"", "x", handle + "x"} {
		_, err := f.signIn.Finish(ctx, wrong, query)
		expect(t, err, ErrDenied)
	}
	if f.count() != 0 {
		t.Fatal("sent a refused callback")
	}
	results := make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func() {
			_, err := f.signIn.Finish(ctx, handle, query)
			results <- err
		}()
	}
	accepted := 0
	for i := 0; i < 8; i++ {
		if <-results == nil {
			accepted++
		}
	}
	if accepted != 1 || f.count() != 1 {
		t.Fatal("replayed", accepted)
	}
}

func TestLostRefreshEndsTheSession(t *testing.T) {
	f, ctx := newFlow(t, SignInOptions{}), context.Background()
	for status, want := range map[int]error{503: ErrUnavailable, 302: ErrUnavailable, 400: ErrDenied} {
		session := f.session()
		before := f.count()
		f.status = status
		_, err := session.Refresh(ctx)
		expect(t, err, want)
		f.status = 0
		_, err = session.Refresh(ctx)
		expect(t, err, ErrDenied)
		if f.count() != before+1 || session.AccessToken() != "" {
			t.Fatal("repeated")
		}
	}
}

func TestTokenAnswersAndOptions(t *testing.T) {
	secret := strings.Repeat("s", 43)
	f, ctx := newFlow(t, SignInOptions{ClientSecret: secret, Scope: "openid profile"}), context.Background()
	f.session()
	if f.auth != "Basic "+base64.StdEncoding.EncodeToString([]byte("web:"+secret)) || f.forms[0].Has("client_id") {
		t.Fatal("client authentication")
	}
	for name, value := range map[string]any{"token_type": "mac", "access_token": "a b", "refresh_token": nil, "id_token": 1} {
		f.change = map[string]any{name: value}
		address, handle := f.start()
		_, err := f.signIn.Finish(ctx, handle, f.approve(address))
		expect(t, err, ErrDenied)
	}
	client := f.signIn.client
	for _, options := range []SignInOptions{{}, {RedirectURI: "http://app.example.test/"}, {RedirectURI: callback + "#x"},
		{RedirectURI: callback, Scope: "profile"}, {RedirectURI: callback, ClientSecret: "a b"}} {
		_, err := client.SignIn(options)
		expect(t, err, ErrDenied)
	}
	var store MemoryStore
	expect(t, store.Put(ctx, "a", Pending{}, -time.Second), nil)
	if _, ok, _ := store.Take(ctx, "a"); ok {
		t.Fatal("expired entry")
	}
}

func TestCancelledRefreshKeepsTheSession(t *testing.T) {
	session := newFlow(t, SignInOptions{}).session()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for i := 0; i < 20; i++ {
		_, err := session.Refresh(cancelled)
		expect(t, err, context.Canceled)
	}
	_, err := session.Refresh(context.Background())
	expect(t, err, nil)
}
