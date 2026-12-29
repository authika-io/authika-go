package web_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/authika-io/authika-go"
	"github.com/authika-io/authika-go/web"
	"github.com/golang-jwt/jwt/v5"
)

// issuer approves every sign-in at once.
type issuer struct {
	url     string
	nonces  map[string]string
	status  int
	revoked []string
}

func newIssuer(t *testing.T) *issuer {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	i := &issuer{nonces: map[string]string{}, status: 200}
	reply := func(w http.ResponseWriter, value any) { _ = json.NewEncoder(w).Encode(value) }
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			reply(w, map[string]string{"issuer": i.url, "jwks_uri": i.url + "/keys", "userinfo_endpoint": i.url + "/userinfo",
				"authorization_endpoint": i.url + "/authorize", "token_endpoint": i.url + "/token",
				"revocation_endpoint": i.url + "/revoke", "end_session_endpoint": i.url + "/logout"})
		case "/keys":
			reply(w, map[string]any{"keys": []any{map[string]string{"kty": "RSA", "kid": "local", "e": "AQAB",
				"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes())}}})
		case "/userinfo":
			reply(w, map[string]string{"sub": "alice"})
		case "/authorize":
			q := r.URL.Query()
			code := fmt.Sprint("code", len(i.nonces))
			i.nonces[code] = q.Get("nonce")
			back := url.Values{"code": {code}, "state": {q.Get("state")}, "iss": {i.url}}
			http.Redirect(w, r, q.Get("redirect_uri")+"?"+back.Encode(), http.StatusSeeOther)
		case "/token":
			if i.status != 200 {
				w.WriteHeader(i.status)
				return
			}
			now := time.Now().Unix()
			token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"iss": i.url, "aud": "web", "sub": "alice",
				"nonce": i.nonces[r.FormValue("code")], "iat": now, "exp": now + 300})
			token.Header["kid"] = "local"
			signed, _ := token.SignedString(key)
			reply(w, map[string]string{"token_type": "Bearer", "access_token": "access", "refresh_token": "refresh", "id_token": signed})
		case "/revoke":
			i.revoked = append(i.revoked, r.FormValue("token"))
		}
	}))
	t.Cleanup(server.Close)
	i.url = server.URL
	return i
}

type site struct {
	*issuer
	t      *testing.T
	url    string
	client *http.Client
}

func newSite(t *testing.T, options web.Options) *site {
	i, mux := newIssuer(t), http.NewServeMux()
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	client, err := authika.New(i.url, "web")
	if err != nil {
		t.Fatal(err)
	}
	signIn, err := client.SignIn(authika.SignInOptions{RedirectURI: server.URL + "/callback"})
	if err != nil {
		t.Fatal(err)
	}
	app, err := web.New(signIn, options)
	if err != nil {
		t.Fatal(err)
	}
	mux.HandleFunc("/login", app.Login)
	mux.HandleFunc("/callback", app.Callback)
	mux.HandleFunc("/logout", app.Logout)
	mux.Handle("/", app.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		person, ok := web.Identity(r.Context())
		session, live := app.Session(r)
		_, _ = fmt.Fprint(w, person.Subject, ok, live && session.AccessToken() == "access")
	})))
	jar, _ := cookiejar.New(nil)
	return &site{i, t, server.URL, &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}}
}

func (s *site) send(method, address string, change ...func(*http.Request)) (int, string, http.Header) {
	s.t.Helper()
	if strings.HasPrefix(address, "/") {
		address = s.url + address
	}
	request, _ := http.NewRequest(method, address, nil)
	for _, apply := range change {
		apply(request)
	}
	response, err := s.client.Do(request)
	if err != nil {
		s.t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	return response.StatusCode, string(body), response.Header
}

// approve starts a sign-in and returns the address of the callback.
func (s *site) approve() string {
	s.t.Helper()
	_, _, header := s.send("GET", "/login")
	_, _, header = s.send("GET", header.Get("Location"))
	return header.Get("Location")
}

func (s *site) status(want int, method, address string, change ...func(*http.Request)) {
	s.t.Helper()
	if got, body, _ := s.send(method, address, change...); got != want {
		s.t.Fatalf("got %d %q, want %d", got, body, want)
	}
}

func html(r *http.Request) { r.Header.Set("Accept", "text/html,*/*") }

func TestSignInAndOut(t *testing.T) {
	s := newSite(t, web.Options{})
	s.status(401, "GET", "/")
	if status, _, header := s.send("GET", "/", html); status != 303 || header.Get("Location") != "/login" {
		t.Fatal("guard")
	}
	s.status(401, "POST", "/", html)
	callback := s.approve()
	status, _, header := s.send("GET", callback)
	if status != 303 || header.Get("Location") != "/" || header.Get("Cache-Control") != "no-store" {
		t.Fatal("callback", status)
	}
	for _, line := range header.Values("Set-Cookie") {
		if !strings.Contains(line, "HttpOnly") || !strings.Contains(line, "SameSite=Lax") || strings.Contains(line, "Domain") {
			t.Fatal(line)
		}
	}
	if _, body, _ := s.send("GET", "/"); body != "alicetrue true" {
		t.Fatal(body)
	}
	s.status(403, "GET", callback)
	s.status(200, "GET", "/")
	address, _ := url.Parse(s.url)
	cookies := s.client.Jar.Cookies(address)
	s.status(405, "GET", "/logout")
	s.status(303, "POST", "/logout")
	s.status(401, "GET", "/")
	s.client.Jar.SetCookies(address, cookies)
	s.status(401, "GET", "/")
	if len(s.revoked) != 1 || s.revoked[0] != "refresh" {
		t.Fatal("not revoked")
	}
}

func TestRefusedCallbacks(t *testing.T) {
	s := newSite(t, web.Options{})
	callback := s.approve()
	jar := s.client.Jar
	s.client.Jar, _ = cookiejar.New(nil)
	s.status(403, "GET", callback)
	s.client.Jar = jar
	s.status(405, "POST", callback)
	s.issuer.status = 503
	s.status(503, "GET", callback)
	s.issuer.status = 200
	s.status(403, "GET", callback)
	s.status(401, "GET", "/")
}

func TestAmbiguousAndForeignCookies(t *testing.T) {
	s := newSite(t, web.Options{})
	s.status(303, "GET", s.approve())
	address, _ := url.Parse(s.url)
	cookies := s.client.Jar.Cookies(address)
	if len(cookies) != 1 {
		t.Fatal("pending cookie remains")
	}
	s.status(401, "GET", "/", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: cookies[0].Name, Value: "x"}) })
	s.client.Jar, _ = cookiejar.New(nil)
	for _, value := range []string{"", "x", strings.Repeat("A", 43)} {
		s.status(401, "GET", "/", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: cookies[0].Name, Value: value}) })
	}
}

func TestLifetimeAndIssuerSignOut(t *testing.T) {
	s := newSite(t, web.Options{Lifetime: 50 * time.Millisecond, SignOutURL: "https://app.example.test/bye"})
	s.status(303, "GET", s.approve())
	s.status(200, "GET", "/")
	time.Sleep(60 * time.Millisecond)
	s.status(401, "GET", "/")
	s.status(303, "GET", s.approve())
	_, _, header := s.send("POST", "/logout")
	if location := header.Get("Location"); !strings.HasPrefix(location, s.issuer.url+"/logout?id_token_hint=") {
		t.Fatal(location)
	}
}

func TestSecureCookies(t *testing.T) {
	client, err := authika.New(newIssuer(t).url, "web")
	if err != nil {
		t.Fatal(err)
	}
	signIn, err := client.SignIn(authika.SignInOptions{RedirectURI: "https://app.example.test/callback"})
	if err != nil {
		t.Fatal(err)
	}
	app, err := web.New(signIn, web.Options{LoginPath: "/start"})
	if err != nil {
		t.Fatal(err)
	}
	answer := httptest.NewRecorder()
	app.Login(answer, httptest.NewRequest("GET", "/start", nil).WithContext(context.Background()))
	cookie := answer.Header().Get("Set-Cookie")
	if !strings.HasPrefix(cookie, "__Host-authika-pending=") || !strings.Contains(cookie, "; Secure") || !strings.Contains(cookie, "Path=/;") {
		t.Fatal(cookie)
	}
	if _, err := web.New(signIn, web.Options{LoginPath: "//evil.example"}); err == nil {
		t.Fatal("foreign login path")
	}
	if _, err := web.New(nil, web.Options{}); err == nil {
		t.Fatal("missing sign-in")
	}
}
