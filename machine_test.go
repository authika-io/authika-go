package authika

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

var machineSecret = strings.Repeat("s", 43)

// machineIssuer grants tokens and reports what the test sets.
type machineIssuer struct {
	t             *testing.T
	url           string
	introspection string
	clock         time.Time

	mu     sync.Mutex
	calls  []url.Values
	auth   string
	serial int
	status int
	change map[string]any
	answer any
}

func newMachine(t *testing.T) *machineIssuer {
	m := &machineIssuer{t: t, clock: time.Unix(1000, 0), status: 200, answer: map[string]any{"active": false}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "openid-configuration") {
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": m.url, "jwks_uri": m.url + "/keys",
				"userinfo_endpoint": m.url + "/userinfo", "token_endpoint": m.url + "/token",
				"introspection_endpoint": m.introspection})
			return
		}
		_ = r.ParseForm()
		m.calls, m.auth = append(m.calls, r.PostForm), r.Header.Get("Authorization")
		if m.status != 200 {
			w.WriteHeader(m.status)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/introspect") {
			_ = json.NewEncoder(w).Encode(m.answer)
			return
		}
		m.serial++
		answer := map[string]any{"token_type": "Bearer", "access_token": fmt.Sprint("token", m.serial),
			"expires_in": 120, "scope": "demo.read"}
		for name, value := range m.change {
			answer[name] = value
		}
		_ = json.NewEncoder(w).Encode(answer)
	}))
	t.Cleanup(server.Close)
	m.url, m.introspection = server.URL, server.URL+"/introspect"
	return m
}

func (m *machineIssuer) client(audience string) *Client {
	m.t.Helper()
	client, err := New(m.url, audience)
	expect(m.t, err, nil)
	client.now = func() time.Time { return m.clock }
	return client
}

func (m *machineIssuer) tokens() *ServiceTokens {
	m.t.Helper()
	tokens, err := m.client("service").ServiceTokens(machineSecret, "demo.read")
	expect(m.t, err, nil)
	return tokens
}

func (m *machineIssuer) inspector() *Inspector {
	m.t.Helper()
	inspector, err := m.client("api").Inspector(machineSecret)
	expect(m.t, err, nil)
	return inspector
}

func gets(t *testing.T, tokens *ServiceTokens, want string, wantErr error) {
	t.Helper()
	token, err := tokens.Get(context.Background())
	expect(t, err, wantErr)
	if token != want {
		t.Fatalf("got %q, want %q", token, want)
	}
}

func TestServiceTokensAreSharedAndRenewed(t *testing.T) {
	m := newMachine(t)
	tokens := m.tokens()
	var group sync.WaitGroup
	for i := 0; i < 4; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			if token, err := tokens.Get(context.Background()); err != nil || token != "token1" {
				t.Error(token, err)
			}
		}()
	}
	group.Wait()
	if want := (url.Values{"grant_type": {"client_credentials"}, "scope": {"demo.read"}}); len(m.calls) != 1 ||
		!reflect.DeepEqual(m.calls[0], want) || !strings.HasPrefix(m.auth, "Basic ") {
		t.Fatal("wrong request")
	}
	m.clock = m.clock.Add(89 * time.Second)
	gets(t, tokens, "token1", nil)
	m.clock = m.clock.Add(time.Second)
	gets(t, tokens, "token2", nil)
	m.change = map[string]any{"expires_in": 10}
	m.clock = m.clock.Add(90 * time.Second)
	gets(t, tokens, "token3", nil)
	m.clock = m.clock.Add(4 * time.Second)
	gets(t, tokens, "token3", nil)
	m.clock = m.clock.Add(time.Second)
	gets(t, tokens, "token4", nil)
}

func TestServiceTokensDuringAnOutage(t *testing.T) {
	m := newMachine(t)
	tokens := m.tokens()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := tokens.Get(cancelled)
	expect(t, err, context.Canceled)
	gets(t, tokens, "token1", nil)
	m.status = 503
	m.clock = m.clock.Add(90 * time.Second)
	gets(t, tokens, "token1", nil)
	gets(t, tokens, "token1", nil)
	if len(m.calls) != 2 {
		t.Fatal("no cooldown")
	}
	m.clock = m.clock.Add(30 * time.Second)
	gets(t, tokens, "", ErrUnavailable)
	gets(t, tokens, "", ErrUnavailable)
	if len(m.calls) != 3 {
		t.Fatal("no cooldown")
	}
	m.status = 401
	m.clock = m.clock.Add(5 * time.Second)
	gets(t, tokens, "", ErrDenied)
	gets(t, tokens, "", ErrDenied)
	m.status = 200
	m.clock = m.clock.Add(5 * time.Second)
	gets(t, tokens, "token2", nil)
}

func TestServiceTokenAnswers(t *testing.T) {
	m := newMachine(t)
	for _, change := range []map[string]any{{"token_type": "mac"}, {"access_token": "a b"}, {"access_token": nil},
		{"expires_in": 0}, {"expires_in": "120"}, {"expires_in": 1.5}, {"expires_in": nil}, {"scope": "other"}, {"scope": 1}} {
		m.change = change
		gets(t, m.tokens(), "", ErrDenied)
	}
	m.change = map[string]any{"scope": nil}
	if _, err := m.tokens().Get(context.Background()); err != nil {
		t.Fatal(err)
	}
	client := m.client("service")
	for _, options := range [][2]string{{"", "a"}, {"a b", "a"}, {machineSecret, ""}, {machineSecret, "a  b"},
		{machineSecret, `a"b`}, {machineSecret, "a\n"}} {
		_, err := client.ServiceTokens(options[0], options[1])
		expect(t, err, ErrDenied)
	}
	_, err := client.Inspector("")
	expect(t, err, ErrDenied)
}

func TestInspection(t *testing.T) {
	m, ctx := newMachine(t), context.Background()
	inspector := m.inspector()
	m.answer = map[string]any{"active": true, "client_id": "service", "scope": "demo.read demo.write", "sub": "ignored"}
	want := Inspection{true, "service", []string{"demo.read", "demo.write"}}
	for i := 0; i < 2; i++ {
		found, err := inspector.Inspect(ctx, "token")
		if err != nil || !reflect.DeepEqual(found, want) {
			t.Fatal(found, err)
		}
	}
	found, err := inspector.Authorize(ctx, "bearer token", "demo.write")
	if err != nil || !reflect.DeepEqual(found, want) || len(m.calls) != 3 {
		t.Fatal("cached or refused")
	}
	for _, input := range [][2]string{{"Bearer token", "demo"}, {"token", "demo.read"}, {"Basic token", "demo.read"},
		{"Bearer  token", "demo.read"}, {"", "demo.read"}, {"Bearer token\n", "demo.read"}} {
		_, err := inspector.Authorize(ctx, input[0], input[1])
		expect(t, err, ErrDenied)
	}
	m.answer = map[string]any{"active": false, "client_id": "service", "scope": "demo.read"}
	if found, err := inspector.Inspect(ctx, "token"); err != nil || !reflect.DeepEqual(found, Inspection{}) {
		t.Fatal(found, err)
	}
	_, err = inspector.Authorize(ctx, "Bearer token", "demo.read")
	expect(t, err, ErrDenied)
	m.calls = nil
	for _, token := range []string{"", "a b", strings.Repeat("a", 257)} {
		if found, err := inspector.Inspect(ctx, token); err != nil || found.Active || m.calls != nil {
			t.Fatal("malformed token")
		}
	}
}

func TestUnclearInspectionsAreOutages(t *testing.T) {
	m, ctx := newMachine(t), context.Background()
	inspector := m.inspector()
	for _, status := range []int{302, 400, 401, 403, 404, 429, 503} {
		m.status = status
		_, err := inspector.Inspect(ctx, "token")
		expect(t, err, ErrUnavailable)
		_, err = inspector.Authorize(ctx, "Bearer token", "demo.read")
		expect(t, err, ErrUnavailable)
	}
	m.status = 200
	for _, answer := range []any{nil, []int{}, map[string]any{}, map[string]any{"active": "true"}, map[string]any{"active": true},
		map[string]any{"active": true, "client_id": ""}, map[string]any{"active": true, "client_id": "a", "scope": 1}} {
		m.answer = answer
		_, err := inspector.Inspect(ctx, "token")
		expect(t, err, ErrUnavailable)
	}
	m.introspection, m.calls = "https://other.example.test/introspect", nil
	_, err := m.inspector().Inspect(ctx, "token")
	expect(t, err, ErrUnavailable)
	if m.calls != nil {
		t.Fatal("sent to a foreign endpoint")
	}
}

func TestClientIDsAreFormEncodedInTheHeader(t *testing.T) {
	m := newMachine(t)
	tokens, err := m.client("a+b:c d").ServiceTokens(machineSecret, "demo.read")
	expect(t, err, nil)
	gets(t, tokens, "token1", nil)
	if m.auth != "Basic "+base64.StdEncoding.EncodeToString([]byte("a%2Bb%3Ac+d:"+machineSecret)) {
		t.Fatal(m.auth)
	}
}
