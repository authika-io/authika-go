// Command flow runs sign-ins and machine clients for the shared live tests. It
// reads one JSON command and prints one answer per line.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"

	"github.com/authika-io/authika-go"
)

type command struct {
	Command, Issuer, Audience, Handle, Query, Token, Header, Scope string

	RedirectURI  string `json:"redirect_uri"`
	ClientSecret string `json:"client_secret"`
}

type runner struct {
	signIn  *authika.SignIn
	session *authika.Session

	tokens    *authika.ServiceTokens
	inspector *authika.Inspector
}

func (r *runner) run(ctx context.Context, in command) (map[string]any, error) {
	switch in.Command {
	case "configure":
		client, err := authika.New(in.Issuer, in.Audience)
		if err != nil {
			return nil, err
		}
		r.signIn, err = client.SignIn(authika.SignInOptions{RedirectURI: in.RedirectURI, ClientSecret: in.ClientSecret})
		return map[string]any{}, err
	case "start":
		address, handle, err := r.signIn.Start(ctx)
		return map[string]any{"url": address, "handle": handle}, err
	case "finish":
		session, err := r.signIn.Finish(ctx, in.Handle, in.Query)
		if err != nil {
			return nil, err
		}
		r.session = session
		return map[string]any{"issuer": session.Identity().Issuer, "sub": session.Identity().Subject,
			"access_token": session.AccessToken()}, nil
	case "refresh":
		// Two callers at once must share one request.
		second := make(chan string)
		go func() {
			token, _ := r.session.Refresh(ctx)
			second <- token
		}()
		token, err := r.session.Refresh(ctx)
		return map[string]any{"access_token": token, "shared": token == <-second}, err
	case "sign_out":
		return map[string]any{}, r.session.SignOut(ctx)
	case "service", "inspector":
		client, err := authika.New(in.Issuer, in.Audience)
		if err != nil {
			return nil, err
		}
		if in.Command == "service" {
			r.tokens, err = client.ServiceTokens(in.ClientSecret, in.Scope)
		} else {
			r.inspector, err = client.Inspector(in.ClientSecret)
		}
		return map[string]any{}, err
	case "get":
		second := make(chan string)
		go func() {
			token, _ := r.tokens.Get(ctx)
			second <- token
		}()
		token, err := r.tokens.Get(ctx)
		return map[string]any{"access_token": token, "shared": token == <-second}, err
	case "inspect":
		return report(r.inspector.Inspect(ctx, in.Token))
	case "authorize":
		return report(r.inspector.Authorize(ctx, in.Header, in.Scope))
	}
	return nil, errors.New("unknown command")
}

func report(found authika.Inspection, err error) (map[string]any, error) {
	var client any
	if found.Active {
		client = found.ClientID
	}
	return map[string]any{"active": found.Active, "client_id": client, "scopes": append([]string{}, found.Scopes...)}, err
}

func main() {
	input, output := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
	var r runner
	for {
		var in command
		if err := input.Decode(&in); err == io.EOF {
			return
		} else if err != nil {
			log.Fatal("invalid input")
		}
		answer, err := r.run(context.Background(), in)
		if errors.Is(err, authika.ErrDenied) {
			answer = map[string]any{"error": "denied"}
		} else if err != nil {
			answer = map[string]any{"error": "unavailable"}
		}
		if output.Encode(answer) != nil {
			return
		}
	}
}
