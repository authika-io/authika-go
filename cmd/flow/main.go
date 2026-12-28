// Command flow runs one sign-in at a time for the shared flow test. It reads
// one JSON command and prints one answer per line.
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
	Command, Issuer, Audience, Handle, Query string

	RedirectURI  string `json:"redirect_uri"`
	ClientSecret string `json:"client_secret"`
}

type runner struct {
	signIn  *authika.SignIn
	session *authika.Session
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
	}
	return nil, errors.New("unknown command")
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
