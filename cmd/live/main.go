// Command live reads a synthetic test transaction from the Authika test runner.
package main

import (
	"context"
	"encoding/json"
	"github.com/authika-io/authika-go"
	"io"
	"os"
)

func main() {
	var in struct {
		Issuer, Audience, Nonce string
		ID                      string `json:"id_token"`
		Access                  string `json:"access_token"`
	}
	if json.NewDecoder(io.LimitReader(os.Stdin, 32768)).Decode(&in) != nil {
		os.Exit(1)
	}
	client, err := authika.NewDemo(in.Issuer, in.Audience)
	if err != nil {
		os.Exit(1)
	}
	login, err := client.Callback(in.Nonce)
	if err != nil {
		os.Exit(1)
	}
	ctx := context.Background()
	if _, err = login(ctx, in.ID, in.Access); err != nil {
		os.Exit(1)
	}
	if _, err = login(ctx, in.ID, in.Access); err != authika.ErrDenied {
		os.Exit(1)
	}
}
