// Command cases reads sign-ins from the shared case runner on stdin and prints
// their outcomes.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"time"

	"github.com/authika-io/authika-go"
)

func main() {
	var in struct {
		Issuer, Audience string
		Pause            float64
		Logins           []struct {
			Nonce  string
			ID     string `json:"id_token"`
			Access string `json:"access_token"`
		}
	}
	if json.NewDecoder(os.Stdin).Decode(&in) != nil {
		log.Fatal("invalid input")
	}
	client, err := authika.New(in.Issuer, in.Audience)
	if err != nil {
		log.Fatal(err)
	}
	outcomes := []string{}
	for i, item := range in.Logins {
		if i == 1 {
			time.Sleep(time.Duration(in.Pause * float64(time.Second)))
		}
		login, err := client.Callback(item.Nonce)
		if err == nil {
			_, err = login(context.Background(), item.ID, item.Access)
		}
		switch {
		case err == nil:
			outcomes = append(outcomes, "ok")
		case errors.Is(err, authika.ErrDenied):
			outcomes = append(outcomes, "denied")
		case errors.Is(err, authika.ErrUnavailable):
			outcomes = append(outcomes, "unavailable")
		default:
			log.Fatal(err)
		}
	}
	if json.NewEncoder(os.Stdout).Encode(outcomes) != nil {
		log.Fatal("cannot write the outcomes")
	}
}
