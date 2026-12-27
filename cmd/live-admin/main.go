// Command live-admin exercises the local administration example. It reads
// {realm, admin, viewer, foreign} from the Authika test runner on stdin.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"reflect"
	"strings"

	"github.com/authika-io/authika-go"
)

func must[T any](value T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return value
}

func refused(code string, err error) {
	var failure *authika.AdminError
	if !errors.As(err, &failure) || failure.Code != code {
		log.Fatalf("expected %s", code)
	}
}

func main() {
	var in struct{ Realm, Admin, Viewer, Foreign string }
	if json.NewDecoder(io.LimitReader(os.Stdin, 4096)).Decode(&in) != nil {
		log.Fatal("invalid input")
	}
	ctx := context.Background()
	_, err := authika.NewAdmin(in.Realm, in.Foreign)
	refused("invalid", err)
	users := must(authika.NewAdmin(in.Realm, in.Admin)).Users()
	reader := must(authika.NewAdmin(in.Realm, in.Viewer)).Users()
	names := []string{"go-a", "go-b", "go-c"}
	for _, name := range names {
		must(users.Create(ctx, name, "demo"))
	}
	var seen []string
	err = reader.Each(ctx, 2, func(e authika.Entry) error {
		if strings.HasPrefix(e.ID, "go-") {
			seen = append(seen, e.ID)
		}
		return nil
	})
	if err != nil || !reflect.DeepEqual(seen, names) {
		log.Fatal("unexpected listing")
	}
	first := must(reader.Read(ctx, "go-a"))
	_, err = reader.Update(ctx, "go-a", "other", first.Version)
	refused("denied", err)
	updated := must(users.Update(ctx, "go-a", "other", first.Version))
	_, err = users.Disable(ctx, "go-a", first.Version)
	refused("conflict", err)
	disabled := must(users.Disable(ctx, "go-a", updated.Version))
	enabled := must(users.Enable(ctx, "go-a", disabled.Version))
	if disabled.Enabled || !enabled.Enabled {
		log.Fatal("unexpected state")
	}
	if err := users.Delete(ctx, "go-a", enabled.Version); err != nil {
		log.Fatal(err)
	}
	_, err = users.Read(ctx, "go-a")
	refused("not_found", err)
	log.Print("Go admin lifecycle, paging, denial and conflict passed")
}
