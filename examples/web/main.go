// Command web is an example server that signs people in and guards one page.
// It serves http://127.0.0.1:9000 and needs AUTHIKA_ISSUER and AUTHIKA_CLIENT.
package main

import (
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/authika-io/authika-go"
	"github.com/authika-io/authika-go/web"
)

func main() {
	client, err := authika.New(os.Getenv("AUTHIKA_ISSUER"), os.Getenv("AUTHIKA_CLIENT"))
	if err != nil {
		log.Fatal(err)
	}
	signIn, err := client.SignIn(authika.SignInOptions{RedirectURI: "http://127.0.0.1:9000/callback"})
	if err != nil {
		log.Fatal(err)
	}
	app, err := web.New(signIn, web.Options{})
	if err != nil {
		log.Fatal(err)
	}
	http.HandleFunc("/login", app.Login)
	http.HandleFunc("/callback", app.Callback)
	http.HandleFunc("/logout", app.Logout)
	http.Handle("/", app.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		person, _ := web.Identity(r.Context())
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = fmt.Fprintf(w, "Signed in as %s at %s", person.Subject, person.Issuer)
	})))
	log.Fatal(http.ListenAndServe("127.0.0.1:9000", nil))
}
