package authika

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

const (
	secret     = "sssssssssssssssssssssssssssssssssssssssssss"
	credential = "east-admin:" + secret
	revision   = "00000000-0000-4000-8000-000000000001"
	recordJSON = `{"label":"demo","enabled":true,"version":"` + revision + `"}`
)

var demoRecord = Record{Label: "demo", Enabled: true, Version: revision}

func entries(ids ...string) string {
	var items []string
	for _, id := range ids {
		items = append(items, fmt.Sprintf(`{"id":"%s",%s`, id, recordJSON[1:]))
	}
	return `"items":[` + strings.Join(items, ",") + `]`
}

// admin answers with bodies, statuses or errors in order and repeats the last.
func admin(t *testing.T, replies ...any) (*Admin, *[]url.Values) {
	t.Helper()
	a, err := NewAdmin("east", credential)
	if err != nil {
		t.Fatal(err)
	}
	a.backoff = 0
	forms := &[]url.Values{}
	a.http.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "http://127.0.0.1:8082/api" || r.Method != http.MethodPost {
			t.Error("unexpected request")
		}
		body, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(body))
		*forms = append(*forms, form)
		reply := replies[0]
		if len(replies) > 1 {
			replies = replies[1:]
		}
		response := &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(secret))}
		switch v := reply.(type) {
		case error:
			return nil, v
		case int:
			response.StatusCode = v
		case string:
			response.Body = io.NopCloser(strings.NewReader(v))
		}
		return response, nil
	})
	return a, forms
}

func TestAdminOperationsAreScoped(t *testing.T) {
	a, forms := admin(t, recordJSON[:len(recordJSON)-1]+`,"note":"ignored"}`, recordJSON, recordJSON, recordJSON, recordJSON, "null")
	ctx, users := context.Background(), a.Users()
	for i, call := range []func() (Record, error){
		func() (Record, error) { return users.Read(ctx, "alice") },
		func() (Record, error) { return users.Create(ctx, "alice", "demo") },
		func() (Record, error) { return users.Update(ctx, "alice", "demo", revision) },
		func() (Record, error) { return users.Disable(ctx, "alice", revision) },
		func() (Record, error) { return users.Enable(ctx, "alice", revision) },
	} {
		if got, err := call(); err != nil || got != demoRecord {
			t.Fatal(i, got, err)
		}
	}
	if err := users.Delete(ctx, "alice", revision); err != nil {
		t.Fatal(err)
	}
	for i, extra := range []string{"operation=read", "operation=create&label=demo",
		"operation=update&label=demo&version=" + revision, "operation=disable&version=" + revision,
		"operation=enable&version=" + revision, "operation=delete&version=" + revision} {
		want, _ := url.ParseQuery("realm=east&kind=user&id=alice&credential=" + credential + "&" + extra)
		if !reflect.DeepEqual((*forms)[i], want) {
			t.Fatal("unexpected form for", extra)
		}
	}
}

func TestAdminPaging(t *testing.T) {
	ctx := context.Background()
	a, forms := admin(t, `{`+entries("a", "b")+`,"next":"b"}`, `{`+entries("c")+`,"next":null}`)
	var ids []string
	err := a.Clients().Each(ctx, 2, func(e Entry) error { ids = append(ids, e.ID); return nil })
	if err != nil || !reflect.DeepEqual(ids, []string{"a", "b", "c"}) {
		t.Fatal(ids, err)
	}
	if f := *forms; f[0].Has("cursor") || f[1].Get("cursor") != "b" || f[1].Get("limit") != "2" || f[1].Get("kind") != "client" {
		t.Fatal("unexpected paging")
	}
	stop := errors.New("stop")
	a, _ = admin(t, `{`+entries("a")+`,"next":null}`)
	if err := a.Users().Each(ctx, 1, func(Entry) error { return stop }); err != stop {
		t.Fatal(err)
	}
	for _, page := range []string{`{` + entries("b", "a") + `,"next":null}`, `{` + entries("a") + `,"next":"z"}`,
		`{` + entries() + `,"next":"a"}`, `{` + entries("a", "b", "c") + `,"next":null}`, `{` + entries("a") + `}`,
		`{"next":null}`, `{"items":[{"id":"a"}],"next":null}`,
		`{"items":[{"id":"a","label":"demo","version":"` + revision + `"}],"next":null}`, `null`, `[]`, `{} {}`} {
		a, _ = admin(t, page)
		_, err := a.Users().List(ctx, 2, "")
		denied(t, err, "invalid_response")
	}
	a, _ = admin(t, `{`+entries("a")+`,"next":"a"}`)
	_, err = a.Users().List(ctx, 2, "a")
	denied(t, err, "invalid_response")
}

func denied(t *testing.T, err error, code string) {
	t.Helper()
	var failure *AdminError
	if !errors.As(err, &failure) || failure.Code != code || strings.Contains(fmt.Sprintf("%v %+v %#v", err, err, err), secret) {
		t.Fatalf("got %v, want %s", err, code)
	}
}

func TestAdminDenialAndRetries(t *testing.T) {
	ctx := context.Background()
	for status, code := range adminErrors {
		if code == "unavailable" {
			continue
		}
		a, forms := admin(t, status)
		_, err := a.Users().Read(ctx, "alice")
		denied(t, err, code)
		if len(*forms) != 1 {
			t.Fatal("denial retried")
		}
	}
	a, _ := admin(t, 302)
	_, err := a.Users().Read(ctx, "alice")
	denied(t, err, "invalid_response")

	a, forms := admin(t, 503, errors.New(secret), recordJSON)
	if _, err := a.Users().Read(ctx, "alice"); err != nil || len(*forms) != 3 {
		t.Fatal(err)
	}
	for _, reply := range []any{503, errors.New(secret)} {
		a, forms = admin(t, reply)
		_, err := a.Users().List(ctx, 1, "")
		denied(t, err, "unavailable")
		if len(*forms) != 3 {
			t.Fatal("unbounded read")
		}
		a, forms = admin(t, reply)
		_, err = a.Users().Create(ctx, "alice", "demo")
		denied(t, err, "unavailable")
		if len(*forms) != 1 {
			t.Fatal("write retried")
		}
	}
}

func TestAdminCancellation(t *testing.T) {
	a, forms := admin(t, 503)
	a.backoff = time.Hour
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := a.Users().Read(ctx, "alice"); err != context.DeadlineExceeded || len(*forms) != 1 {
		t.Fatal(err)
	}
	if _, err := a.Users().Read(ctx, "alice"); err != context.DeadlineExceeded || len(*forms) != 1 {
		t.Fatal("request sent after cancellation")
	}
}

func TestAdminInputIsCheckedLocally(t *testing.T) {
	for _, config := range [][2]string{{"east", "west-admin:" + secret}, {"east", "platform:" + secret}, {"east", secret},
		{"east", credential + "\n"}, {"East", credential}, {"west", credential}, {"", credential}} {
		_, err := NewAdmin(config[0], config[1])
		denied(t, err, "invalid")
	}
	a, forms := admin(t, recordJSON)
	ctx, users := context.Background(), a.Users()
	attempts := []func() error{
		func() error { _, err := users.Read(ctx, "../east"); return err },
		func() error { _, err := users.Read(nil, "alice"); return err },
		func() error { _, err := users.Create(ctx, "alice", "Not"); return err },
		func() error { return users.Delete(ctx, "alice", "stale") },
		func() error { _, err := users.List(ctx, 101, ""); return err },
		func() error { _, err := users.List(ctx, 0, ""); return err },
		func() error { _, err := users.List(ctx, 1, "A"); return err },
		func() error { _, err := (*Admin)(nil).Users().Read(ctx, "alice"); return err },
	}
	for _, attempt := range attempts {
		denied(t, attempt(), "invalid")
	}
	if len(*forms) != 0 {
		t.Fatal("request sent")
	}
	if strings.Contains(fmt.Sprintf("%v %+v %#v", a, a, a), secret) {
		t.Fatal("credential printed")
	}
}
