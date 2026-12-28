package authika

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	adminAttempts = 3
	adminMaxBody  = 65536
)

var (
	slugPattern       = regexp.MustCompile(adminSlug)
	revisionPattern   = regexp.MustCompile(adminRevision)
	credentialPattern = regexp.MustCompile(`^[a-z0-9-]+:[A-Za-z0-9_-]{43}$`)
)

// AdminError reports a failed operation without any request data. Code is one
// of invalid, unauthorized, denied, not_found, conflict, unavailable or
// invalid_response.
type AdminError struct{ Code string }

func (e *AdminError) Error() string { return "authika: admin request failed: " + e.Code }

func adminFailure(code string) error { return &AdminError{code} }

// Record is the state of a user or client. Version guards the next change.
type Record struct {
	Label   string
	Enabled bool
	Version string
}

// Entry is a listed record.
type Entry struct {
	ID string
	Record
}

// Page holds records in ID order. Next is empty on the last page.
type Page struct {
	Items []Entry
	Next  string
}

// Admin manages one realm with one of its service credentials. No call can
// select another realm.
type Admin struct {
	realm, credential string
	http              *http.Client
	timeout, backoff  time.Duration
}

// NewAdmin accepts a realm credential. Least privilege excludes the platform operator.
func NewAdmin(realm, credential string, options ...Option) (*Admin, error) {
	s, ok := apply(options)
	if !ok || s.pinned || !slugPattern.MatchString(realm) || !credentialPattern.MatchString(credential) ||
		!strings.HasPrefix(credential, realm+"-") {
		return nil, adminFailure("invalid")
	}
	return &Admin{realm, credential, directHTTP(), s.timeout, s.retryDelay}, nil
}

// String hides the credential.
func (a *Admin) String() string { return "authika.Admin" }

// GoString hides the credential.
func (a *Admin) GoString() string { return a.String() }

// Records manages the users or clients of the realm.
type Records struct {
	admin *Admin
	kind  string
}

func (a *Admin) Users() Records   { return Records{a, "user"} }
func (a *Admin) Clients() Records { return Records{a, "client"} }

func (r Records) Read(ctx context.Context, id string) (Record, error) {
	return r.record(ctx, "read", id, nil)
}

// Create and the other writes are sent once. After an unavailable error or a
// cancellation the change may have been applied, so read before trying again.
func (r Records) Create(ctx context.Context, id, label string) (Record, error) {
	return r.record(ctx, "create", id, url.Values{"label": {label}})
}

func (r Records) Update(ctx context.Context, id, label, version string) (Record, error) {
	return r.record(ctx, "update", id, url.Values{"label": {label}, "version": {version}})
}

func (r Records) Disable(ctx context.Context, id, version string) (Record, error) {
	return r.record(ctx, "disable", id, url.Values{"version": {version}})
}

func (r Records) Enable(ctx context.Context, id, version string) (Record, error) {
	return r.record(ctx, "enable", id, url.Values{"version": {version}})
}

func (r Records) Delete(ctx context.Context, id, version string) error {
	body, err := r.change(ctx, "delete", id, url.Values{"version": {version}})
	if err == nil && string(body) != "null" {
		return adminFailure("invalid_response")
	}
	return err
}

// List returns up to limit records with an ID after the cursor.
func (r Records) List(ctx context.Context, limit int, cursor string) (Page, error) {
	if limit < 1 || limit > adminMaxPage || (cursor != "" && !slugPattern.MatchString(cursor)) {
		return Page{}, adminFailure("invalid")
	}
	form := url.Values{"limit": {strconv.Itoa(limit)}}
	if cursor != "" {
		form.Set("cursor", cursor)
	}
	body, err := r.call(ctx, "list", form)
	if err != nil {
		return Page{}, err
	}
	var answer struct {
		Items []wireRecord
		Next  json.RawMessage
	}
	invalid := adminFailure("invalid_response")
	if json.Unmarshal(body, &answer) != nil || answer.Items == nil || len(answer.Items) > limit || answer.Next == nil {
		return Page{}, invalid
	}
	items, last := make([]Entry, 0, len(answer.Items)), cursor
	for _, entry := range answer.Items {
		// Strictly increasing IDs guarantee that paging terminates.
		if !slugPattern.MatchString(entry.ID) || entry.ID <= last || !entry.valid() {
			return Page{}, invalid
		}
		last = entry.ID
		items = append(items, Entry{entry.ID, entry.record()})
	}
	var next *string
	if json.Unmarshal(answer.Next, &next) != nil || (next != nil && (len(answer.Items) == 0 || *next != last)) {
		return Page{}, invalid
	}
	page := Page{Items: items}
	if next != nil {
		page.Next = last
	}
	return page, nil
}

// Each visits every record, one page at a time, until visit returns an error.
func (r Records) Each(ctx context.Context, limit int, visit func(Entry) error) error {
	for cursor := ""; ; {
		page, err := r.List(ctx, limit, cursor)
		if err != nil {
			return err
		}
		for _, entry := range page.Items {
			if err := visit(entry); err != nil {
				return err
			}
		}
		if cursor = page.Next; cursor == "" {
			return nil
		}
	}
}

// wireRecord distinguishes a missing flag from a disabled record.
type wireRecord struct {
	ID, Label, Version string
	Enabled            *bool
}

func (w wireRecord) valid() bool {
	return w.Enabled != nil && slugPattern.MatchString(w.Label) && revisionPattern.MatchString(w.Version)
}

func (w wireRecord) record() Record { return Record{w.Label, *w.Enabled, w.Version} }

func (r Records) record(ctx context.Context, operation, id string, form url.Values) (Record, error) {
	body, err := r.change(ctx, operation, id, form)
	if err != nil {
		return Record{}, err
	}
	var record wireRecord
	if json.Unmarshal(body, &record) != nil || !record.valid() {
		return Record{}, adminFailure("invalid_response")
	}
	return record.record(), nil
}

func (r Records) change(ctx context.Context, operation, id string, form url.Values) ([]byte, error) {
	if !slugPattern.MatchString(id) || (form.Has("label") && !slugPattern.MatchString(form.Get("label"))) ||
		(form.Has("version") && !revisionPattern.MatchString(form.Get("version"))) {
		return nil, adminFailure("invalid")
	}
	if form == nil {
		form = url.Values{}
	}
	form.Set("id", id)
	return r.call(ctx, operation, form)
}

func (r Records) call(ctx context.Context, operation string, form url.Values) ([]byte, error) {
	if r.admin == nil || ctx == nil {
		return nil, adminFailure("invalid")
	}
	form.Set("credential", r.admin.credential)
	form.Set("realm", r.admin.realm)
	form.Set("kind", r.kind)
	form.Set("operation", operation)
	attempts := 1
	if adminRetryable[operation] {
		attempts = adminAttempts
	}
	encoded := form.Encode()
	for attempt := 1; ; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		body, retry, err := r.admin.send(ctx, encoded)
		if !retry || attempt == attempts {
			return body, err
		}
		timer := time.NewTimer(r.admin.backoff << (attempt - 1))
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func (a *Admin) send(parent context.Context, form string) (body []byte, retry bool, err error) {
	ctx, cancel := context.WithTimeout(parent, a.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, adminEndpoint, strings.NewReader(form))
	if err != nil {
		return nil, false, adminFailure("invalid")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	// Transport errors can describe the request. Replace them.
	failed := func() ([]byte, bool, error) {
		if parent.Err() != nil {
			return nil, false, parent.Err()
		}
		return nil, true, adminFailure("unavailable")
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return failed()
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		code := adminErrors[resp.StatusCode]
		if code == "" {
			code = "invalid_response"
		}
		return nil, code == "unavailable", adminFailure(code)
	}
	body, err = io.ReadAll(io.LimitReader(resp.Body, adminMaxBody+1))
	if err != nil {
		return failed()
	}
	if len(body) > adminMaxBody {
		return nil, false, adminFailure("invalid_response")
	}
	return bytes.TrimSpace(body), false, nil
}
