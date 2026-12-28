// Code generated from api/admin-demo/0.1.0.json in authika-io/authika. DO NOT EDIT.

package authika

// SpecVersion is the version of the administration API specification.
const SpecVersion = "0.1.0"

// SpecDigest is the SHA-256 of that specification.
const SpecDigest = "0a4a89c35f12b88af2514f4f7186413c5d04e6673c136cab4ea3645a1bf8a898"

const (
	adminEndpoint = "http://127.0.0.1:8082/api"
	adminSlug     = `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`
	adminRevision = `^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`
	adminMaxPage  = 100
)

var adminRetryable = map[string]bool{"read": true, "list": true}

var adminErrors = map[int]string{
	400: "invalid",
	401: "unauthorized",
	403: "denied",
	404: "not_found",
	409: "conflict",
	503: "unavailable",
}
