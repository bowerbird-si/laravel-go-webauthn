package laravelwebauthn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"

	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-webauthn"
)

// DefaultMaxBodyBytes is the default inclusive JSON body limit in bytes (64 KiB).
const DefaultMaxBodyBytes int64 = 64 * 1024

type bufferedBodyKey struct{}

type bufferedBody struct {
	data    []byte
	present bool
}

// Middleware returns a Laravel for Go route middleware that bounds WebAuthn
// request bodies before the router's automatic input parser runs, rejects HTTP
// trailers and transport read errors, and ensures Cache-Control: no-store on
// responses.
//
// Pass an optional maxBodyBytes to override the package's configured
// [Config.MaxBodyBytes] (default [DefaultMaxBodyBytes]) for a specific route or
// route group:
//
//	webauthnRoutes := route.Middleware(laravelwebauthn.Middleware())
//	webauthnRoutes.Post("/webauthn/register/finish", finishRegistration)
//
//	tight := route.Middleware(laravelwebauthn.Middleware(32 * 1024))
//	tight.Post("/webauthn/assertion", finishAssertion)
func Middleware(maxBodyBytes ...int64) web.Middleware {
	var override int64 = -1
	hasOverride := len(maxBodyBytes) > 0
	if hasOverride {
		override = maxBodyBytes[0]
	}

	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		limit := DefaultMaxBodyBytes
		if hasOverride {
			limit = override
		} else if svc, ok := tryAppServiceFrom(r); ok {
			limit = svc.config.MaxBodyBytes
		}
		if limit < 0 {
			return problem(http.StatusBadRequest)
		}

		if r.Body != nil && r.Body != http.NoBody {
			raw, resp := readBoundedBody(r.Body, limit)
			if resp != nil {
				return resp
			}
			if len(r.Trailer) > 0 {
				return problem(http.StatusBadRequest)
			}
			// Detach the raw body so Laravel's router ParseInput does not
			// re-parse malformed JSON or form-encoded payloads before the
			// WebAuthn handler runs.
			r.Body = http.NoBody
			r = r.WithContext(context.WithValue(r.Context(), bufferedBodyKey{}, bufferedBody{
				data:    raw,
				present: true,
			}))
		}

		res := next(r)
		if res != nil {
			if res.Header == nil {
				res.Header = http.Header{}
			}
			if res.Header.Get("Cache-Control") == "" {
				res.Header.Set("Cache-Control", "no-store")
			}
		}
		return res
	})
}

func tryAppServiceFrom(ctx context.Context) (svc *appService, ok bool) {
	defer func() {
		if recover() != nil {
			svc = nil
			ok = false
		}
	}()
	return appServiceFrom(ctx), true
}

// ReadJSON reads and decodes JSON from r's raw body up to maxBodyBytes
// inclusive. On failure it returns a non-cacheable JSON problem [*web.Response]
// (400 for invalid JSON, read errors, or HTTP trailers; 413 for oversized
// bodies) without leaking internal details.
func ReadJSON[T any](r *web.Request, maxBodyBytes int64) (T, *web.Response) {
	var dst T
	if res := ReadJSONInto(r, maxBodyBytes, &dst); res != nil {
		var zero T
		return zero, res
	}
	return dst, nil
}

// ReadRequestJSON reads and decodes JSON from r using the registered package's
// configured [Config.MaxBodyBytes] (default [DefaultMaxBodyBytes]).
func ReadRequestJSON[T any](r *web.Request) (T, *web.Response) {
	return ReadJSON[T](r, appServiceFrom(r).config.MaxBodyBytes)
}

// ReadJSONInto reads and decodes JSON from r's raw body into dst up to
// maxBodyBytes inclusive. It returns nil on success or a non-cacheable JSON
// problem [*web.Response] on error.
//
// Attach [Middleware] to Laravel for Go routes so malformed or oversized bodies
// are handled consistently before the router's automatic input parser runs.
// ReadJSONInto also works directly on raw requests (for example in unit tests
// or standard http.Handler routes).
func ReadJSONInto(r *web.Request, maxBodyBytes int64, dst any) *web.Response {
	if r == nil || r.Request == nil || maxBodyBytes < 0 {
		return problem(http.StatusBadRequest)
	}

	var raw []byte
	if buffered, ok := r.Context().Value(bufferedBodyKey{}).(bufferedBody); ok && buffered.present {
		if int64(len(buffered.data)) > maxBodyBytes {
			return problem(http.StatusRequestEntityTooLarge)
		}
		raw = buffered.data
	} else {
		if r.Body == nil || r.Body == http.NoBody {
			return problem(http.StatusBadRequest)
		}
		var resp *web.Response
		raw, resp = readBoundedBody(r.Body, maxBodyBytes)
		if resp != nil {
			return resp
		}
		// Reject HTTP trailers even after valid JSON.
		if len(r.Trailer) > 0 {
			return problem(http.StatusBadRequest)
		}
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(dst); err != nil {
		return problem(http.StatusBadRequest)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return problem(http.StatusBadRequest)
	}
	return nil
}

func readBoundedBody(body io.Reader, maxBodyBytes int64) ([]byte, *web.Response) {
	const chunkSize = 4096
	var (
		buf   []byte
		chunk [chunkSize]byte
		total int64
	)

	for {
		n, err := body.Read(chunk[:])
		if n > 0 {
			n64 := int64(n)
			if maxBodyBytes-total < n64 {
				return nil, problem(http.StatusRequestEntityTooLarge)
			}
			total += n64
			buf = append(buf, chunk[:n]...)
		}
		if err == io.EOF {
			return buf, nil
		}
		if err != nil {
			return nil, problem(http.StatusBadRequest)
		}
		if total == math.MaxInt64 {
			return nil, problem(http.StatusRequestEntityTooLarge)
		}
	}
}

// ChallengeJSONResponse returns a 200 OK non-cacheable JSON response
// (Cache-Control: no-store, Content-Type: application/json) or a generic 500
// response if JSON marshaling fails.
func ChallengeJSONResponse(value any) *web.Response {
	body, err := json.Marshal(value)
	if err != nil {
		return problem(http.StatusInternalServerError)
	}
	return jsonResponse(http.StatusOK, body)
}

// ErrorResponse converts a WebAuthn error to a non-cacheable JSON problem
// response without exposing internal cryptographic or storage details.
//
// Mapping:
//   - ErrInvalidInput, ErrInvalidChallengeID -> 400 Bad Request
//   - ErrNoCredentials, ErrChallengeNotFound, ErrChallengeExpired,
//     ErrCredentialNotFound, ErrVerificationFailed -> 401 Unauthorized
//   - ErrChallengeStoreFull -> 429 Too Many Requests
//   - all other errors -> 500 Internal Server Error
func ErrorResponse(err error) *web.Response {
	switch {
	case errors.Is(err, webauthn.ErrInvalidInput),
		errors.Is(err, webauthn.ErrInvalidChallengeID):
		return problem(http.StatusBadRequest)
	case errors.Is(err, webauthn.ErrNoCredentials),
		errors.Is(err, webauthn.ErrChallengeNotFound),
		errors.Is(err, webauthn.ErrChallengeExpired),
		errors.Is(err, webauthn.ErrCredentialNotFound),
		errors.Is(err, webauthn.ErrVerificationFailed):
		return problem(http.StatusUnauthorized)
	case errors.Is(err, webauthn.ErrChallengeStoreFull):
		return problem(http.StatusTooManyRequests)
	default:
		return problem(http.StatusInternalServerError)
	}
}

func problem(status int) *web.Response {
	var body []byte
	switch status {
	case http.StatusBadRequest:
		body = []byte(`{"error":"invalid request"}`)
	case http.StatusUnauthorized:
		body = []byte(`{"error":"verification failed"}`)
	case http.StatusRequestEntityTooLarge:
		body = []byte(`{"error":"request too large"}`)
	case http.StatusTooManyRequests:
		body = []byte(`{"error":"too many requests"}`)
	default:
		status = http.StatusInternalServerError
		body = []byte(`{"error":"internal server error"}`)
	}
	return jsonResponse(status, body)
}

func jsonResponse(status int, body []byte) *web.Response {
	return &web.Response{
		Status: status,
		Header: http.Header{
			"Content-Type":  {"application/json"},
			"Cache-Control": {"no-store"},
		},
		Body: body,
	}
}
