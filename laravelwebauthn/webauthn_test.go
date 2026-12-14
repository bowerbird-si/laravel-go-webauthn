package laravelwebauthn_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-webauthn"
	"github.com/bowerbird-si/laravel-go-webauthn/internal/testauth"
	"github.com/bowerbird-si/laravel-go-webauthn/laravelwebauthn"
)

type completionPayload struct {
	ChallengeID webauthn.ChallengeID `json:"challenge_id"`
	Credential  json.RawMessage      `json:"credential"`
}

type enrollment struct {
	registration         webauthn.RegisteredPasskey
	lastAssertionCounter uint32
}

type accountStore struct {
	mu         sync.Mutex
	enrollment *enrollment
}

func newWebAuthnApp(t *testing.T, svc *webauthn.Service) (*laravel.App, *accountStore) {
	t.Helper()
	userID := uuid.New()
	store := &accountStore{}

	saveAssertion := func(assertion webauthn.VerifiedAssertion) *web.Response {
		store.mu.Lock()
		defer store.mu.Unlock()
		if store.enrollment == nil {
			return laravelwebauthn.ErrorResponse(webauthn.ErrCredentialNotFound)
		}
		counter := assertion.Counter()
		reg := &store.enrollment.registration
		if assertion.UserID == nil || *assertion.UserID != reg.UserID {
			return laravelwebauthn.ErrorResponse(webauthn.ErrVerificationFailed)
		}
		if store.enrollment.lastAssertionCounter > 0 && counter <= store.enrollment.lastAssertionCounter {
			return laravelwebauthn.ErrorResponse(webauthn.ErrVerificationFailed)
		}
		if _, matched := assertion.ApplyTo(&reg.Passkey); !matched {
			return laravelwebauthn.ErrorResponse(webauthn.ErrVerificationFailed)
		}
		store.enrollment.lastAssertionCounter = counter
		return laravelwebauthn.ChallengeJSONResponse(map[string]uint32{"counter": counter})
	}

	app, err := laravel.New(laravel.Options{
		Env: config.NewEnv(map[string]string{
			"APP_ENV": "testing",
			"APP_KEY": "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		}),
		Packages: []laravel.Package{
			laravelwebauthn.New(func(cfg *laravelwebauthn.Config) {
				cfg.Service = svc
			}),
		},
		Routes: laravel.Routes{
			API: func(route *routing.Router, _ *config.Config) {
				route = route.Middleware(laravelwebauthn.Middleware())
				route.Post("/registration/start", func(r *web.Request) *web.Response {
					start, err := laravelwebauthn.From(r).BeginRegistration(userID, "alice", "Alice", nil)
					if err != nil {
						return laravelwebauthn.ErrorResponse(err)
					}
					return laravelwebauthn.ChallengeJSONResponse(start)
				})

				route.Post("/registration/finish", func(r *web.Request) *web.Response {
					payload, problemResp := laravelwebauthn.ReadRequestJSON[completionPayload](r)
					if problemResp != nil {
						return problemResp
					}
					reg, err := laravelwebauthn.From(r).FinishRegistration(payload.ChallengeID, payload.Credential)
					if err != nil {
						return laravelwebauthn.ErrorResponse(err)
					}
					store.mu.Lock()
					store.enrollment = &enrollment{registration: reg}
					store.mu.Unlock()
					return laravelwebauthn.ChallengeJSONResponse(map[string]bool{"registered": true})
				})

				route.Post("/authentication/start", func(r *web.Request) *web.Response {
					store.mu.Lock()
					if store.enrollment == nil {
						store.mu.Unlock()
						return laravelwebauthn.ErrorResponse(webauthn.ErrNoCredentials)
					}
					pk := store.enrollment.registration.Passkey.Clone()
					store.mu.Unlock()

					start, err := laravelwebauthn.From(r).BeginAuthentication(userID, []webauthn.Passkey{pk})
					if err != nil {
						return laravelwebauthn.ErrorResponse(err)
					}
					return laravelwebauthn.ChallengeJSONResponse(start)
				})

				route.Post("/authentication/finish", func(r *web.Request) *web.Response {
					payload, problemResp := laravelwebauthn.ReadRequestJSON[completionPayload](r)
					if problemResp != nil {
						return problemResp
					}
					assertion, err := laravelwebauthn.From(r).FinishAuthentication(payload.ChallengeID, payload.Credential)
					if err != nil {
						return laravelwebauthn.ErrorResponse(err)
					}
					return saveAssertion(assertion)
				})

				route.Post("/discoverable/start", func(r *web.Request) *web.Response {
					start, err := laravelwebauthn.From(r).BeginDiscoverableAuthentication()
					if err != nil {
						return laravelwebauthn.ErrorResponse(err)
					}
					return laravelwebauthn.ChallengeJSONResponse(start)
				})

				route.Post("/discoverable/finish", func(r *web.Request) *web.Response {
					payload, problemResp := laravelwebauthn.ReadRequestJSON[completionPayload](r)
					if problemResp != nil {
						return problemResp
					}
					assertion, err := laravelwebauthn.From(r).FinishDiscoverableAuthentication(
						payload.ChallengeID,
						payload.Credential,
						func(uid uuid.UUID, credID []byte) (webauthn.Passkey, bool) {
							store.mu.Lock()
							defer store.mu.Unlock()
							if store.enrollment == nil {
								return webauthn.Passkey{}, false
							}
							reg := store.enrollment.registration
							if uid == reg.UserID && bytes.Equal(credID, reg.Passkey.CredID()) {
								return reg.Passkey.Clone(), true
							}
							return webauthn.Passkey{}, false
						},
					)
					if err != nil {
						return laravelwebauthn.ErrorResponse(err)
					}
					return saveAssertion(assertion)
				})
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	return app, store
}

func sendRaw(t *testing.T, app *laravel.App, path string, body io.Reader, contentType string, trailer http.Header) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api"+path, body)
	req.Header.Set("Content-Type", contentType)
	if trailer != nil {
		req.Trailer = trailer
	}
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)

	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("%s Cache-Control = %q, want no-store (status=%d, body=%q)", path, got, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("%s Content-Type = %q, want application/json", path, got)
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s invalid JSON response %q: %v", path, rec.Body.String(), err)
	}
	return rec.Code, out
}

func postJSON(t *testing.T, app *laravel.App, path string, payload any) (int, map[string]any) {
	t.Helper()
	var body io.Reader = http.NoBody
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		body = bytes.NewReader(raw)
	}
	return sendRaw(t, app, path, body, "application/json", nil)
}

func startRegistration(t *testing.T, app *laravel.App) (webauthn.ChallengeID, *webauthn.CreationOptions) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/registration/start", http.NoBody)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/registration/start status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var start webauthn.RegistrationStart
	if err := json.Unmarshal(rec.Body.Bytes(), &start); err != nil {
		t.Fatalf("unmarshal RegistrationStart: %v", err)
	}
	return start.ChallengeID, start.Options
}

func startAuth(t *testing.T, app *laravel.App, path string) (webauthn.ChallengeID, *webauthn.RequestOptions) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api"+path, http.NoBody)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s status = %d, body = %s", path, rec.Code, rec.Body.String())
	}
	var start webauthn.AuthenticationStart
	if err := json.Unmarshal(rec.Body.Bytes(), &start); err != nil {
		t.Fatalf("unmarshal AuthenticationStart: %v", err)
	}
	return start.ChallengeID, start.Options
}

type chunkedReader struct {
	chunks [][]byte
	err    error
	index  int
}

func (c *chunkedReader) Read(p []byte) (int, error) {
	if c.index >= len(c.chunks) {
		if c.err != nil {
			return 0, c.err
		}
		return 0, io.EOF
	}
	n := copy(p, c.chunks[c.index])
	c.chunks[c.index] = c.chunks[c.index][n:]
	if len(c.chunks[c.index]) == 0 {
		c.index++
	}
	return n, nil
}

func TestVerifiesThreeCeremoniesAndRejectsReplaysAndTampering(t *testing.T) {
	svc, err := testauth.DefaultService()
	if err != nil {
		t.Fatalf("DefaultService: %v", err)
	}
	app, _ := newWebAuthnApp(t, svc)
	auth := testauth.New(1)

	// Registration with exact DefaultMaxBodyBytes (64 KiB) chunked body.
	id, regOpts := startRegistration(t, app)
	regPayload := map[string]any{
		"challenge_id": id.Value(),
		"credential":   json.RawMessage(auth.Register(regOpts)),
	}
	raw, _ := json.Marshal(regPayload)
	padded := make([]byte, laravelwebauthn.DefaultMaxBodyBytes)
	copy(padded, raw)
	for i := len(raw); i < len(padded); i++ {
		padded[i] = ' '
	}
	chunked := &chunkedReader{chunks: [][]byte{padded[:32], padded[32:]}}
	status, body := sendRaw(t, app, "/registration/finish", chunked, "application/json", nil)
	if status != http.StatusOK || body["registered"] != true {
		t.Fatalf("registration finish = (%d, %v), want (200, registered:true)", status, body)
	}
	status, _ = postJSON(t, app, "/registration/finish", regPayload)
	if status != http.StatusUnauthorized {
		t.Fatalf("registration replay status = %d, want 401", status)
	}

	// Targeted authentication.
	id, authOpts := startAuth(t, app, "/authentication/start")
	authPayload := map[string]any{
		"challenge_id": id.Value(),
		"credential":   json.RawMessage(auth.Assertion(authOpts, 1)),
	}
	status, body = postJSON(t, app, "/authentication/finish", authPayload)
	if status != http.StatusOK || body["counter"] != float64(1) {
		t.Fatalf("auth finish = (%d, %v), want (200, counter:1)", status, body)
	}
	status, _ = postJSON(t, app, "/authentication/finish", authPayload)
	if status != http.StatusUnauthorized {
		t.Fatalf("auth replay status = %d, want 401", status)
	}

	// Discoverable authentication.
	id, discOpts := startAuth(t, app, "/discoverable/start")
	discPayload := map[string]any{
		"challenge_id": id.Value(),
		"credential":   json.RawMessage(auth.Assertion(discOpts, 2)),
	}
	status, body = postJSON(t, app, "/discoverable/finish", discPayload)
	if status != http.StatusOK || body["counter"] != float64(2) {
		t.Fatalf("discoverable finish = (%d, %v), want (200, counter:2)", status, body)
	}
	status, _ = postJSON(t, app, "/discoverable/finish", discPayload)
	if status != http.StatusUnauthorized {
		t.Fatalf("discoverable replay status = %d, want 401", status)
	}

	// Tampered signature consumes challenge and returns generic 401.
	id, authOpts = startAuth(t, app, "/authentication/start")
	var tampered map[string]any
	_ = json.Unmarshal(auth.Assertion(authOpts, 3), &tampered)
	respObj := tampered["response"].(map[string]any)
	sig, _ := base64.RawURLEncoding.DecodeString(respObj["signature"].(string))
	sig[0] ^= 1
	respObj["signature"] = base64.RawURLEncoding.EncodeToString(sig)
	tamperedRaw, _ := json.Marshal(tampered)

	status, body = postJSON(t, app, "/authentication/finish", map[string]any{
		"challenge_id": id.Value(),
		"credential":   json.RawMessage(tamperedRaw),
	})
	if status != http.StatusUnauthorized || body["error"] != "verification failed" {
		t.Fatalf("tampered auth = (%d, %v), want (401, verification failed)", status, body)
	}
	status, _ = postJSON(t, app, "/authentication/finish", map[string]any{
		"challenge_id": id.Value(),
		"credential":   json.RawMessage(auth.Assertion(authOpts, 3)),
	})
	if status != http.StatusUnauthorized {
		t.Fatalf("valid assertion after tampered attempt status = %d, want 401", status)
	}
}

func TestRejectsMalformedTrailersStreamErrorsAndOversizedBodies(t *testing.T) {
	svc, err := testauth.DefaultService()
	if err != nil {
		t.Fatalf("DefaultService: %v", err)
	}
	app, _ := newWebAuthnApp(t, svc)

	id, regOpts := startRegistration(t, app)
	payload := map[string]any{
		"challenge_id": id.Value(),
		"credential":   json.RawMessage(testauth.New(1).Register(regOpts)),
	}
	validBytes, _ := json.Marshal(payload)

	// Malformed JSON, trailing JSON token, transport stream error, and HTTP trailer all return 400 without consuming the challenge.
	badCases := []struct {
		name    string
		reader  io.Reader
		trailer http.Header
	}{
		{"malformed JSON", bytes.NewReader([]byte("{")), nil},
		{"trailing JSON", bytes.NewReader(append(append([]byte(nil), validBytes...), []byte(" {}")...)), nil},
		{"stream error after valid JSON", &chunkedReader{chunks: [][]byte{append([]byte(nil), validBytes...)}, err: errors.New("synthetic transport error")}, nil},
		{"HTTP trailer", bytes.NewReader(validBytes), http.Header{"X-Test-Trailer": {"synthetic"}}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			status, body := sendRaw(t, app, "/registration/finish", tc.reader, "application/json", tc.trailer)
			if status != http.StatusBadRequest || body["error"] != "invalid request" {
				t.Fatalf("%s = (%d, %v), want (400, invalid request)", tc.name, status, body)
			}
		})
	}

	// Oversized bodies (> 64 KiB) return 413 for both application/json and application/x-www-form-urlencoded.
	for _, contentType := range []string{"application/json", "application/x-www-form-urlencoded"} {
		padLen := int(laravelwebauthn.DefaultMaxBodyBytes) - len(validBytes) + 1
		over := &chunkedReader{
			chunks: [][]byte{
				append([]byte(nil), validBytes...),
				bytes.Repeat([]byte(" "), padLen),
			},
		}
		status, body := sendRaw(t, app, "/registration/finish", over, contentType, nil)
		if status != http.StatusRequestEntityTooLarge || body["error"] != "request too large" {
			t.Fatalf("oversized (%s) = (%d, %v), want (413, request too large)", contentType, status, body)
		}
	}

	// The pending challenge was not consumed by rejected requests and still succeeds.
	status, _ := postJSON(t, app, "/registration/finish", payload)
	if status != http.StatusOK {
		t.Fatalf("valid follow-up after rejected bodies status = %d, want 200", status)
	}
}

func TestMapsCapacityAndClockErrorsToGenericResponses(t *testing.T) {
	cfg, err := testauth.DefaultConfig(webauthn.WithMaxPendingChallenges(1))
	if err != nil {
		t.Fatalf("DefaultConfig: %v", err)
	}
	svc, err := webauthn.NewService(cfg)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	app, _ := newWebAuthnApp(t, svc)

	status, _ := postJSON(t, app, "/registration/start", nil)
	if status != http.StatusOK {
		t.Fatalf("first start status = %d, want 200", status)
	}
	status, body := postJSON(t, app, "/discoverable/start", nil)
	if status != http.StatusTooManyRequests || body["error"] != "too many requests" {
		t.Fatalf("full store = (%d, %v), want (429, too many requests)", status, body)
	}

	overflowSvc, err := webauthn.NewService(cfg, webauthn.WithClock(func() uint64 { return math.MaxUint64 }))
	if err != nil {
		t.Fatalf("NewService(overflow): %v", err)
	}
	overflowApp, _ := newWebAuthnApp(t, overflowSvc)
	status, body = postJSON(t, overflowApp, "/registration/start", nil)
	if status != http.StatusInternalServerError || body["error"] != "internal server error" {
		t.Fatalf("overflow clock = (%d, %v), want (500, internal server error)", status, body)
	}
}

func TestStaleAuthenticationChallengesCannotRollBackAccountCounter(t *testing.T) {
	svc, err := testauth.DefaultService()
	if err != nil {
		t.Fatalf("DefaultService: %v", err)
	}
	app, _ := newWebAuthnApp(t, svc)
	auth := testauth.New(1)

	id, regOpts := startRegistration(t, app)
	status, _ := postJSON(t, app, "/registration/finish", map[string]any{
		"challenge_id": id.Value(),
		"credential":   json.RawMessage(auth.Register(regOpts)),
	})
	if status != http.StatusOK {
		t.Fatalf("registration status = %d, want 200", status)
	}

	staleID, staleOpts := startAuth(t, app, "/authentication/start")
	freshID, freshOpts := startAuth(t, app, "/authentication/start")

	status, _ = postJSON(t, app, "/authentication/finish", map[string]any{
		"challenge_id": freshID.Value(),
		"credential":   json.RawMessage(auth.Assertion(freshOpts, 2)),
	})
	if status != http.StatusOK {
		t.Fatalf("fresh auth status = %d, want 200", status)
	}

	status, _ = postJSON(t, app, "/authentication/finish", map[string]any{
		"challenge_id": staleID.Value(),
		"credential":   json.RawMessage(auth.Assertion(staleOpts, 1)),
	})
	if status != http.StatusUnauthorized {
		t.Fatalf("stale counter rollback status = %d, want 401", status)
	}
}

func TestEnvConfigurationAndProductionLocalhostRefusal(t *testing.T) {
	client := laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{laravelwebauthn.New()},
		Routes: laravel.Routes{
			API: func(route *routing.Router, _ *config.Config) {
				route.Get("/check", func(r *web.Request) *web.Response {
					cfg := laravelwebauthn.ConfigFrom(r)
					if cfg.RPID != "example.com" || cfg.ChallengeTTL != 120*time.Second || cfg.MaxBodyBytes != 32768 || len(cfg.AllowedSubOrigins) != 2 {
						return web.Text("bad config").WithStatus(http.StatusInternalServerError)
					}
					if laravelwebauthn.From(r) == nil {
						return web.Text("nil service").WithStatus(http.StatusInternalServerError)
					}
					return web.Text("ok")
				})
			},
		},
	}, laraveltest.Env(map[string]string{
		"WEBAUTHN_RP_ID":                  "example.com",
		"WEBAUTHN_RP_ORIGIN":              "https://example.com",
		"WEBAUTHN_RP_NAME":                "Example",
		"WEBAUTHN_ALLOWED_SUB_ORIGINS":    "https://login.example.com, https://id.example.com:8443",
		"WEBAUTHN_CHALLENGE_TTL":          "120s",
		"WEBAUTHN_MAX_PENDING_CHALLENGES": "2500",
		"WEBAUTHN_MAX_BODY_BYTES":         "32768",
	}))
	client.Get("/api/check").AssertOK().AssertSee("ok")

	// AllowInsecureLocalhost must be rejected in APP_ENV=production.
	_, err := laravel.New(laravel.Options{
		Env: config.NewEnv(map[string]string{
			"APP_ENV":                           "production",
			"APP_KEY":                           "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			"WEBAUTHN_RP_ID":                    "localhost",
			"WEBAUTHN_RP_ORIGIN":                "http://localhost:3000",
			"WEBAUTHN_ALLOW_INSECURE_LOCALHOST": "true",
		}),
		Packages: []laravel.Package{laravelwebauthn.New()},
	})
	if err == nil {
		t.Fatal("expected AllowInsecureLocalhost in production to fail startup")
	}
}

func TestErrorResponseGoldenStatusAndBodyMapping(t *testing.T) {
	cases := []struct {
		err    error
		status int
		body   string
	}{
		{webauthn.ErrInvalidInput, http.StatusBadRequest, `{"error":"invalid request"}`},
		{webauthn.ErrInvalidChallengeID, http.StatusBadRequest, `{"error":"invalid request"}`},
		{webauthn.ErrNoCredentials, http.StatusUnauthorized, `{"error":"verification failed"}`},
		{webauthn.ErrChallengeNotFound, http.StatusUnauthorized, `{"error":"verification failed"}`},
		{webauthn.ErrChallengeExpired, http.StatusUnauthorized, `{"error":"verification failed"}`},
		{webauthn.ErrCredentialNotFound, http.StatusUnauthorized, `{"error":"verification failed"}`},
		{webauthn.ErrVerificationFailed, http.StatusUnauthorized, `{"error":"verification failed"}`},
		{webauthn.ErrChallengeStoreFull, http.StatusTooManyRequests, `{"error":"too many requests"}`},
		{webauthn.ErrChallengeStoreUnavailable, http.StatusInternalServerError, `{"error":"internal server error"}`},
		{webauthn.ErrInvalidConfig, http.StatusInternalServerError, `{"error":"internal server error"}`},
		{webauthn.ErrInvalidClock, http.StatusInternalServerError, `{"error":"internal server error"}`},
		{webauthn.ErrRandomnessUnavailable, http.StatusInternalServerError, `{"error":"internal server error"}`},
		{webauthn.ErrCeremonyStartFailed, http.StatusInternalServerError, `{"error":"internal server error"}`},
	}

	for _, tc := range cases {
		res := laravelwebauthn.ErrorResponse(tc.err)
		if res.Status != tc.status || string(res.Body) != tc.body {
			t.Errorf("ErrorResponse(%v) = (%d, %q), want (%d, %q)", tc.err, res.Status, string(res.Body), tc.status, tc.body)
		}
		if res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("Content-Type") != "application/json" {
			t.Errorf("ErrorResponse(%v) headers = %v", tc.err, res.Header)
		}
	}

	// Unmarshalable value returns generic 500 with Cache-Control: no-store.
	badRes := laravelwebauthn.ChallengeJSONResponse(make(chan int))
	if badRes.Status != http.StatusInternalServerError || string(badRes.Body) != `{"error":"internal server error"}` {
		t.Fatalf("ChallengeJSONResponse(chan) = (%d, %q)", badRes.Status, string(badRes.Body))
	}
	if badRes.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("ChallengeJSONResponse(chan) Cache-Control = %q", badRes.Header.Get("Cache-Control"))
	}
}
