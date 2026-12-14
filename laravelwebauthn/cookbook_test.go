package laravelwebauthn_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-webauthn"
	"github.com/bowerbird-si/laravel-go-webauthn/internal/testauth"
	"github.com/bowerbird-si/laravel-go-webauthn/laravelwebauthn"
)

func TestCookbookRecipes(t *testing.T) {
	// Recipe 5: Standalone config and service.
	cfg, err := webauthn.NewConfig(
		"example.com",
		"https://example.com",
		webauthn.WithRPName("Example"),
		webauthn.WithAllowedSubOrigin("https://login.example.com"),
		webauthn.WithChallengeTTL(120*time.Second),
		webauthn.WithMaxPendingChallenges(5_000),
	)
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	svc, err := webauthn.NewService(cfg)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// Recipe 3: Stateless registration round-trip.
	userID := uuid.New()
	auth := testauth.New(1)
	options, state, err := svc.StartRegistrationStateless(userID, "alice", "Alice", nil)
	if err != nil {
		t.Fatalf("StartRegistrationStateless: %v", err)
	}
	encodedState, err := json.Marshal(state)
	if err != nil {
		t.Fatalf("marshal state: %v", err)
	}
	var decodedState webauthn.RegistrationState
	if err := json.Unmarshal(encodedState, &decodedState); err != nil {
		t.Fatalf("unmarshal state: %v", err)
	}
	passkey, err := svc.VerifyRegistrationStateless(auth.Register(options), decodedState)
	if err != nil {
		t.Fatalf("VerifyRegistrationStateless: %v", err)
	}

	// Recipe 1: Authenticate known user and apply counter update.
	authStart, err := svc.BeginAuthentication(userID, []webauthn.Passkey{passkey})
	if err != nil {
		t.Fatalf("BeginAuthentication: %v", err)
	}
	assertion, err := svc.FinishAuthentication(authStart.ChallengeID, auth.Assertion(authStart.Options, 1))
	if err != nil {
		t.Fatalf("FinishAuthentication: %v", err)
	}
	if changed, matched := assertion.ApplyTo(&passkey); !changed || !matched {
		t.Fatalf("ApplyTo = (%v, %v), want (true, true)", changed, matched)
	}

	// Recipe 2: Discoverable passkey autofill sign-in.
	discStart, err := svc.BeginDiscoverableAuthentication()
	if err != nil {
		t.Fatalf("BeginDiscoverableAuthentication: %v", err)
	}
	discAssertion, err := svc.FinishDiscoverableAuthentication(
		discStart.ChallengeID,
		auth.Assertion(discStart.Options, 2),
		func(uid uuid.UUID, credID []byte) (webauthn.Passkey, bool) {
			if uid == userID && bytes.Equal(credID, passkey.CredID()) {
				return passkey.Clone(), true
			}
			return webauthn.Passkey{}, false
		},
	)
	if err != nil {
		t.Fatalf("FinishDiscoverableAuthentication: %v", err)
	}
	if discAssertion.Counter() != 2 {
		t.Fatalf("discoverable Counter = %d, want 2", discAssertion.Counter())
	}

	// Recipe 4: Custom per-route 32 KiB body limit.
	const maxAssertionBytes = 32 * 1024
	app, err := laravel.New(laravel.Options{
		Env: config.NewEnv(map[string]string{
			"APP_ENV": "testing",
			"APP_KEY": "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		}),
		Packages: []laravel.Package{
			laravelwebauthn.New(func(c *laravelwebauthn.Config) {
				c.Service = svc
			}),
		},
		Routes: laravel.Routes{
			API: func(route *routing.Router, _ *config.Config) {
				route.Middleware(laravelwebauthn.Middleware(maxAssertionBytes)).Post(
					"/webauthn/assertion",
					func(r *web.Request) *web.Response {
						payload, problem := laravelwebauthn.ReadJSON[json.RawMessage](r, maxAssertionBytes)
						if problem != nil {
							return problem
						}
						_ = payload
						return laravelwebauthn.ChallengeJSONResponse(map[string]bool{"ok": true})
					},
				)
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}

	okReq := httptest.NewRequest(http.MethodPost, "/api/webauthn/assertion", bytes.NewReader([]byte(`{"ok":true}`)))
	okReq.Header.Set("Content-Type", "application/json")
	okRec := httptest.NewRecorder()
	app.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("32 KiB valid request status = %d, want 200", okRec.Code)
	}

	overBody := append([]byte(`{"p":"`), bytes.Repeat([]byte("a"), maxAssertionBytes)...)
	overBody = append(overBody, []byte(`"}`)...)
	overReq := httptest.NewRequest(http.MethodPost, "/api/webauthn/assertion", bytes.NewReader(overBody))
	overReq.Header.Set("Content-Type", "application/json")
	overRec := httptest.NewRecorder()
	app.ServeHTTP(overRec, overReq)
	if overRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("32 KiB oversized request status = %d, want 413", overRec.Code)
	}
}
