package laravelwebauthn_test

import (
	"encoding/json"

	"github.com/google/uuid"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-webauthn"
	"github.com/bowerbird-si/laravel-go-webauthn/laravelwebauthn"
)

type finishRegistrationRequest struct {
	ChallengeID webauthn.ChallengeID `json:"challenge_id"`
	Credential  json.RawMessage      `json:"credential"`
}

// Example demonstrates registering laravelwebauthn on a Laravel for Go 0.3
// application and wiring passkey registration endpoints with bounded JSON
// decoding and non-cacheable responses.
func Example() {
	_ = laravel.Options{
		Packages: []laravel.Package{
			laravelwebauthn.New(func(cfg *laravelwebauthn.Config) {
				cfg.RPID = "example.com"
				cfg.RPOrigin = "https://example.com"
				cfg.RPName = "Example"
			}),
		},
		Routes: laravel.Routes{
			API: func(route *routing.Router, _ *config.Config) {
				webauthnRoutes := route.Middleware(laravelwebauthn.Middleware())
				webauthnRoutes.Post("/webauthn/register/start", func(r *web.Request) *web.Response {
					// Replace with the authenticated account's stable WebAuthn UUID.
					userID := uuid.New()
					start, err := laravelwebauthn.From(r).BeginRegistration(userID, "alice", "Alice", nil)
					if err != nil {
						return laravelwebauthn.ErrorResponse(err)
					}
					return laravelwebauthn.ChallengeJSONResponse(start)
				})
				webauthnRoutes.Post("/webauthn/register/finish", func(r *web.Request) *web.Response {
					payload, problem := laravelwebauthn.ReadRequestJSON[finishRegistrationRequest](r)
					if problem != nil {
						return problem
					}
					registered, err := laravelwebauthn.From(r).FinishRegistration(payload.ChallengeID, payload.Credential)
					if err != nil {
						return laravelwebauthn.ErrorResponse(err)
					}
					// Persist registered.Passkey under registered.UserID before returning.
					_ = registered.Passkey
					return laravelwebauthn.ChallengeJSONResponse(map[string]bool{"registered": true})
				})
			},
		},
	}
}
