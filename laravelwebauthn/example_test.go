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

// Example demonstrates registering laravelwebauthn on a Laravel for Go v0.7.0
// application on Web routes with Config.WebPaths bounding bodies before CSRF
// input parsing and binding ChallengeID to the authenticated browser session.
func Example() {
	_ = laravel.Options{
		Packages: []laravel.Package{
			laravelwebauthn.New(func(cfg *laravelwebauthn.Config) {
				cfg.RPID = "example.com"
				cfg.RPOrigin = "https://example.com"
				cfg.RPName = "Example"
				cfg.WebPaths = []string{"/webauthn/*"}
			}),
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Post("/webauthn/register/start", func(r *web.Request) *web.Response {
					// Replace with the authenticated account's stable WebAuthn UUID.
					userID := uuid.New()
					start, err := laravelwebauthn.From(r).BeginRegistration(userID, "alice", "Alice", nil)
					if err != nil {
						return laravelwebauthn.ErrorResponse(err)
					}
					r.Session().Put("webauthn_register_challenge", start.ChallengeID.Value())
					return laravelwebauthn.ChallengeJSONResponse(start)
				})
				route.Post("/webauthn/register/finish", func(r *web.Request) *web.Response {
					payload, problem := laravelwebauthn.ReadRequestJSON[finishRegistrationRequest](r)
					if problem != nil {
						return problem
					}
					expected, ok := r.Session().Pull[string]("webauthn_register_challenge")
					sessionID, err := webauthn.ParseChallengeID(expected)
					if !ok || err != nil || sessionID != payload.ChallengeID {
						return laravelwebauthn.ErrorResponse(webauthn.ErrChallengeNotFound)
					}
					registered, err := laravelwebauthn.From(r).FinishRegistration(sessionID, payload.Credential)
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
