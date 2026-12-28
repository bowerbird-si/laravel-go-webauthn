# Getting started

Install `laravel-go-webauthn`, register `laravelwebauthn.New()`, and wire bounded passkey registration endpoints in a Laravel for Go application.

## Prerequisites

- Go **1.27** or newer
- A Laravel for Go (`go.laravel.com` v0.7.0) application for the `laravelwebauthn` adapter, or any Go service when importing the framework-free root package `webauthn` directly

## Install

Add the module to your project:

```shellscript
go get github.com/bowerbird-si/laravel-go-webauthn
```

The root package `github.com/bowerbird-si/laravel-go-webauthn` has no dependency on `go.laravel.com`. Import `github.com/bowerbird-si/laravel-go-webauthn/laravelwebauthn` when integrating with Laravel for Go.

## Register the package and add routes

Configure your canonical lowercase DNS `RPID`, `https://` `RPOrigin`, and `WebPaths` so WebAuthn request bodies on Laravel's `Web` group are bounded before `ValidateCSRFToken` calls `ParseInput` while keeping CSRF protection active (clients send `X-CSRF-TOKEN` or `Sec-Fetch-Site: same-origin`). Bind each `ChallengeID` to the user's browser session and decode payloads with `laravelwebauthn.ReadRequestJSON`.

In production, authenticate registration endpoints, persist passkeys and updated counters in a database transaction before issuing a login session, and wrap the application handler with `laravelwebauthn.ObserveTrailers(app)` if you want undeclared HTTP/1.1 trailers rejected; see [Security](security.md).

```go
package main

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

func appOptions() laravel.Options {
	return laravel.Options{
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
```

For stateless API routes outside Laravel's `Web` group, attach `route.Middleware(laravelwebauthn.Middleware())` directly.

## Environment variables

`laravelwebauthn.New()` reads these environment variables before applying any code callbacks:

| Variable | Default | Purpose |
| --- | --- | --- |
| `WEBAUTHN_RP_ID` | `""` | Canonical lowercase DNS relying-party ID (for example `example.com`) |
| `WEBAUTHN_RP_ORIGIN` | `""` | Primary `https://` origin matching `WEBAUTHN_RP_ID` or a subdomain |
| `WEBAUTHN_RP_NAME` | `WEBAUTHN_RP_ID` | Optional display name shown by the browser |
| `WEBAUTHN_ALLOWED_SUB_ORIGINS` | empty | Comma-separated additional `https://` origins within the RP ID domain |
| `WEBAUTHN_ALLOW_INSECURE_LOCALHOST` | `false` | Permit `http://localhost` outside `APP_ENV=production` |
| `WEBAUTHN_CHALLENGE_TTL` | `300s` | Challenge lifetime (`30s` to `900s`, Go duration or integer seconds) |
| `WEBAUTHN_MAX_PENDING_CHALLENGES` | `10000` | Built-in `MemoryChallengeStore` capacity (`1` to `1000000`) |
| `WEBAUTHN_MAX_BODY_BYTES` | `65536` | Default inclusive JSON body limit in bytes for `Middleware` and `ReadRequestJSON` |
| `WEBAUTHN_WEB_PATHS` | empty | Comma-separated `Web` route path patterns bounded before `ValidateCSRFToken` (for example `/webauthn/*`) |

## Local development on `localhost`

For local development over plain HTTP, opt in explicitly with `webauthn.WithAllowInsecureLocalhost()` (WebAuthn requires the DNS hostname `localhost`, not `127.0.0.1`):

```go
cfg, err := webauthn.NewConfig(
	"localhost",
	"http://localhost:3000",
	webauthn.WithAllowInsecureLocalhost(),
)
```

`laravelwebauthn.Package.Register` refuses `AllowInsecureLocalhost` whenever `APP_ENV=production`.

## Next steps

- Follow end-to-end recipes for login, discoverable passkeys, stateless storage, and custom body limits in the [Cookbook](cookbook.md).
- Review differences from `laravel-rust-webauthn` in [Differences from the Rust package](differences-from-rust.md).
- Review session binding, counter updates, and multi-process storage in [Security](security.md).
