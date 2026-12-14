# Cookbook

End-to-end recipes for passkey login, discoverable authentication, stateless storage, per-route body limits, and standalone Go services.

## Authenticate a known user and persist counter updates

**Goal:** Verify an assertion for an identified user and update the stored `Passkey` signature counter and backup state before establishing a login session.

**Setup:** Requires the user's stored `webauthn.Passkey` record and a `ChallengeID` previously bound to the browser session by `BeginAuthentication`.

```go
package auth

import (
	"github.com/bowerbird-si/laravel-go-webauthn"
)

func completeLogin(
	service *webauthn.Service,
	challengeID webauthn.ChallengeID,
	credentialJSON []byte,
	storedPasskey *webauthn.Passkey,
) (webauthn.VerifiedAssertion, error) {
	assertion, err := service.FinishAuthentication(challengeID, credentialJSON)
	if err != nil {
		return webauthn.VerifiedAssertion{}, err
	}
	if _, matched := assertion.ApplyTo(storedPasskey); !matched {
		return webauthn.VerifiedAssertion{}, webauthn.ErrVerificationFailed
	}
	// Persist *storedPasskey in a database transaction checking that any
	// non-zero counter strictly increased before creating the login session.
	return assertion, nil
}
```

**How it works and pitfalls:** `FinishAuthentication` atomically consumes `challengeID` on the first call, verifies the COSE signature, flags, origin, RP ID hash, and non-zero counter monotonicity against the snapshot captured at `BeginAuthentication`. Always guard against concurrent assertions using stale snapshots by enforcing a monotonic counter condition in your database `UPDATE` transaction.

## Discoverable (usernameless) passkey sign-in

**Goal:** Authenticate a returning visitor with browser passkey autofill (`mediation: "conditional"`) without asking for a username first.

**Setup:** Index stored passkeys by `(user_id, credential_id)` in your database.

```go
package auth

import (
	"github.com/google/uuid"

	"github.com/bowerbird-si/laravel-go-webauthn"
)

func startPasskeyAutofill(service *webauthn.Service) (webauthn.AuthenticationStart, error) {
	return service.BeginDiscoverableAuthentication()
}

func finishPasskeyAutofill(
	service *webauthn.Service,
	challengeID webauthn.ChallengeID,
	credentialJSON []byte,
	lookup func(userID uuid.UUID, credentialID []byte) (webauthn.Passkey, bool),
) (webauthn.VerifiedAssertion, error) {
	return service.FinishDiscoverableAuthentication(challengeID, credentialJSON, lookup)
}
```

**How it works and pitfalls:** Your `lookup` callback receives the untrusted `(userID, credentialID)` reported by the client and must match both identifiers in trusted storage before returning the `Passkey`. If `lookup` returns `false`, `FinishDiscoverableAuthentication` consumes the challenge and returns `webauthn.ErrCredentialNotFound` (mapped to HTTP `401` by `laravelwebauthn.ErrorResponse`).

## Stateless ceremonies with external session or database storage

**Goal:** Persist serialized WebAuthn ceremony state in an encrypted server-side session, Redis (`GETDEL`), or a SQL table (`DELETE ... RETURNING`) instead of using `ChallengeStore`.

**Setup:** Ensure your storage layer removes the ceremony record atomically on first read and checks its expiration timestamp before calling `Verify*Stateless`.

```go
package auth

import (
	"encoding/json"

	"github.com/google/uuid"

	"github.com/bowerbird-si/laravel-go-webauthn"
)

func startStatelessRegistration(
	service *webauthn.Service,
	userID uuid.UUID,
) (*webauthn.CreationOptions, []byte, error) {
	options, state, err := service.StartRegistrationStateless(userID, "alice", "Alice", nil)
	if err != nil {
		return nil, nil, err
	}
	encodedState, err := json.Marshal(state)
	if err != nil {
		return nil, nil, err
	}
	return options, encodedState, nil
}

func finishStatelessRegistration(
	service *webauthn.Service,
	credentialJSON []byte,
	storedStateJSON []byte,
) (webauthn.Passkey, error) {
	var state webauthn.RegistrationState
	if err := json.Unmarshal(storedStateJSON, &state); err != nil {
		return webauthn.Passkey{}, webauthn.ErrVerificationFailed
	}
	return service.VerifyRegistrationStateless(credentialJSON, state)
}
```

**How it works and pitfalls:** `RegistrationState`, `AuthenticationState`, and `DiscoverableState` tag their serialized JSON with their ceremony kind, so deserializing one ceremony type into another fails. Never send serialized state to the client without server-side authentication and single-use revocation; treat it as confidential server state.

## Custom per-route body limit

**Goal:** Enforce a tighter body cap (32 KiB instead of the 64 KiB default) on an assertion endpoint in Laravel for Go.

**Setup:** Pass the byte limit directly to `laravelwebauthn.Middleware` and `laravelwebauthn.ReadJSON`.

```go
package routes

import (
	"encoding/json"

	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-webauthn/laravelwebauthn"
)

func registerAssertionRoute(route *routing.Router) {
	const maxAssertionBytes = 32 * 1024

	route.Middleware(laravelwebauthn.Middleware(maxAssertionBytes)).Post(
		"/webauthn/assertion",
		func(r *web.Request) *web.Response {
			payload, problem := laravelwebauthn.ReadJSON[json.RawMessage](r, maxAssertionBytes)
			if problem != nil {
				return problem
			}
			// Pass payload and the session-bound ChallengeID to laravelwebauthn.From(r).
			_ = payload
			return laravelwebauthn.ChallengeJSONResponse(map[string]bool{"ok": true})
		},
	)
}
```

**How it works and pitfalls:** `laravelwebauthn.Middleware(maxAssertionBytes)` stops reading as soon as the request exceeds `maxAssertionBytes` and returns HTTP `413 Payload Too Large` with `Cache-Control: no-store`. If you use a cap smaller than 64 KiB and want that smaller cap to apply to form-encoded `POST` bodies before global middleware peeks them, see the `SpoofMethods` note in [Security](security.md).

## Standalone usage without Laravel for Go

**Goal:** Run passkey registration and authentication in any Go HTTP server or worker without importing `go.laravel.com`.

**Setup:** Import only the root module `github.com/bowerbird-si/laravel-go-webauthn`.

```go
package standalone

import (
	"time"

	"github.com/google/uuid"

	"github.com/bowerbird-si/laravel-go-webauthn"
)

func newStandaloneService() (*webauthn.Service, error) {
	cfg, err := webauthn.NewConfig(
		"example.com",
		"https://example.com",
		webauthn.WithRPName("Example"),
		webauthn.WithAllowedSubOrigin("https://login.example.com"),
		webauthn.WithChallengeTTL(120*time.Second),
		webauthn.WithMaxPendingChallenges(5_000),
	)
	if err != nil {
		return nil, err
	}
	return webauthn.NewService(cfg)
}

func startEnrollment(service *webauthn.Service, userID uuid.UUID) (webauthn.RegistrationStart, error) {
	return service.BeginRegistration(userID, "alice", "Alice", nil)
}
```

**How it works and pitfalls:** The root package builds on 32-bit (`GOARCH=386`) and 64-bit targets without pulling in `go.laravel.com`. For multi-process services, pass a shared atomic `webauthn.ChallengeStore` via `webauthn.WithStore(...)`.
