# Specification: `laravel-go-webauthn`

## Purpose

`laravel-go-webauthn` provides W3C WebAuthn / FIDO2 passkey registration and authentication for Laravel for Go 0.3 applications and framework-free Go services, backed by `github.com/go-webauthn/webauthn` (`v0.18.2`, BSD-3-Clause). It is the Go twin of `bowerbird-si/laravel-rust-webauthn` (`v0.1.0`).

Passkey registration validates the challenge, origin, RP ID SHA-256 hash, UP/UV flags, credential exclusion list, `type == "public-key"`, same-origin policy (`crossOrigin != true` and no non-null `topOrigin`), and attested COSE public key structure through `go-webauthn` (`attestation: none` by default, so hardware authenticator provenance is not asserted). Authentication verifies the COSE public key signature over `authData || SHA-256(clientDataJSON)` alongside challenge, origin, RP ID hash, UP/UV flags, same-origin policy, backup eligibility/state invariants, and monotonic non-zero signature counters (rejecting cloned/replayed counters). Stateful `Begin*`/`Finish*` methods enforce atomic single-use challenge consumption and expiry via `ChallengeStore`, whereas `Start*Stateless`/`Verify*Stateless` callers own challenge persistence, single-use removal, and expiry checks. The module exposes no unverified `clientDataJSON`-only verification helper.

## Scope for v0.1.0

1. **Framework-free core package (`github.com/bowerbird-si/laravel-go-webauthn`, package `webauthn`)**
   - **Validated relying-party configuration (`Config`, `NewConfig`, `ConfigOption`)**
     - Enforces canonical lowercase DNS hostname syntax for `rpID` (<= 253 chars, labels 1..=63 chars, `[a-z0-9-]`, no leading/trailing `-`, no IPv4/IPv6 literals, whitespace, or control characters).
     - Requires `https://` origins matching `rpID` or a strict subdomain with empty userinfo, empty or `/` path, and no query or fragment; ports are preserved as part of the origin.
     - Permits `http://localhost` (with optional port) only on the primary origin when `rpID == "localhost"` and `WithAllowInsecureLocalhost()` is explicitly passed.
     - Bounds challenge TTL (`30s..=900s`, default `300s`, rounding fractional seconds up for store expiry) and built-in store capacity (`1..=1_000_000`, default `10_000`).
     - Validates optional `WithRPName(name)` (non-empty after trim, no Unicode control characters; defaults to `rpID` when omitted).
   - **Atomic single-use challenge persistence (`ChallengeID`, `ChallengeStore`, `MemoryChallengeStore`)**
     - `ChallengeID`: opaque 32-byte OS-CSPRNG (`crypto/rand`) canonical 43-character unpadded base64url token, validated on `ParseChallengeID`, `UnmarshalJSON`, and `UnmarshalText` (rejecting non-canonical trailing bits and wrong lengths). `String()`, `GoString()`, `Format()`, and `LogValue()` always render `ChallengeID([REDACTED])`; `Value()` returns the canonical token for transport/persistence.
     - `ChallengeStore` interface: `InsertRegistration`, `InsertAuthentication`, `InsertDiscoverable`, and atomic single-use `TakeRegistration`, `TakeAuthentication`, `TakeDiscoverable` for `StoredRegistration`, `StoredAuthentication`, and `StoredDiscoverableAuthentication`.
     - `MemoryChallengeStore`: goroutine-safe in-process store enforcing a global entry cap across all ceremony types, sweeping expired entries (`expiresAt <= now`) before rejecting inserts (`ErrChallengeStoreFull`), refusing duplicate ID overwrites (`ErrChallengeStoreUnavailable`), rejecting already-expired inserts (`ErrChallengeExpired`), consuming entries atomically on any `Take*` (returning `(_, false, nil)` on cross-ceremony mismatch), and redacting secrets from `String()` / `GoString()` / `Format()` / `LogValue()`.
   - **Stateful and stateless passkey ceremonies (`Service`, `NewService`, `ServiceOption`)**
     - `NewService(cfg Config, opts ...ServiceOption)` validates `cfg` (rejecting zero-value `Config{}`), configures `go-webauthn` with `UserVerification: required`, `ResidentKey: preferred`, `Attestation: none`, `RPAllowCrossOrigin: false`, and `RPTopOriginVerificationMode: explicit` with empty `RPTopOrigins`.
     - `WithStore(store ChallengeStore)` and `WithClock(clock func() uint64)` configure storage and deterministic Unix-second clocks.
     - Stateful methods (`BeginRegistration` / `FinishRegistration`, `BeginAuthentication` / `FinishAuthentication`, `BeginDiscoverableAuthentication` / `FinishDiscoverableAuthentication`) atomically consume pending challenges on first read (even when expiry or verification fails), enforce exclusive expiration (`now >= expiresAt` returns `ErrChallengeExpired`), and perform full cryptographic verification.
     - Stateless methods (`StartRegistrationStateless` / `VerifyRegistrationStateless`, `StartAuthenticationStateless` / `VerifyAuthenticationStateless`, `StartDiscoverableStateless` / `IdentifyDiscoverable` / `VerifyDiscoverableStateless`) let applications serialize ceremony state (`RegistrationState`, `AuthenticationState`, `DiscoverableState`) to external storage.
     - `VerifiedAssertion` exposes `UserID`, `CredentialID()`, `Counter()`, `NeedsUpdate()`, `UserVerified()`, `BackupState()`, `BackupEligible()`, and `ApplyTo(*Passkey) (changed bool, matched bool)`.
     - `Passkey` wraps the stored credential with JSON marshaling/unmarshaling, `Clone()`, `CredID()`, `Counter()`, `UserVerified()`, `BackupEligible()`, and `BackupState()`.
     - Explicit sentinel errors (`ErrInvalidConfig`, `ErrInvalidInput`, `ErrInvalidChallengeID`, `ErrNoCredentials`, `ErrChallengeNotFound`, `ErrChallengeExpired`, `ErrCredentialNotFound`, `ErrVerificationFailed`, `ErrChallengeStoreFull`, `ErrChallengeStoreUnavailable`, `ErrInvalidClock`, `ErrRandomnessUnavailable`, `ErrCeremonyStartFailed`) with static generic messages matching `laravel-rust-webauthn`.
     - Builds cleanly on 32-bit `GOARCH=386` with no `go.laravel.com` imports.

2. **Laravel for Go 0.3 adapter (`github.com/bowerbird-si/laravel-go-webauthn/laravelwebauthn`)**
   - `Package` implementing `laravel.Package` via `New(configure ...func(*Config))` and `Register(app *laravel.Registrar) error`.
   - Reads `WEBAUTHN_*` environment variables (`WEBAUTHN_RP_ID`, `WEBAUTHN_RP_ORIGIN`, `WEBAUTHN_RP_NAME`, `WEBAUTHN_ALLOWED_SUB_ORIGINS`, `WEBAUTHN_ALLOW_INSECURE_LOCALHOST`, `WEBAUTHN_CHALLENGE_TTL`, `WEBAUTHN_MAX_PENDING_CHALLENGES`, `WEBAUTHN_MAX_BODY_BYTES`, `WEBAUTHN_WEB_PATHS`) and applies code callbacks in order.
   - Validates injected `Config.Service` instances (rejecting zero-value services) and refuses `AllowInsecureLocalhost` when `APP_ENV=production` (whether from config or an injected service).
   - Exposes `From(ctx) *webauthn.Service` and `ConfigFrom(ctx) Config`.
   - Bounded HTTP helpers mirroring `laravel-rust-webauthn`:
     - `DefaultMaxBodyBytes = 64 * 1024` (65,536 bytes inclusive).
     - `Middleware(maxBodyBytes ...int64) web.Middleware` and `MiddlewareForPaths(patterns []string, maxBodyBytes ...int64) web.Middleware` (auto-prepended to `Web` middleware when `Config.WebPaths` is set): bound WebAuthn request bodies incrementally before Laravel's `ValidateCSRFToken` and router `ParseInput` run, reject HTTP trailers (`400`), transport read errors (`400`), and oversized bodies (`413`), detach `r.Body` for strict decoding in `ReadJSON` / `ReadRequestJSON`, and unconditionally set `Cache-Control: no-store`.
     - `ObserveTrailers(next http.Handler) http.Handler`: pre-allocates `r.Trailer` before Laravel's request shallow copy so undeclared HTTP/1.1 chunked trailers remain observable and are rejected.
     - `ReadJSON[T any](r *web.Request, maxBodyBytes int64) (T, *web.Response)`, `ReadRequestJSON[T any](r *web.Request) (T, *web.Response)`, and `ReadJSONInto(r *web.Request, maxBodyBytes int64, dst any) *web.Response`: decode bounded JSON strictly, rejecting oversized bodies (`413`), HTTP trailers (`400`), transport read errors (`400`), and malformed or trailing JSON tokens (`400`).
     - `ChallengeJSONResponse(value any) *web.Response`: returns `200 OK`, `Content-Type: application/json`, `Cache-Control: no-store` (or generic `500` on marshal failure).
     - `ErrorResponse(err error) *web.Response`: maps `webauthn.Err*` sentinels to non-cacheable generic JSON problem responses (`400`, `401`, `429`, `500`) with identical bodies to `laravel-rust-webauthn`.

## Explicit Non-Goals for v0.1.0

- Database schema or user-account persistence for stored `Passkey` records (applications own account storage and atomic counter updates).
- Session cookie management, CSRF middleware, or rate limiting (provided by the host Laravel for Go application).
- Enterprise/MDS attestation CA trust-chain enforcement beyond `go-webauthn`'s passkey ceremony defaults.
- Any unverified `clientDataJSON`-only decode or verification helper.
