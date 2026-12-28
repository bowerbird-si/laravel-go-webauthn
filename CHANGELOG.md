# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.3.0] - 2026-12-28

Requires `go.laravel.com` v0.7.0 (was v0.4.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.7.0 (was v0.4.0).

### Migration from 0.2

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-webauthn v0.2.0
    go.laravel.com v0.4.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.7.0 github.com/bowerbird-si/laravel-go-webauthn@v0.3.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-webauthn v0.3.0
    go.laravel.com v0.7.0
)
```

No package API changes are needed.

## [0.2.0] - 2026-12-17

Requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Migration from 0.1

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-webauthn v0.1.0
    go.laravel.com v0.3.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.4.0 github.com/bowerbird-si/laravel-go-webauthn@v0.2.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-webauthn v0.2.0
    go.laravel.com v0.4.0
)
```

No package API changes are needed.

## [0.1.0] - 2026-12-14

### Added

- Framework-free `webauthn` core package (`github.com/bowerbird-si/laravel-go-webauthn`, `GOARCH=386`-compatible) backed by `github.com/go-webauthn/webauthn` v0.18.2 (BSD-3-Clause) with passkey registration (`attestation: none` by default, key-specific COSE public key validation, server-side `excludeCredentials` enforcement) and COSE assertion verification (targeted and discoverable flows, fail-closed monotonic signature counter enforcement, backup flag checks, `type == "public-key"`, and strict same-origin `crossOrigin` / `topOrigin` enforcement).
- Validated relying-party `Config` (`NewConfig` and `ConfigOption`s) enforcing canonical lowercase DNS hostnames (rejecting IP literals), `https://` origins (with explicit `WithAllowInsecureLocalhost()` opt-in for `http://localhost`), bounded challenge TTL (`30s..=900s`), and store capacity (`1..=1_000_000`).
- `ChallengeID` (32-byte `crypto/rand` canonical 43-character unpadded base64url token with redacted `fmt` and `log/slog` output across `ChallengeID`, `RegistrationStart`, `AuthenticationStart`, `Stored*`, and `*State`), `ChallengeStore` interface, and goroutine-safe bounded `MemoryChallengeStore` enforcing atomic single-use consumption and exclusive expiry.
- Laravel for Go 0.3 adapter (`github.com/bowerbird-si/laravel-go-webauthn/laravelwebauthn`) with `Package` (`WEBAUTHN_*` environment variables, production refusal of `AllowInsecureLocalhost` including prebuilt `Config.Service`), `Middleware` and `Config.WebPaths` / `MiddlewareForPaths` (bounding bodies before `ValidateCSRFToken` and `ParseInput`, enforcing `Cache-Control: no-store` unconditionally), `ObserveTrailers` for undeclared HTTP/1.1 trailers, `ReadJSON` / `ReadRequestJSON`, `ChallengeJSONResponse`, and `ErrorResponse`.
- Threat model (`design/threat-model.md`), design specification (`design/SPEC.md`), four native Go fuzz targets (`FuzzFinishRegistration`, `FuzzFinishAuthentication`, `FuzzChallengeStoreAndConfig`, `FuzzReadJSON`), unit/golden/concurrency/TCP integration tests, and full documentation including differences from `laravel-rust-webauthn`.
