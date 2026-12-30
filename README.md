# laravel-go-webauthn

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-go-webauthn/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-go-webauthn/actions/workflows/ci.yml) [![status: alpha](https://img.shields.io/badge/status-alpha-orange?style=flat)](#status-and-licence) [![Go reference](https://img.shields.io/badge/pkg.go.dev-reference-blue?style=flat&logo=go)](https://pkg.go.dev/github.com/bowerbird-si/laravel-go-webauthn) [![docs](https://img.shields.io/badge/docs-guide-blue?style=flat&logo=readthedocs)](https://oss.bowerbird.si/go-webauthn/) [![Go 1.27](https://img.shields.io/badge/Go-1.27-blue?style=flat&logo=go)](#compatibility) [![Licence: MIT AND BSD-3-Clause](https://img.shields.io/badge/licence-MIT%20AND%20BSD--3--Clause-blue?style=flat)](#status-and-licence) [![Discord](https://img.shields.io/badge/community-Discord-5865F2?style=flat&logo=discord)](https://bowerbird.si/community)
<!-- /kit:badges -->

W3C WebAuthn and FIDO2 passkey registration and authentication backed by [`github.com/go-webauthn/webauthn`](https://github.com/go-webauthn/webauthn) for Laravel for Go and standalone Go services.

Passkey registration validates the challenge, origin, relying-party ID SHA-256 hash, UP and UV flags, credential exclusion list, credential type (`"public-key"`), same-origin policy (`crossOrigin` and `topOrigin`), and attested COSE public key structure (`attestation: none` by default, so hardware authenticator provenance is not asserted). Authentication verifies the COSE public key signature over `authData || SHA-256(clientDataJSON)` alongside challenge, origin, RP ID hash, UP/UV flags, same-origin policy, backup eligibility/state invariants, and fail-closed monotonic signature counters. Stateful `Begin*`/`Finish*` methods atomically consume single-use challenges via `ChallengeStore`, whereas `Start*Stateless`/`Verify*Stateless` callers own persistence, single-use removal, and expiry. There is no unverified `clientDataJSON`-only fallback.

## Quick start

```sh
go get github.com/bowerbird-si/laravel-go-webauthn
```

```go
package webauthn_test

import (
	"fmt"
	"log"

	"github.com/google/uuid"

	"github.com/bowerbird-si/laravel-go-webauthn"
)

// The quick start: the README shows this example, and CI runs it.
func Example() {
	cfg, err := webauthn.NewConfig(
		"example.com",
		"https://example.com",
		webauthn.WithRPName("Example"),
	)
	if err != nil {
		log.Fatal(err)
	}

	service, err := webauthn.NewService(cfg)
	if err != nil {
		log.Fatal(err)
	}

	start, err := service.BeginRegistration(uuid.New(), "alice", "Alice", nil)
	if err != nil {
		log.Fatal(err)
	}

	// Bind start.ChallengeID to the authenticated browser session and return
	// start.Options to navigator.credentials.create().
	fmt.Println(start.Options.Response.RelyingParty.ID, len(start.ChallengeID.Value()))
	// Output: example.com 43
}
```

The same code is in [`example_test.go`](example_test.go); CI compiles and runs it. For Laravel for Go v0.7.0 route registration, bounded request middleware (`laravelwebauthn.Middleware`), and `WEBAUTHN_*` environment configuration, see [`laravelwebauthn/example_test.go`](laravelwebauthn/example_test.go) and [Getting started](https://oss.bowerbird.si/go-webauthn/docs/getting-started/).

> **Production note:** Before deploying, authenticate registration endpoints, bind `challenge_id` to the initiating browser session, use a shared atomic `ChallengeStore` across multiple processes, and persist passkeys and updated counters in a database transaction; see [Security](https://oss.bowerbird.si/go-webauthn/docs/security/).

## Differences from the Rust package

This module mirrors the security contract, shared start JSON envelope (`challenge_id`, `options`, `expires_at`), error strings, and HTTP status/problem JSON mappings of [`bowerbird-si/laravel-rust-webauthn`](https://github.com/bowerbird-si/laravel-rust-webauthn) while using idiomatic Go patterns:

- Backed by `github.com/go-webauthn/webauthn` v0.18.2 (BSD-3-Clause) instead of `webauthn-rs` 0.6 (MPL-2.0), with fail-closed key-specific COSE validation on registration, monotonic counter enforcement, and server-side `excludeCredentials` checks in `Service`.
- Follows W3C WebAuthn Level 3 by rejecting `BackupEligible` flag changes during authentication (whereas `webauthn-rs` allows `false -> true`), and persists engine-specific `Passkey` and stateless state JSON schemas (not JSON-interchangeable with Rust).
- Split into a framework-free root package (`webauthn`, `GOARCH=386`-compatible) and a Laravel for Go v0.7.0 subpackage (`laravelwebauthn`) instead of a Cargo feature flag.
- Uses `Config.WebPaths` / `MiddlewareForPaths` (prepended ahead of `ValidateCSRFToken` on Web routes), `Middleware` (API routes), and `ObserveTrailers` (for undeclared HTTP/1.1 trailers), reads `WEBAUTHN_*` environment variables, and refuses `AllowInsecureLocalhost` in `APP_ENV=production`.
- Accepts raw browser credential JSON (`[]byte` / `json.RawMessage`), exposes Go sentinel errors (`webauthn.Err*`), and returns `(changed, matched)` from `VerifiedAssertion.ApplyTo`.

See [Differences from the Rust package](https://oss.bowerbird.si/go-webauthn/docs/differences-from-rust/) for the full comparison table.

## Documentation

- [Getting started](https://oss.bowerbird.si/go-webauthn/docs/getting-started/) — installation, environment variables, relying-party setup, and Laravel for Go v0.7.0 routes
- [Cookbook](https://oss.bowerbird.si/go-webauthn/docs/cookbook/) — known-user login, discoverable passkeys, stateless ceremonies, custom body caps, and standalone usage
- [Differences from the Rust package](https://oss.bowerbird.si/go-webauthn/docs/differences-from-rust/) — full API and behaviour comparison with `laravel-rust-webauthn`
- [Security](https://oss.bowerbird.si/go-webauthn/docs/security/) — trust boundaries, session binding, counter updates, and multi-process stores
- [Threat model](design/threat-model.md) — assets, controls, and fuzzing targets
- [Troubleshooting](https://oss.bowerbird.si/go-webauthn/docs/troubleshooting/) — configuration, replay, expiry, and HTTP status fixes

## Compatibility

<!-- kit:compatibility -->
| Module | Framework | Lowest supported | Latest tested | Go |
| --- | --- | --- | --- | --- |
| `github.com/bowerbird-si/laravel-go-webauthn` | `go.laravel.com` v0.7.0 | v0.7.0 | v0.7.0 | 1.27 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
39 tests · 4 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-rust-webauthn`](https://github.com/bowerbird-si/laravel-rust-webauthn): the Rust version of this package.
<!-- /kit:related -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new
features. Contributions written with AI coding agents are welcome too; please say what you checked. Run
`scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](CONTRIBUTING.md). If you aren't
sure, open an issue first.

## Credits

Built for Laravel for Go on top of [`github.com/go-webauthn/webauthn`](https://github.com/go-webauthn/webauthn) (BSD-3-Clause; see [NOTICE](NOTICE)). Go twin of [`bowerbird-si/laravel-rust-webauthn`](https://github.com/bowerbird-si/laravel-rust-webauthn).

## Status and licence

Maintenance status: active.

<!-- kit:licence -->
Licence: `MIT AND BSD-3-Clause`. See the [MIT licence](LICENSE). See [NOTICE](NOTICE) and [LICENSES/](LICENSES/) for third-party licences.
<!-- /kit:licence -->

Community package, not affiliated with Laravel.
