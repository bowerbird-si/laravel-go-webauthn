# Differences from the Rust package

Summary of deliberate API and implementation differences between `laravel-go-webauthn` and its Rust twin `laravel-rust-webauthn`.

`laravel-go-webauthn` mirrors the security contract, ceremony guarantees, error semantics, JSON start shapes (`challenge_id`, `options`, `expires_at`), and HTTP problem responses of [`bowerbird-si/laravel-rust-webauthn`](https://github.com/bowerbird-si/laravel-rust-webauthn) v0.1.0 while adopting idiomatic Go and Laravel for Go 0.3 patterns.

| Area | Rust (`laravel-rust-webauthn`) | Go (`laravel-go-webauthn`) | Reason |
| --- | --- | --- | --- |
| WebAuthn engine | `webauthn-rs` 0.6 (MPL-2.0) | `github.com/go-webauthn/webauthn` v0.18.2 (BSD-3-Clause) | Idiomatic Go WebAuthn implementation with permissive BSD-3-Clause licence. Because `go-webauthn` defaults to permissive counter handling (`CloneWarning`) and omits server-side `excludeCredentials` enforcement, `Service` enforces both fail-closed. |
| Framework separation | Single crate with optional default Cargo feature `laravel` | Framework-free root package `webauthn` plus subpackage `laravelwebauthn` | Keeps core free of `go.laravel.com` imports and compatible with `GOARCH=386` builds. |
| Configuration API | `WebAuthnConfig::builder(rp_id, url).with_*().build()` | `webauthn.NewConfig(rpID, rpOrigin, opts...)` with `ConfigOption` functions and getters | Idiomatic Go functional options; `Config` keeps fields unexported and `NewService` rejects zero-value `Config{}`. |
| Ceremony response input | Typed structs (`&RegisterPublicKeyCredential`, `&PublicKeyCredential`) | Raw JSON `[]byte` (compatible with `json.RawMessage`) | Lets HTTP handlers pass raw browser payloads or nested `json.RawMessage` directly without double-parsing and keeps fuzzing direct. |
| Laravel HTTP body cap | `laravel::WebAuthnJson<T, MAX>` Axum extractor; callers remove global `SpoofMethods` | `laravelwebauthn.Middleware(max ...int64)` + `ReadRequestJSON` / `ReadJSON` | Laravel for Go's router runs `r.ParseInput()` before handlers; `Middleware` runs ahead of `ParseInput`, bounds reads incrementally, detaches `r.Body`, and guarantees `Cache-Control: no-store`. `go.laravel.com/middleware.SpoofMethods` already caps its peek at 64 KiB. |
| Laravel environment config | Code-only `register_webauthn_service` | `laravelwebauthn.New(...)` reads `WEBAUTHN_*` env vars, applies callbacks, and refuses `AllowInsecureLocalhost` in `APP_ENV=production` | Matches Laravel for Go `laravel.Package` conventions (`laravel-go-clamav`, `laravel-go-turnstile`). |
| Errors | `WebAuthnError` enum (`#[non_exhaustive]`) | Exported sentinel errors `webauthn.Err*` matched with `errors.Is` | Standard Go error handling; exact error message strings and HTTP status mappings match Rust. |
| Credential update result | `assertion.apply_to(&mut passkey) -> Option<bool>` | `assertion.ApplyTo(&passkey) -> (changed bool, matched bool)` | Idiomatic Go comma-ok return instead of `Option<bool>`. |
| Secret redaction | `ChallengeId` implements `Debug` -> `ChallengeId([REDACTED])`; `.as_str()` exposes token | `ChallengeID` implements `String`, `GoString`, `Format`, `LogValue` -> `ChallengeID([REDACTED])`; `.Value()` exposes token | Protects `%s`, `%v`, `%+v`, `%#v`, and `log/slog` from leaking tokens. |
| Fuzzing | Separate `fuzz/` libFuzzer crate with 18 seed files | Native Go `testing.F` fuzz targets (`FuzzFinishRegistration`, `FuzzFinishAuthentication`, `FuzzChallengeStoreAndConfig`, `FuzzReadJSON`) | Native Go toolchain fuzzing runs directly with `go test -fuzz`. |
