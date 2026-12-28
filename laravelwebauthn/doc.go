// Package laravelwebauthn integrates [github.com/bowerbird-si/laravel-go-webauthn]
// with Laravel for Go (go.laravel.com v0.7.0): a [laravel.Package] that registers
// a validated [*webauthn.Service] from environment variables or code callbacks,
// plus bounded JSON decoding and non-cacheable JSON response helpers.
//
// Install it in laravel.Options.Packages with [New]. Bind challenge IDs to the
// initiating browser session and apply the application's CSRF, enrollment
// authorization, and rate limiting policies on WebAuthn endpoints.
//
// Community package, not affiliated with Laravel.
package laravelwebauthn
