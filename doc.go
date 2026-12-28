// Package webauthn provides W3C WebAuthn and FIDO2 passkey registration and
// authentication backed by github.com/go-webauthn/webauthn.
//
// Passkey registration validates the challenge, origin, relying-party ID SHA-256
// hash, user-presence and user-verification flags, credential exclusion list,
// credential type, same-origin policy (crossOrigin and topOrigin), and attested
// COSE public key structure (attestation: none by default, so hardware
// authenticator provenance is not asserted). Authentication verifies the COSE
// public key signature over authData || SHA-256(clientDataJSON) alongside
// challenge, origin, RP ID hash, UP/UV flags, same-origin policy, backup
// eligibility/state invariants, and monotonic non-zero signature counters.
//
// Use a distinct random account [github.com/google/uuid.UUID] as the WebAuthn
// user handle. Bind registration to an authenticated enrollment session and
// save the resulting [Passkey] under that account. Bind each [ChallengeID] to
// the initiating browser session, and establish a login session only after
// verification and atomic persistence of credential updates.
//
// This root package is framework-free and has no dependency on go.laravel.com.
// For Laravel for Go v0.7.0 integration, see subpackage laravelwebauthn.
//
// Community package, not affiliated with Laravel.
package webauthn
