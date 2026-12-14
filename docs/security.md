# Security

Trust boundaries, cryptographic verification guarantees, and application responsibilities for `laravel-go-webauthn`.

`laravel-go-webauthn` is a security-sensitive package (`security_sensitive = true`). Review the threat model in [design/threat-model.md](../design/threat-model.md) before deploying to production.

## Cryptographic and ceremony guarantees

- **Separate registration and assertion guarantees (via `github.com/go-webauthn/webauthn` v0.18.2):** Passkey registration validates the challenge, origin, RP ID SHA-256 hash, UP and UV flags (`userVerification: required`), credential ID agreement, excluded credential IDs, and attested COSE public key structure. Because registration requests `attestation: none` by default, empty attestation statements are accepted and hardware authenticator provenance is not asserted. Authentication verifies the COSE public key signature over `authData || SHA-256(clientDataJSON)` together with challenge, origin, RP ID hash, UP/UV flags, backup eligibility/state invariants, and monotonic non-zero signature counters. There is no unverified `clientDataJSON`-only fallback.
- **Fail-closed counter monotonicity and exclusion checks:** `Service` rejects assertions whenever `CloneWarning` is set or a non-zero signature counter fails to strictly increase (`(oldCount != 0 || newCount != 0) && newCount <= oldCount`), and rejects registrations whose attested credential ID appears in `excludeCredentials`.
- **Defense-in-depth same-origin and user-handle checks:** Both registration and authentication enforce outer `type == "public-key"` and inspect raw `clientDataJSON` bytes to reject `crossOrigin == true`, non-boolean `crossOrigin`, any non-null `topOrigin` value (including empty string `""`), and duplicate `crossOrigin` or `topOrigin` keys. Targeted authentication rejects mismatched `userHandle` values when `userID` is supplied; discoverable authentication requires a 16-byte UUID `userHandle` and a lookup matching `(userID, credentialID)`.
- **Atomic single-use challenges (stateful API):** `ChallengeID` uses 32 OS-CSPRNG bytes (`crypto/rand`) with canonical 43-character unpadded base64url validation and redacted formatting (`ChallengeID([REDACTED])`). Stateful `Finish*` methods atomically remove pending challenges before checking expiry or verifying credentials, preventing replay after either success or failure; callers using `Start*Stateless` / `Verify*Stateless` must enforce single-use removal and expiration in their own storage layer.
- **Strict origin and TTL validation:** `NewConfig` requires canonical lowercase DNS hostnames (rejecting IP literals) and `https://` origins (permitting `http://localhost` only via `WithAllowInsecureLocalhost()`, which `laravelwebauthn` refuses in `APP_ENV=production`), bounds challenge TTL to `30s..=900s`, and caps `MemoryChallengeStore` entries to prevent unbounded memory growth.
- **Bounded, non-cacheable Laravel helpers:** `laravelwebauthn.Middleware` and `ReadJSON` / `ReadRequestJSON` stream request bodies incrementally up to an inclusive cap (default 64 KiB) before Laravel's automatic input parser runs, reject HTTP trailers, read errors, and trailing JSON tokens, and emit `Cache-Control: no-store` with generic error messages.

## Application responsibilities

1. **Bind `ChallengeID` to the initiating browser session:** Store `challenge_id` in the authenticated enrollment session (registration) or pre-login browser session (authentication) rather than accepting an unbound challenge ID from an untrusted client alone. Enforce CSRF protection and rate limiting on WebAuthn endpoints.
2. **Persist updated passkeys and enforce monotonic counters in a transaction:** After `FinishAuthentication` or `FinishDiscoverableAuthentication`, call `assertion.ApplyTo(&passkey)` and commit the updated credential in a database transaction that checks any non-zero signature counter increased strictly monotonically before issuing a login session.
3. **Use a shared atomic `ChallengeStore` across multiple processes:** `MemoryChallengeStore` is in-process only. Multi-instance deployments must implement `webauthn.ChallengeStore` on a shared atomic backend (such as Redis `GETDEL` or a SQL `DELETE ... RETURNING` transaction) or use the stateless methods with encrypted server-side sessions.
4. **Global `SpoofMethods` middleware with sub-64 KiB limits:** Laravel for Go's global `middleware.SpoofMethods` peeks up to 64 KiB of form-encoded `POST` bodies before routing. At the default 64 KiB WebAuthn limit this matches `DefaultMaxBodyBytes`; if you configure a smaller WebAuthn body limit and want that smaller cap to cover form-typed `POST` bodies before routing, remove `SpoofMethods` from global middleware or restrict content types upstream.
5. **Keep host clocks NTP-synchronized:** Challenge expiration uses `time.Now().UTC().Unix()` by default.

## Vulnerability reporting

See [SECURITY.md](../SECURITY.md) for responsible disclosure instructions.
