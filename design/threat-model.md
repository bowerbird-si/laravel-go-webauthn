# Threat Model

`laravel-go-webauthn` is a security-sensitive module (`security_sensitive = true`) sitting on the authentication boundary between untrusted browser WebAuthn payloads and application login / passkey enrollment state.

## Assets

- Integrity and authenticity of passkey registrations (`RegisteredPasskey`) and authentication assertions (`VerifiedAssertion`).
- Confidentiality and single-use integrity of pending ceremony challenges (`ChallengeID`, `StoredRegistration`, `StoredAuthentication`, `StoredDiscoverableAuthentication`).
- Availability of challenge storage and HTTP WebAuthn endpoints under untrusted traffic.

## Threats and Implemented Controls

1. **Forged credentials, unverified assertions, sign-count rollback, or cross-origin iframe abuse (`crossOrigin` / `topOrigin`)**
   - *Control:* The module exposes no unverified `clientDataJSON`-only verification helper. `Service` (`service.go`) delegates registration and assertion validation to `github.com/go-webauthn/webauthn` (`v0.18.2`): registration validates challenge binding, origin, RP ID SHA-256 hash, authenticator flags (UP and UV required), credential ID agreement (`id == rawId == attestedCredentialData.credentialId`), and attested COSE public key structure (`attestation: none` by default, so empty attestation statements are accepted and hardware authenticator provenance is not asserted); authentication cryptographically verifies the COSE public key signature over `authData || SHA-256(clientDataJSON)` alongside challenge, origin, RP ID hash, UP/UV flags, and backup eligibility/state invariants.
   - *Control:* Unlike `go-webauthn`'s default permissive counter handling (which only sets `CloneWarning`), `VerifyAuthenticationStateless` and `VerifyDiscoverableStateless` fail closed with `ErrVerificationFailed` whenever `CloneWarning` is set or a non-zero counter fails to strictly increase (`(oldCount != 0 || newCount != 0) && newCount <= oldCount`).
   - *Control:* `VerifyRegistrationStateless` checks newly attested credential IDs against the `excludeCredentials` list recorded in `RegistrationState` and rejects matches with `ErrVerificationFailed`.
   - *Control:* Both registration and authentication (targeted and discoverable) enforce outer `type == "public-key"` and run `checkSameOriginClientData` directly on raw `clientDataJSON` bytes: parsing strictly with duplicate-key detection for `crossOrigin` and `topOrigin`, rejecting `crossOrigin == true`, non-boolean `crossOrigin`, and any non-null `topOrigin` value (including empty string `""`).
   - *Control:* `VerifyAuthenticationStateless` rejects assertions whose `userHandle` disagrees with the supplied `userID` when both are present. `VerifyDiscoverableStateless` requires a 16-byte `userHandle` UUID and requires caller lookup to match `(userID, credentialID)` before cryptographic verification.

2. **Challenge replay, guessing, cross-ceremony confusion, or expiration bypass**
   - *Control:* `generateChallengeID` (`store.go`) draws 32 random bytes from `crypto/rand` and encodes them as canonical 43-character unpadded base64url. `ParseChallengeID` enforces exact length, strict decoding (rejecting non-zero trailing padding bits), and canonical round-trip equality on string parsing, `UnmarshalJSON`, and `UnmarshalText`.
   - *Control:* Stateful `FinishRegistration`, `FinishAuthentication`, and `FinishDiscoverableAuthentication` call `ChallengeStore.Take*` first so the pending record is atomically removed on the first attempt regardless of whether expiry or cryptographic verification succeeds; callers using `*_Stateless` methods must enforce single-use removal and expiration in their own storage layer. `MemoryChallengeStore` separates ceremony variants (`registration`, `authentication`, `discoverable`), removes the key on any `Take*` (returning `false` on ceremony-type mismatch), and rejects duplicate ID overwrites.
   - *Control:* `requireFresh` enforces exclusive expiration (`now >= expiresAt` returns `ErrChallengeExpired`), and `MemoryChallengeStore` rejects already-expired inserts (`expiresAt <= now`).

3. **Insecure origin or relying-party misconfiguration**
   - *Control:* `NewConfig` (`config.go`) and `Service` construction require canonical lowercase DNS hostnames (`<= 253` bytes, labels `1..=63` bytes, no leading/trailing `-`, no IPv4/IPv6 literals), require `https://` origins matching `rpID` or a strict subdomain with empty userinfo, empty or `/` path, and no query or fragment, permit `http://localhost` (optional port) only on the primary origin when `rpID == "localhost"` and `WithAllowInsecureLocalhost()` is explicitly set, require `https://` on all `WithAllowedSubOrigin` entries, and bound challenge TTL (`30s..=900s`) and store capacity (`1..=1_000_000`).
   - *Control:* `laravelwebauthn.Package.Register` refuses `AllowInsecureLocalhost` whenever `APP_ENV=production`.

4. **Memory exhaustion on challenge storage or HTTP JSON bodies**
   - *Control:* `MemoryChallengeStore` enforces a hard `maxEntries` cap shared across all ceremony types, sweeping expired entries when at capacity and returning `ErrChallengeStoreFull` if still full.
   - *Control:* `laravelwebauthn.Middleware`, `laravelwebauthn.ReadJSON`, `laravelwebauthn.ReadRequestJSON`, and `laravelwebauthn.ReadJSONInto` (`laravelwebauthn/http.go`) read request bodies incrementally up to `maxBodyBytes` (default `DefaultMaxBodyBytes` = 64 KiB inclusive) before Laravel's router input parser runs, rejecting oversized payloads (`413`), HTTP trailers (`400`), stream read errors (`400`), and malformed or trailing JSON tokens (`400`).

5. **Secret leakage via logs, HTTP caching, or error messages**
   - *Control:* `ChallengeID` implements `String`, `GoString`, `Format`, and `LogValue` to always render `ChallengeID([REDACTED])`. `MemoryChallengeStore` and `Service` format methods emit only entry counts/capacity and TTL seconds. Sentinel errors carry static generic strings with no ceremony data.
   - *Control:* `laravelwebauthn.ChallengeJSONResponse` and `laravelwebauthn.ErrorResponse` set `Cache-Control: no-store` and `Content-Type: application/json`, mapping errors to generic JSON problem responses (`400`, `401`, `429`, `500`) with no internal cryptographic details.

6. **Memory safety and panic freedom**
   - *Control:* Production code uses no `unsafe` package, validates nil receivers and zero-value structs/states before dereferencing, and guards against unsigned timestamp overflow (`math.MaxUint64`).

## Fuzzing Coverage

Native Go fuzz targets in `fuzz_test.go` exercise untrusted inputs with committed synthetic corpus seeds:

- `FuzzFinishRegistration`: parses arbitrary bytes as a registration credential JSON payload and asserts parity between `FinishRegistration` and `VerifyRegistrationStateless`, no panics, and immediate single-use consumption (`ErrChallengeNotFound` on replay).
- `FuzzFinishAuthentication`: parses arbitrary bytes as an assertion credential JSON payload and exercises `FinishAuthentication`, `IdentifyDiscoverable`, `FinishDiscoverableAuthentication`, and single-use consumption on both targeted and discoverable flows.
- `FuzzChallengeStoreAndConfig`: drives `MemoryChallengeStore` expiry, capacity, sweep, duplicate-key, and single-use invariants with arbitrary timestamps alongside `ParseChallengeID` and `NewConfig`.
- `FuzzReadJSON` (in `laravelwebauthn/fuzz_test.go`): exercises bounded JSON decoding, oversized body rejection, trailer rejection, and malformed payloads.

## Application Responsibilities and Explicit Limitations

- **Bind `ChallengeID` to the browser session:** Do not treat `ChallengeID` as a bearer token independent of the user's session; store it in the authenticated enrollment session (for registration) or pre-login browser session (for authentication) and enforce CSRF protection and rate limiting on WebAuthn routes.
- **Persist credential updates atomically:** After `FinishAuthentication` / `FinishDiscoverableAuthentication`, call `assertion.ApplyTo(&passkey)` and persist the updated `Passkey` (and enforce monotonic non-zero signature counters in a database transaction) before issuing a login session to prevent concurrent-assertion counter races and detect cloned authenticators.
- **Shared atomic store for multi-process deployments:** `MemoryChallengeStore` is in-process only. Multi-process or horizontally scaled deployments must implement `ChallengeStore` on a shared atomic backend (such as Redis `GETDEL` or a SQL `DELETE ... RETURNING` transaction) or use the stateless methods with encrypted server-side session storage.
- **Global `SpoofMethods` middleware in Laravel for Go:** `go.laravel.com/middleware.SpoofMethods` peeks up to 64 KiB of form-encoded `POST` bodies before route handlers run. If you configure a smaller WebAuthn body limit and want that smaller cap to govern form-typed requests too, remove `SpoofMethods` from global middleware or restrict content types upstream.
- **Host clock accuracy:** Challenge expiration uses `time.Now().UTC().Unix()` by default; keep host clocks NTP-synchronized across instances.
