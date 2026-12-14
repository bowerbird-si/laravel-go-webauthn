# Threat Model

`laravel-go-webauthn` is a security-sensitive module (`security_sensitive = true`) sitting on the authentication boundary between untrusted browser WebAuthn payloads and application login / passkey enrollment state.

## Assets

- Integrity and authenticity of passkey registrations (`RegisteredPasskey`) and authentication assertions (`VerifiedAssertion`).
- Confidentiality and single-use integrity of pending ceremony challenges (`ChallengeID`, `StoredRegistration`, `StoredAuthentication`, `StoredDiscoverableAuthentication`).
- Availability of challenge storage and HTTP WebAuthn endpoints under untrusted traffic.

## Threats and Implemented Controls

1. **Forged credentials, unverified assertions, sign-count rollback, or cross-origin iframe abuse (`crossOrigin` / `topOrigin`)**
   - *Control:* The module exposes no unverified `clientDataJSON`-only verification helper. `Service` (`service.go`) delegates registration and assertion validation to `github.com/go-webauthn/webauthn` (`v0.18.2`): registration validates challenge binding, origin, RP ID SHA-256 hash, authenticator flags (UP and UV required), credential ID agreement (`id == rawId == attestedCredentialData.credentialId`), and key-specific COSE public key parameters via `webauthncose.ParsePublicKey` (`attestation: none` by default, so empty attestation statements are accepted and hardware authenticator provenance is not asserted); authentication cryptographically verifies the COSE public key signature over `authData || SHA-256(clientDataJSON)` alongside challenge, origin, RP ID hash, UP/UV flags, and backup eligibility/state invariants.
   - *Control:* Unlike `go-webauthn`'s default permissive counter handling (which only sets `CloneWarning`), `VerifyAuthenticationStateless` and `VerifyDiscoverableStateless` fail closed with `ErrVerificationFailed` whenever `CloneWarning` is set or a non-zero counter fails to strictly increase (`(oldCount != 0 || newCount != 0) && newCount <= oldCount`).
   - *Control:* `VerifyRegistrationStateless` checks newly attested credential IDs against the `excludeCredentials` list recorded in `RegistrationState` and rejects matches with `ErrVerificationFailed`. `Start*Stateless` methods detach returned browser options from trusted server state so mutating returned slices cannot alter verification policy.
   - *Control:* Both registration and authentication (targeted and discoverable) enforce outer `type == "public-key"` and run `checkSameOriginClientData` directly on raw `clientDataJSON` bytes: parsing strictly with duplicate-key detection for `crossOrigin` and `topOrigin`, rejecting `crossOrigin: true`, `crossOrigin: null`, non-boolean `crossOrigin`, and any non-null `topOrigin` value (including empty string `""`).
   - *Control:* `VerifyAuthenticationStateless` rejects assertions whose `userHandle` disagrees with the supplied `userID` or is explicitly set to an empty string `""` (while accepting omitted or `null` `userHandle`). `VerifyDiscoverableStateless` requires a 16-byte `userHandle` UUID and requires caller lookup to match `(userID, credentialID)` before cryptographic verification.

2. **Challenge replay, guessing, cross-ceremony confusion, or expiration bypass**
   - *Control:* `generateChallengeID` (`store.go`) draws 32 random bytes from `crypto/rand` and encodes them as canonical 43-character unpadded base64url. `ParseChallengeID` enforces exact length, strict decoding (rejecting non-zero trailing padding bits), and canonical round-trip equality on string parsing, `UnmarshalJSON`, and `UnmarshalText`.
   - *Control:* Stateful `FinishRegistration`, `FinishAuthentication`, and `FinishDiscoverableAuthentication` call `ChallengeStore.Take*` first so the pending record is atomically removed on the first attempt regardless of whether expiry or cryptographic verification succeeds; callers using `Start*Stateless` / `Verify*Stateless` methods must enforce single-use removal and expiration in their own storage layer. `MemoryChallengeStore` separates ceremony variants (`registration`, `authentication`, `discoverable`), removes the key on any `Take*` (returning `false` on ceremony-type mismatch), and rejects duplicate ID overwrites.
   - *Control:* `requireFresh` enforces exclusive expiration (`now >= expiresAt` returns `ErrChallengeExpired`), and `MemoryChallengeStore` rejects already-expired inserts (`expiresAt <= now`).

3. **Insecure origin or relying-party misconfiguration**
   - *Control:* `NewConfig` (`config.go`) and `Service` construction require canonical lowercase DNS hostnames (`<= 253` bytes, labels `1..=63` bytes, no leading/trailing `-`, no IPv4/IPv6 literals), require `https://` origins matching `rpID` or a strict subdomain with empty userinfo, empty or `/` path, and no query or fragment, permit `http://localhost` (optional port) only on the primary origin when `rpID == "localhost"` and `WithAllowInsecureLocalhost()` is explicitly set, require `https://` on all `WithAllowedSubOrigin` entries, and bound challenge TTL (`30s..=900s`) and store capacity (`1..=1_000_000`).
   - *Control:* `laravelwebauthn.Package.Register` validates injected `Config.Service` instances (rejecting zero-value services) and refuses `AllowInsecureLocalhost` whenever `APP_ENV=production` whether set via configuration or via an injected `Config.Service`.

4. **Memory exhaustion on challenge storage or HTTP JSON bodies**
   - *Control:* `MemoryChallengeStore` enforces a hard `maxEntries` cap shared across all ceremony types, sweeping expired entries when at capacity and returning `ErrChallengeStoreFull` if still full.
   - *Control:* `laravelwebauthn.Middleware` (API routes), `Config.WebPaths` / `MiddlewareForPaths` (prepended ahead of `ValidateCSRFToken` on Web routes), `ReadJSON`, `ReadRequestJSON`, and `ReadJSONInto` (`laravelwebauthn/http.go`) read request bodies incrementally up to `maxBodyBytes` (default `DefaultMaxBodyBytes` = 64 KiB inclusive) before Laravel's input parser runs, rejecting oversized payloads (`413`), declared HTTP trailers (`400`), stream read errors (`400`), and malformed or trailing JSON tokens (`400`). Wrapping the served `http.Handler` with `laravelwebauthn.ObserveTrailers(app)` pre-allocates `r.Trailer` so undeclared HTTP/1.1 chunked trailers are also observed and rejected across Laravel's request shallow copy.

5. **Secret leakage via logs, HTTP caching, or error messages**
   - *Control:* `ChallengeID`, `RegistrationStart`, `AuthenticationStart`, `StoredRegistration`, `StoredAuthentication`, `StoredDiscoverableAuthentication`, and `*State` implement `String`, `GoString`, `Format`, and `slog.LogValuer` to redact live tokens and confidential state across both `slog.TextHandler` and `slog.JSONHandler` while preserving explicit `encoding/json` serialization for transport and storage. `MemoryChallengeStore` and `Service` format methods emit only entry counts/capacity and TTL seconds. Sentinel errors carry static generic strings with no ceremony data.
   - *Control:* `laravelwebauthn.Middleware`, `MiddlewareForPaths`, `ChallengeJSONResponse`, and `ErrorResponse` unconditionally enforce `Cache-Control: no-store` (overwriting any downstream cache header) and map errors to generic JSON problem responses (`400`, `401`, `429`, `500`) with no internal cryptographic details.

6. **Memory safety and panic freedom**
   - *Control:* Production code uses no `unsafe` package, validates nil receivers and zero-value structs/states before dereferencing, and guards against unsigned timestamp overflow (`math.MaxUint64`) and integer TTL multiplication wrap.

## Fuzzing Coverage

Native Go fuzz targets in `fuzz_test.go` and `laravelwebauthn/fuzz_test.go` exercise untrusted inputs with synthetic corpus seeds:

- `FuzzFinishRegistration`: seeds a valid registration matching a fixed `RegistrationState` alongside malformed JSON inputs, asserts outcome parity between `FinishRegistration` and `VerifyRegistrationStateless` against the identical pending state, and asserts immediate single-use consumption (`ErrChallengeNotFound` on replay).
- `FuzzFinishAuthentication`: seeds valid targeted and discoverable assertions matching fixed `AuthenticationState` and `DiscoverableState` records alongside malformed JSON inputs, exercises `IdentifyDiscoverable`, asserts stateful/stateless parity for both flows, and asserts immediate single-use consumption on replay.
- `FuzzChallengeStoreAndConfig`: drives `MemoryChallengeStore` expiry, capacity, sweep, duplicate-ID overwrite rejection (`ErrChallengeStoreUnavailable`), and single-use invariants with arbitrary timestamps alongside `ParseChallengeID` and `NewConfig`.
- `FuzzReadJSON` (in `laravelwebauthn/fuzz_test.go`): exercises bounded JSON decoding, oversized body rejection (`413`), trailer rejection (`400`), `Cache-Control: no-store` enforcement, and malformed payloads.

## Application Responsibilities and Explicit Limitations

- **Bind `ChallengeID` to the browser session:** Do not treat `ChallengeID` as a bearer token independent of the user's session; store it in the authenticated enrollment session (for registration) or pre-login browser session (for authentication) and enforce CSRF protection and rate limiting on WebAuthn routes.
- **Persist credential updates atomically:** After `FinishAuthentication` / `FinishDiscoverableAuthentication`, call `assertion.ApplyTo(&passkey)` and persist the updated `Passkey` (and enforce monotonic non-zero signature counters in a database transaction) before issuing a login session to prevent concurrent-assertion counter races and detect cloned authenticators.
- **Shared atomic store for multi-process deployments:** `MemoryChallengeStore` is in-process only. Multi-process or horizontally scaled deployments must implement `ChallengeStore` on a shared atomic backend (such as Redis `GETDEL` or a SQL `DELETE ... RETURNING` transaction) or use the stateless methods with encrypted server-side session storage.
- **Web routes, CSRF, and undeclared HTTP/1.1 trailers:** Configure `Config.WebPaths` (or prepend `laravelwebauthn.MiddlewareForPaths`) on Laravel's `Web` group so the body cap runs before `ValidateCSRFToken` calls `ParseInput` while retaining CSRF protection (`X-CSRF-TOKEN` / `Sec-Fetch-Site: same-origin`). Wrap the served `http.Handler` with `laravelwebauthn.ObserveTrailers(app)` to observe and reject undeclared HTTP/1.1 chunked trailers across Laravel's request shallow copy. `go.laravel.com/middleware.SpoofMethods` peeks up to 64 KiB of form-encoded `POST` bodies before routing; if you configure a smaller WebAuthn body limit and want it to cover form-typed requests too, remove `SpoofMethods` or restrict content types upstream.
- **Host clock accuracy:** Challenge expiration uses `time.Now().UTC().Unix()` by default; keep host clocks NTP-synchronized across instances.
