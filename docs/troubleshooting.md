# Troubleshooting

Common configuration, challenge replay, expiry, and HTTP status errors and how to resolve them.

## `webauthn.ErrInvalidConfig` when building `Config` or starting the app

- **`RPID` must be a canonical lowercase DNS hostname** (`example.com`, `localhost`), not an IP address like `127.0.0.1`, an uppercase domain, or a URL with a scheme.
- **`RPOrigin` must use `https://`** with no path beyond `/`, no query, fragment, or userinfo, and its host must match `RPID` or a subdomain of `RPID`. For local development on `http://localhost:<port>`, set `RPID` to `"localhost"` and enable `WithAllowInsecureLocalhost()` (or `WEBAUTHN_ALLOW_INSECURE_LOCALHOST=true` outside `APP_ENV=production`).
- **Challenge TTL** must be between `30s` and `900s` inclusive, and **`MaxPendingChallenges`** must be between `1` and `1_000_000` inclusive.
- **`AllowedSubOrigins`** always require `https://`, even when `AllowInsecureLocalhost` is enabled for the primary origin.

## Startup error: `AllowInsecureLocalhost cannot be enabled when APP_ENV=production`

`laravelwebauthn.Package.Register` refuses insecure `http://localhost` configuration in production. Unset `WEBAUTHN_ALLOW_INSECURE_LOCALHOST` and configure an `https://` `WEBAUTHN_RP_ORIGIN` matching your production `WEBAUTHN_RP_ID`.

## `webauthn.ErrChallengeNotFound` on completion

- Challenges are strictly **single-use** and are atomically consumed on the first `Finish*` call, even if verification or expiry fails. Start a new ceremony before retrying.
- A registration challenge cannot be consumed by `FinishAuthentication` or `FinishDiscoverableAuthentication`, and vice versa; probing the wrong ceremony endpoint also consumes the challenge.
- In multi-process deployments, `MemoryChallengeStore` does not share state across processes. Implement `webauthn.ChallengeStore` on a shared atomic backend (Redis `GETDEL` or SQL `DELETE ... RETURNING`) or use the stateless methods.

## `webauthn.ErrChallengeExpired`

The ceremony exceeded `ChallengeTTL` (default `300s`) or host clocks drifted across instances. Expiration is exclusive (`now >= expiresAt` expires). Verify NTP synchronization and issue a fresh challenge.

## `webauthn.ErrChallengeStoreFull` (`429 Too Many Requests`)

`MemoryChallengeStore` reached `MaxPendingChallenges` with unexpired entries even after sweeping expired records. Apply rate limiting on `/start` endpoints or raise `WithMaxPendingChallenges`.

## `400 Bad Request`, `401 Unauthorized`, or `413 Payload Too Large` on Laravel routes

- **`400 Bad Request` (`{"error":"invalid request"}`):** invalid or trailing JSON, HTTP trailers, transport body read error, invalid `ChallengeID` format, or invalid username/display name.
- **`401 Unauthorized` (`{"error":"verification failed"}`):** missing, replayed, or expired challenge; unknown discoverable credential; missing user credentials; or cryptographic verification failure (origin, RP ID hash, signature, UP/UV flags, `crossOrigin`/`topOrigin`, excluded credential ID, or counter rollback/reuse).
- **`413 Payload Too Large` (`{"error":"request too large"}`):** request body exceeded `laravelwebauthn.Middleware`'s byte cap (`DefaultMaxBodyBytes` = 64 KiB by default).
- **Unexpected `{"message": "..."}` JSON without `Cache-Control: no-store`:** attach `laravelwebauthn.Middleware()` to your WebAuthn route group so malformed or oversized bodies are handled before Laravel's automatic `ParseInput` runs.
