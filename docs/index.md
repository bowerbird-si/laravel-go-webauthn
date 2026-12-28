# laravel-go-webauthn

W3C WebAuthn and FIDO2 passkey registration and authentication for Laravel for Go and standalone Go services, backed by `github.com/go-webauthn/webauthn`.

It validates registration challenges, origins, relying-party ID hashes, UP/UV flags, credential exclusion lists, same-origin policy (`crossOrigin` / `topOrigin`), and COSE public keys (`attestation: none` by default), verifies COSE assertion signatures with fail-closed monotonic signature counter enforcement, and ships a framework-free core package (`webauthn`) plus a Laravel for Go v0.7.0 adapter (`laravelwebauthn`).

| If you want to… | Read |
| --- | --- |
| Install the module and wire your first passkey routes | [Getting started](getting-started.md) |
| Follow end-to-end recipes for login, discoverable passkeys, stateless ceremonies, and standalone use | [Cookbook](cookbook.md) |
| Compare the Go API and defaults with the Rust twin | [Differences from the Rust package](differences-from-rust.md) |
| Diagnose config, replay, expiry, and HTTP status errors | [Troubleshooting](troubleshooting.md) |
| Review trust boundaries, cryptographic checks, and deployment rules | [Security](security.md) |

See the [threat model](../design/threat-model.md) and [design specification](../design/SPEC.md) for maintainer architecture records.

Community package, not affiliated with Laravel.
