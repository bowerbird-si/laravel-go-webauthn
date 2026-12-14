package webauthn

import "errors"

// Sentinel errors returned by this package. All messages are static generic
// strings suitable for logging without leaking ceremony data.
var (
	// ErrInvalidConfig reports invalid relying party, origin, TTL, or capacity settings.
	ErrInvalidConfig = errors.New("invalid WebAuthn configuration")
	// ErrInvalidInput reports a missing or invalid username or display name.
	ErrInvalidInput = errors.New("invalid WebAuthn input")
	// ErrInvalidChallengeID reports a token that is not a canonical 32-byte unpadded base64url ID.
	ErrInvalidChallengeID = errors.New("invalid challenge ID")
	// ErrNoCredentials reports that an account has no credentials to authenticate with.
	ErrNoCredentials = errors.New("no credentials available")
	// ErrChallengeNotFound reports that no pending ceremony matched the challenge ID and ceremony type.
	ErrChallengeNotFound = errors.New("challenge not found")
	// ErrChallengeExpired reports that a challenge reached or passed its expiration time.
	ErrChallengeExpired = errors.New("challenge expired")
	// ErrCredentialNotFound reports that a discoverable credential lookup did not find a matching passkey.
	ErrCredentialNotFound = errors.New("credential not found")
	// ErrVerificationFailed reports that a WebAuthn registration or assertion failed verification.
	ErrVerificationFailed = errors.New("WebAuthn verification failed")
	// ErrChallengeStoreFull reports that the challenge store has reached its capacity.
	ErrChallengeStoreFull = errors.New("challenge store full")
	// ErrChallengeStoreUnavailable reports that the challenge store could not complete an operation.
	ErrChallengeStoreUnavailable = errors.New("challenge store unavailable")
	// ErrInvalidClock reports that a valid Unix timestamp or expiration time could not be computed.
	ErrInvalidClock = errors.New("invalid clock")
	// ErrRandomnessUnavailable reports that the operating system could not supply randomness.
	ErrRandomnessUnavailable = errors.New("randomness unavailable")
	// ErrCeremonyStartFailed reports that the underlying verifier could not start a ceremony.
	ErrCeremonyStartFailed = errors.New("could not start WebAuthn ceremony")
)
