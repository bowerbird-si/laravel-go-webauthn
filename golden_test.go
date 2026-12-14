package webauthn_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/bowerbird-si/laravel-go-webauthn"
	"github.com/bowerbird-si/laravel-go-webauthn/internal/testauth"
)

// TestGoldenErrorMessages verifies exact message parity with laravel-rust-webauthn WebAuthnError.
func TestGoldenErrorMessages(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{webauthn.ErrInvalidConfig, "invalid WebAuthn configuration"},
		{webauthn.ErrInvalidInput, "invalid WebAuthn input"},
		{webauthn.ErrInvalidChallengeID, "invalid challenge ID"},
		{webauthn.ErrNoCredentials, "no credentials available"},
		{webauthn.ErrChallengeNotFound, "challenge not found"},
		{webauthn.ErrChallengeExpired, "challenge expired"},
		{webauthn.ErrCredentialNotFound, "credential not found"},
		{webauthn.ErrVerificationFailed, "WebAuthn verification failed"},
		{webauthn.ErrChallengeStoreFull, "challenge store full"},
		{webauthn.ErrChallengeStoreUnavailable, "challenge store unavailable"},
		{webauthn.ErrInvalidClock, "invalid clock"},
		{webauthn.ErrRandomnessUnavailable, "randomness unavailable"},
		{webauthn.ErrCeremonyStartFailed, "could not start WebAuthn ceremony"},
	}

	for _, tc := range cases {
		if got := tc.err.Error(); got != tc.want {
			t.Errorf("error %v = %q, want %q", tc.err, got, tc.want)
		}
	}
}

// TestGoldenStartWireShapes verifies the JSON keys and defaults emitted by
// RegistrationStart and AuthenticationStart match laravel-rust-webauthn.
func TestGoldenStartWireShapes(t *testing.T) {
	cfg, err := webauthn.NewConfig(
		"example.com",
		"https://example.com",
		webauthn.WithRPName("Example"),
		webauthn.WithChallengeTTL(300*time.Second+500*time.Millisecond), // rounds up to 301s
	)
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	svc, err := webauthn.NewService(cfg, webauthn.WithClock(func() uint64 { return 1_800_000_000 }))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	regStart, err := svc.BeginRegistration(uuid.MustParse("11111111-2222-3333-4444-555555555555"), "alice", "Alice", nil)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	if regStart.ExpiresAt != 1_800_000_301 {
		t.Fatalf("fractional TTL ExpiresAt = %d, want 1800000301", regStart.ExpiresAt)
	}

	rawReg, err := json.Marshal(regStart)
	if err != nil {
		t.Fatalf("marshal RegistrationStart: %v", err)
	}
	var regDoc map[string]any
	if err := json.Unmarshal(rawReg, &regDoc); err != nil {
		t.Fatalf("unmarshal RegistrationStart: %v", err)
	}
	for _, key := range []string{"challenge_id", "options", "expires_at"} {
		if _, ok := regDoc[key]; !ok {
			t.Fatalf("RegistrationStart JSON missing key %q: %s", key, rawReg)
		}
	}
	opts := regDoc["options"].(map[string]any)
	pubKey := opts["publicKey"].(map[string]any)
	rp := pubKey["rp"].(map[string]any)
	if rp["id"] != "example.com" || rp["name"] != "Example" {
		t.Fatalf("rp = %v, want id=example.com name=Example", rp)
	}
	if pubKey["attestation"] != "none" {
		t.Fatalf("attestation = %v, want none", pubKey["attestation"])
	}
	sel := pubKey["authenticatorSelection"].(map[string]any)
	if sel["residentKey"] != "preferred" || sel["userVerification"] != "required" {
		t.Fatalf("authenticatorSelection = %v, want residentKey=preferred userVerification=required", sel)
	}

	discStart, err := svc.BeginDiscoverableAuthentication()
	if err != nil {
		t.Fatalf("BeginDiscoverableAuthentication: %v", err)
	}
	rawDisc, err := json.Marshal(discStart)
	if err != nil {
		t.Fatalf("marshal AuthenticationStart: %v", err)
	}
	var discDoc map[string]any
	if err := json.Unmarshal(rawDisc, &discDoc); err != nil {
		t.Fatalf("unmarshal AuthenticationStart: %v", err)
	}
	discOpts := discDoc["options"].(map[string]any)
	if discOpts["mediation"] != "conditional" {
		t.Fatalf("discoverable mediation = %v, want conditional", discOpts["mediation"])
	}
	discPub := discOpts["publicKey"].(map[string]any)
	if discPub["rpId"] != "example.com" || discPub["userVerification"] != "required" {
		t.Fatalf("discoverable publicKey = %v", discPub)
	}

	// Verify origin default port normalization matches WHATWG URL serialization.
	normCfg, err := testauth.DefaultConfig(webauthn.WithAllowedSubOrigin("https://login.example.com:443/"))
	if err != nil {
		t.Fatalf("DefaultConfig(443): %v", err)
	}
	subs := normCfg.AllowedSubOrigins()
	if len(subs) != 1 || subs[0] != "https://login.example.com" {
		t.Fatalf("normalized sub-origins = %v, want [https://login.example.com]", subs)
	}
}
