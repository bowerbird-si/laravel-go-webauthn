package webauthn_test

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/google/uuid"

	"github.com/bowerbird-si/laravel-go-webauthn"
	"github.com/bowerbird-si/laravel-go-webauthn/internal/testauth"
)

func mustService(t *testing.T, opts ...webauthn.ServiceOption) *webauthn.Service {
	t.Helper()
	svc, err := testauth.DefaultService(opts...)
	if err != nil {
		t.Fatalf("DefaultService: %v", err)
	}
	return svc
}

func enroll(t *testing.T, svc *webauthn.Service, auth *testauth.Authenticator) webauthn.RegisteredPasskey {
	t.Helper()
	start, err := svc.BeginRegistration(uuid.New(), "alice", "Alice", nil)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	resp := auth.Register(start.Options)
	reg, err := svc.FinishRegistration(start.ChallengeID, resp)
	if err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}
	return reg
}

func TestRegistrationAuthenticationAndDiscoveryUpdateTheSameCredential(t *testing.T) {
	svc := mustService(t)
	auth := testauth.New(1)

	enrolled := enroll(t, svc, auth)
	passkey := enrolled.Passkey

	authStart, err := svc.BeginAuthentication(enrolled.UserID, []webauthn.Passkey{passkey})
	if err != nil {
		t.Fatalf("BeginAuthentication: %v", err)
	}
	authResp := auth.Assertion(authStart.Options, 4)
	assertion, err := svc.FinishAuthentication(authStart.ChallengeID, authResp)
	if err != nil {
		t.Fatalf("FinishAuthentication: %v", err)
	}
	if assertion.UserID == nil || *assertion.UserID != enrolled.UserID {
		t.Fatalf("UserID = %v, want %v", assertion.UserID, enrolled.UserID)
	}
	if assertion.Counter() != 4 {
		t.Fatalf("Counter = %d, want 4", assertion.Counter())
	}
	if !bytes.Equal(assertion.CredentialID(), passkey.CredID()) {
		t.Fatalf("CredentialID mismatch")
	}
	if !assertion.UserVerified() {
		t.Fatal("expected UserVerified=true")
	}
	if !assertion.NeedsUpdate() {
		t.Fatal("expected NeedsUpdate=true")
	}
	if assertion.BackupState() {
		t.Fatal("expected BackupState=false")
	}
	if assertion.BackupEligible() {
		t.Fatal("expected BackupEligible=false")
	}
	if changed, matched := assertion.ApplyTo(&passkey); !changed || !matched {
		t.Fatalf("first ApplyTo = (%v, %v), want (true, true)", changed, matched)
	}
	if changed, matched := assertion.ApplyTo(&passkey); changed || !matched {
		t.Fatalf("second ApplyTo = (%v, %v), want (false, true)", changed, matched)
	}

	discStart, err := svc.BeginDiscoverableAuthentication()
	if err != nil {
		t.Fatalf("BeginDiscoverableAuthentication: %v", err)
	}
	if len(discStart.Options.Response.AllowedCredentials) != 0 {
		t.Fatalf("expected empty allowCredentials, got %d", len(discStart.Options.Response.AllowedCredentials))
	}
	if discStart.Options.Mediation != protocol.MediationConditional {
		t.Fatalf("Mediation = %q, want %q", discStart.Options.Mediation, protocol.MediationConditional)
	}

	discResp := auth.Assertion(discStart.Options, 7)
	discAssertion, err := svc.FinishDiscoverableAuthentication(
		discStart.ChallengeID,
		discResp,
		func(user uuid.UUID, credID []byte) (webauthn.Passkey, bool) {
			if user != enrolled.UserID || !bytes.Equal(credID, passkey.CredID()) {
				t.Fatalf("unexpected lookup (%v, %x)", user, credID)
			}
			return passkey.Clone(), true
		},
	)
	if err != nil {
		t.Fatalf("FinishDiscoverableAuthentication: %v", err)
	}
	if discAssertion.UserID == nil || *discAssertion.UserID != enrolled.UserID {
		t.Fatalf("discoverable UserID = %v, want %v", discAssertion.UserID, enrolled.UserID)
	}
	if discAssertion.Counter() != 7 {
		t.Fatalf("discoverable Counter = %d, want 7", discAssertion.Counter())
	}
	if changed, matched := discAssertion.ApplyTo(&passkey); !changed || !matched {
		t.Fatalf("discoverable ApplyTo = (%v, %v), want (true, true)", changed, matched)
	}

	_, err = svc.FinishDiscoverableAuthentication(
		discStart.ChallengeID,
		discResp,
		func(uuid.UUID, []byte) (webauthn.Passkey, bool) {
			t.Fatal("lookup must not be called for already-consumed challenge")
			return webauthn.Passkey{}, false
		},
	)
	if !errors.Is(err, webauthn.ErrChallengeNotFound) {
		t.Fatalf("replay err = %v, want ErrChallengeNotFound", err)
	}
}

func TestStatelessRoundTripsWithSerializedServerState(t *testing.T) {
	roundTrip := func(src, dst any) {
		t.Helper()
		raw, err := json.Marshal(src)
		if err != nil {
			t.Fatalf("marshal state: %v", err)
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			t.Fatalf("unmarshal state: %v", err)
		}
	}

	svc := mustService(t)
	userID := uuid.New()
	auth := testauth.New(1)

	regOpts, regState, err := svc.StartRegistrationStateless(userID, "alice", "Alice", nil)
	if err != nil {
		t.Fatalf("StartRegistrationStateless: %v", err)
	}
	var persistedReg webauthn.RegistrationState
	roundTrip(regState, &persistedReg)

	passkey, err := svc.VerifyRegistrationStateless(auth.Register(regOpts), persistedReg)
	if err != nil {
		t.Fatalf("VerifyRegistrationStateless: %v", err)
	}

	authOpts, authState, err := svc.StartAuthenticationStateless([]webauthn.Passkey{passkey})
	if err != nil {
		t.Fatalf("StartAuthenticationStateless: %v", err)
	}
	var persistedAuth webauthn.AuthenticationState
	roundTrip(authState, &persistedAuth)

	res, err := svc.VerifyAuthenticationStateless(&userID, auth.Assertion(authOpts, 1), persistedAuth)
	if err != nil {
		t.Fatalf("VerifyAuthenticationStateless: %v", err)
	}
	if res.UserID == nil || *res.UserID != userID {
		t.Fatalf("UserID = %v, want %v", res.UserID, userID)
	}

	// Verify stateless authentication with nil userID succeeds and leaves UserID nil.
	authOptsNil, authStateNil, err := svc.StartAuthenticationStateless([]webauthn.Passkey{passkey})
	if err != nil {
		t.Fatalf("StartAuthenticationStateless(nil): %v", err)
	}
	resNil, err := svc.VerifyAuthenticationStateless(nil, auth.Assertion(authOptsNil, 2), authStateNil)
	if err != nil {
		t.Fatalf("VerifyAuthenticationStateless(nil): %v", err)
	}
	if resNil.UserID != nil {
		t.Fatalf("expected nil UserID, got %v", resNil.UserID)
	}

	discOpts, discState, err := svc.StartDiscoverableStateless()
	if err != nil {
		t.Fatalf("StartDiscoverableStateless: %v", err)
	}
	var persistedDisc webauthn.DiscoverableState
	roundTrip(discState, &persistedDisc)

	discResp := auth.Assertion(discOpts, 3)
	identUser, identCred, err := svc.IdentifyDiscoverable(discResp)
	if err != nil {
		t.Fatalf("IdentifyDiscoverable: %v", err)
	}
	if identUser != userID || !bytes.Equal(identCred, passkey.CredID()) {
		t.Fatalf("IdentifyDiscoverable = (%v, %x), want (%v, %x)", identUser, identCred, userID, passkey.CredID())
	}

	discRes, err := svc.VerifyDiscoverableStateless(discResp, persistedDisc, func(uuid.UUID, []byte) (webauthn.Passkey, bool) {
		return passkey.Clone(), true
	})
	if err != nil {
		t.Fatalf("VerifyDiscoverableStateless: %v", err)
	}
	if !bytes.Equal(discRes.CredentialID(), passkey.CredID()) {
		t.Fatal("discoverable credential ID mismatch")
	}

	// Cross-ceremony state JSON deserialization must fail.
	regBytes, _ := json.Marshal(regState)
	var wrongAuth webauthn.AuthenticationState
	if err := json.Unmarshal(regBytes, &wrongAuth); err == nil {
		t.Fatal("expected cross-ceremony unmarshal to fail")
	}
}

func TestRegistrationRejectsBadClientDataAndAuthenticatorData(t *testing.T) {
	svc := mustService(t)
	parentOrigin := "https://parent.example.com"
	emptyTopOrigin := ""

	mutations := []struct {
		name   string
		mutate func(*testauth.CeremonyData)
	}{
		{"wrong challenge", func(d *testauth.CeremonyData) { d.Challenge[0] ^= 1 }},
		{"wrong origin", func(d *testauth.CeremonyData) { d.Origin = "https://other.example.com" }},
		{"wrong ceremony type", func(d *testauth.CeremonyData) { d.Type = "webauthn.get" }},
		{"crossOrigin true", func(d *testauth.CeremonyData) { d.CrossOrigin = true }},
		{"topOrigin present", func(d *testauth.CeremonyData) { d.TopOrigin = &parentOrigin }},
		{"topOrigin empty string", func(d *testauth.CeremonyData) { d.TopOrigin = &emptyTopOrigin }},
		{"wrong rpIdHash", func(d *testauth.CeremonyData) { d.RPID = "other.example.com" }},
		{"UP unset", func(d *testauth.CeremonyData) { d.Flags &^= testauth.FlagUserPresent }},
		{"UV unset", func(d *testauth.CeremonyData) { d.Flags &^= testauth.FlagUserVerified }},
		{"BS without BE", func(d *testauth.CeremonyData) { d.Flags |= testauth.FlagBackupState }},
		{"outer type invalid", func(d *testauth.CeremonyData) { d.CredentialType = "invalid" }},
		{"duplicate crossOrigin key", func(d *testauth.CeremonyData) {
			ch := base64.RawURLEncoding.EncodeToString(d.Challenge)
			d.RawClientData = []byte(fmt.Sprintf(`{"type":"webauthn.create","challenge":%q,"origin":%q,"crossOrigin":true,"crossOrigin":false}`, ch, d.Origin))
		}},
	}

	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			start, err := svc.BeginRegistration(uuid.New(), "alice", "Alice", nil)
			if err != nil {
				t.Fatalf("BeginRegistration: %v", err)
			}
			auth := testauth.New(1)
			bad := auth.RegisterWith(start.Options, tc.mutate)
			if _, err := svc.FinishRegistration(start.ChallengeID, bad); !errors.Is(err, webauthn.ErrVerificationFailed) {
				t.Fatalf("FinishRegistration(%s) = %v, want ErrVerificationFailed", tc.name, err)
			}
			if _, err := svc.FinishRegistration(start.ChallengeID, auth.Register(start.Options)); !errors.Is(err, webauthn.ErrChallengeNotFound) {
				t.Fatalf("replay after failed registration = %v, want ErrChallengeNotFound", err)
			}
		})
	}
}

func TestAuthenticationRejectsBadClientDataAndAuthenticatorData(t *testing.T) {
	svc := mustService(t)
	auth := testauth.New(1)
	enrolled := enroll(t, svc, auth)

	parentOrigin := "https://parent.example.com"
	emptyTopOrigin := ""

	mutations := []struct {
		name   string
		mutate func(*testauth.CeremonyData)
	}{
		{"wrong challenge", func(d *testauth.CeremonyData) { d.Challenge[0] ^= 1 }},
		{"wrong origin port", func(d *testauth.CeremonyData) { d.Origin = "https://example.com:444" }},
		{"wrong ceremony type", func(d *testauth.CeremonyData) { d.Type = "webauthn.create" }},
		{"crossOrigin true", func(d *testauth.CeremonyData) { d.CrossOrigin = true }},
		{"topOrigin present", func(d *testauth.CeremonyData) { d.TopOrigin = &parentOrigin }},
		{"topOrigin empty string", func(d *testauth.CeremonyData) { d.TopOrigin = &emptyTopOrigin }},
		{"wrong rpIdHash", func(d *testauth.CeremonyData) { d.RPID = "other.example.com" }},
		{"UP unset", func(d *testauth.CeremonyData) { d.Flags &^= testauth.FlagUserPresent }},
		{"UV unset", func(d *testauth.CeremonyData) { d.Flags &^= testauth.FlagUserVerified }},
		{"BS without BE", func(d *testauth.CeremonyData) { d.Flags |= testauth.FlagBackupState }},
		{"outer type invalid", func(d *testauth.CeremonyData) { d.CredentialType = "invalid" }},
		{"duplicate topOrigin key", func(d *testauth.CeremonyData) {
			ch := base64.RawURLEncoding.EncodeToString(d.Challenge)
			d.RawClientData = []byte(fmt.Sprintf(`{"type":"webauthn.get","challenge":%q,"origin":%q,"topOrigin":"https://parent.example.com","topOrigin":null}`, ch, d.Origin))
		}},
	}

	for _, tc := range mutations {
		t.Run("targeted/"+tc.name, func(t *testing.T) {
			start, err := svc.BeginAuthentication(enrolled.UserID, []webauthn.Passkey{enrolled.Passkey})
			if err != nil {
				t.Fatalf("BeginAuthentication: %v", err)
			}
			bad := auth.AssertionWith(start.Options, 1, tc.mutate)
			if _, err := svc.FinishAuthentication(start.ChallengeID, bad); !errors.Is(err, webauthn.ErrVerificationFailed) {
				t.Fatalf("FinishAuthentication(%s) = %v, want ErrVerificationFailed", tc.name, err)
			}
			if _, err := svc.FinishAuthentication(start.ChallengeID, auth.Assertion(start.Options, 1)); !errors.Is(err, webauthn.ErrChallengeNotFound) {
				t.Fatalf("replay after failed auth = %v, want ErrChallengeNotFound", err)
			}
		})
	}

	// Discoverable authentication rejects crossOrigin, topOrigin, and outer type != "public-key".
	discCases := []struct {
		name   string
		mutate func(*testauth.CeremonyData)
	}{
		{"crossOrigin true", func(d *testauth.CeremonyData) { d.CrossOrigin = true }},
		{"topOrigin present", func(d *testauth.CeremonyData) { d.TopOrigin = &parentOrigin }},
		{"topOrigin empty string", func(d *testauth.CeremonyData) { d.TopOrigin = &emptyTopOrigin }},
		{"outer type invalid", func(d *testauth.CeremonyData) { d.CredentialType = "invalid" }},
	}
	for _, tc := range discCases {
		t.Run("discoverable/"+tc.name, func(t *testing.T) {
			start, err := svc.BeginDiscoverableAuthentication()
			if err != nil {
				t.Fatalf("BeginDiscoverableAuthentication: %v", err)
			}
			bad := auth.AssertionWith(start.Options, 1, tc.mutate)
			_, err = svc.FinishDiscoverableAuthentication(start.ChallengeID, bad, func(user uuid.UUID, cred []byte) (webauthn.Passkey, bool) {
				if user == enrolled.UserID && bytes.Equal(cred, enrolled.Passkey.CredID()) {
					return enrolled.Passkey.Clone(), true
				}
				return webauthn.Passkey{}, false
			})
			if !errors.Is(err, webauthn.ErrVerificationFailed) {
				t.Fatalf("FinishDiscoverableAuthentication(%s) = %v, want ErrVerificationFailed", tc.name, err)
			}
		})
	}
}

func TestAssertionRejectsModifiedSignatureWrongKeyOrWrongUser(t *testing.T) {
	svc := mustService(t)
	auth := testauth.New(1)
	other := testauth.New(2)
	enrolled := enroll(t, svc, auth)

	mutateAssertionJSON := func(raw []byte, fn func(resp map[string]any)) []byte {
		t.Helper()
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("unmarshal assertion: %v", err)
		}
		fn(doc["response"].(map[string]any))
		out, err := json.Marshal(doc)
		if err != nil {
			t.Fatalf("marshal assertion: %v", err)
		}
		return out
	}

	cases := []struct {
		name   string
		mutate func(resp map[string]any)
	}{
		{
			name: "flipped signature bit",
			mutate: func(resp map[string]any) {
				sig, _ := base64.RawURLEncoding.DecodeString(resp["signature"].(string))
				sig[0] ^= 1
				resp["signature"] = base64.RawURLEncoding.EncodeToString(sig)
			},
		},
		{
			name: "signed with wrong key",
			mutate: func(resp map[string]any) {
				ad, _ := base64.RawURLEncoding.DecodeString(resp["authenticatorData"].(string))
				cd, _ := base64.RawURLEncoding.DecodeString(resp["clientDataJSON"].(string))
				resp["signature"] = base64.RawURLEncoding.EncodeToString(other.Sign(ad, cd))
			},
		},
		{
			name: "wrong userHandle",
			mutate: func(resp map[string]any) {
				nilUUID := uuid.Nil
				resp["userHandle"] = base64.RawURLEncoding.EncodeToString(nilUUID[:])
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start, err := svc.BeginAuthentication(enrolled.UserID, []webauthn.Passkey{enrolled.Passkey})
			if err != nil {
				t.Fatalf("BeginAuthentication: %v", err)
			}
			bad := mutateAssertionJSON(auth.Assertion(start.Options, 1), tc.mutate)
			if _, err := svc.FinishAuthentication(start.ChallengeID, bad); !errors.Is(err, webauthn.ErrVerificationFailed) {
				t.Fatalf("FinishAuthentication(%s) = %v, want ErrVerificationFailed", tc.name, err)
			}
		})
	}
}

func TestCounterRollbackAndReuseAreRejectedAfterUpdate(t *testing.T) {
	svc := mustService(t)
	auth := testauth.New(1)
	enrolled := enroll(t, svc, auth)
	passkey := enrolled.Passkey

	start, err := svc.BeginAuthentication(enrolled.UserID, []webauthn.Passkey{passkey})
	if err != nil {
		t.Fatalf("BeginAuthentication: %v", err)
	}
	assertion, err := svc.FinishAuthentication(start.ChallengeID, auth.Assertion(start.Options, 8))
	if err != nil {
		t.Fatalf("FinishAuthentication: %v", err)
	}
	if changed, matched := assertion.ApplyTo(&passkey); !changed || !matched {
		t.Fatalf("ApplyTo = (%v, %v), want (true, true)", changed, matched)
	}

	for _, counter := range []uint32{0, 7, 8} {
		start, err := svc.BeginAuthentication(enrolled.UserID, []webauthn.Passkey{passkey})
		if err != nil {
			t.Fatalf("BeginAuthentication(counter=%d): %v", counter, err)
		}
		if _, err := svc.FinishAuthentication(start.ChallengeID, auth.Assertion(start.Options, counter)); !errors.Is(err, webauthn.ErrVerificationFailed) {
			t.Fatalf("targeted counter=%d err = %v, want ErrVerificationFailed", counter, err)
		}
	}

	discStart, err := svc.BeginDiscoverableAuthentication()
	if err != nil {
		t.Fatalf("BeginDiscoverableAuthentication: %v", err)
	}
	_, err = svc.FinishDiscoverableAuthentication(
		discStart.ChallengeID,
		auth.Assertion(discStart.Options, 7),
		func(uuid.UUID, []byte) (webauthn.Passkey, bool) { return passkey.Clone(), true },
	)
	if !errors.Is(err, webauthn.ErrVerificationFailed) {
		t.Fatalf("discoverable rollback err = %v, want ErrVerificationFailed", err)
	}
}

func TestDiscoverableLookupMustMatchAndUnknownKeysConsumeChallenge(t *testing.T) {
	svc := mustService(t)
	auth := testauth.New(1)
	enrolled := enroll(t, svc, auth)
	other := enroll(t, svc, testauth.New(2))

	start, err := svc.BeginDiscoverableAuthentication()
	if err != nil {
		t.Fatalf("BeginDiscoverableAuthentication: %v", err)
	}
	resp := auth.Assertion(start.Options, 1)
	_, err = svc.FinishDiscoverableAuthentication(start.ChallengeID, resp, func(uuid.UUID, []byte) (webauthn.Passkey, bool) {
		return other.Passkey.Clone(), true
	})
	if !errors.Is(err, webauthn.ErrVerificationFailed) {
		t.Fatalf("mismatched lookup key err = %v, want ErrVerificationFailed", err)
	}

	start, err = svc.BeginDiscoverableAuthentication()
	if err != nil {
		t.Fatalf("BeginDiscoverableAuthentication: %v", err)
	}
	resp = auth.Assertion(start.Options, 1)
	_, err = svc.FinishDiscoverableAuthentication(start.ChallengeID, resp, func(uuid.UUID, []byte) (webauthn.Passkey, bool) {
		return webauthn.Passkey{}, false
	})
	if !errors.Is(err, webauthn.ErrCredentialNotFound) {
		t.Fatalf("missing lookup key err = %v, want ErrCredentialNotFound", err)
	}
	_, err = svc.FinishDiscoverableAuthentication(start.ChallengeID, resp, func(uuid.UUID, []byte) (webauthn.Passkey, bool) {
		return enrolled.Passkey.Clone(), true
	})
	if !errors.Is(err, webauthn.ErrChallengeNotFound) {
		t.Fatalf("replay after CredentialNotFound err = %v, want ErrChallengeNotFound", err)
	}
}

func TestOnlyOneGoroutineCanFinishPendingRegistration(t *testing.T) {
	svc := mustService(t)
	start, err := svc.BeginRegistration(uuid.New(), "alice", "Alice", nil)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	resp := testauth.New(1).Register(start.Options)

	const workers = 8
	ready := make(chan struct{})
	var wg sync.WaitGroup
	var successes atomic.Int32
	var unexpected atomic.Int32

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-ready
			_, err := svc.FinishRegistration(start.ChallengeID, resp)
			switch {
			case err == nil:
				successes.Add(1)
			case errors.Is(err, webauthn.ErrChallengeNotFound):
			default:
				unexpected.Add(1)
			}
		}()
	}
	close(ready)
	wg.Wait()

	if unexpected.Load() != 0 {
		t.Fatalf("unexpected errors: %d", unexpected.Load())
	}
	if successes.Load() != 1 {
		t.Fatalf("successes = %d, want 1", successes.Load())
	}
}

func TestExpiryIsExclusiveAndCapacityReclaimsExpiredRecords(t *testing.T) {
	var now atomic.Uint64
	now.Store(100)

	cfg, err := testauth.DefaultConfig(
		webauthn.WithChallengeTTL(30*time.Second),
		webauthn.WithMaxPendingChallenges(1),
	)
	if err != nil {
		t.Fatalf("DefaultConfig: %v", err)
	}
	svc, err := webauthn.NewService(cfg, webauthn.WithClock(func() uint64 { return now.Load() }))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	userID := uuid.New()
	auth := testauth.New(1)
	first, err := svc.BeginRegistration(userID, "alice", "Alice", nil)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	if first.ExpiresAt != 130 {
		t.Fatalf("ExpiresAt = %d, want 130", first.ExpiresAt)
	}
	if _, err := svc.BeginDiscoverableAuthentication(); !errors.Is(err, webauthn.ErrChallengeStoreFull) {
		t.Fatalf("full store err = %v, want ErrChallengeStoreFull", err)
	}

	now.Store(129)
	enrolled, err := svc.FinishRegistration(first.ChallengeID, auth.Register(first.Options))
	if err != nil {
		t.Fatalf("FinishRegistration at 129: %v", err)
	}

	authStart, err := svc.BeginAuthentication(userID, []webauthn.Passkey{enrolled.Passkey})
	if err != nil {
		t.Fatalf("BeginAuthentication: %v", err)
	}
	now.Store(159) // == expiresAt (exclusive)
	authResp := auth.Assertion(authStart.Options, 1)
	if _, err := svc.FinishAuthentication(authStart.ChallengeID, authResp); !errors.Is(err, webauthn.ErrChallengeExpired) {
		t.Fatalf("expired auth err = %v, want ErrChallengeExpired", err)
	}
	if _, err := svc.FinishAuthentication(authStart.ChallengeID, authResp); !errors.Is(err, webauthn.ErrChallengeNotFound) {
		t.Fatalf("replay after expiry err = %v, want ErrChallengeNotFound", err)
	}

	oldStart, err := svc.BeginDiscoverableAuthentication()
	if err != nil {
		t.Fatalf("BeginDiscoverableAuthentication(old): %v", err)
	}
	now.Store(oldStart.ExpiresAt)
	if _, err := svc.BeginDiscoverableAuthentication(); err != nil {
		t.Fatalf("BeginDiscoverableAuthentication after expiry sweep: %v", err)
	}
	_, err = svc.FinishDiscoverableAuthentication(oldStart.ChallengeID, auth.Assertion(oldStart.Options, 2), func(uuid.UUID, []byte) (webauthn.Passkey, bool) {
		t.Fatal("lookup must not run for swept challenge")
		return webauthn.Passkey{}, false
	})
	if !errors.Is(err, webauthn.ErrChallengeNotFound) {
		t.Fatalf("swept challenge err = %v, want ErrChallengeNotFound", err)
	}
}

func TestCredentialExclusionAndInvalidInputAreEnforced(t *testing.T) {
	svc := mustService(t)
	auth := testauth.New(1)
	enrolled := enroll(t, svc, auth)

	for _, pair := range [][2]string{
		{"", "Alice"},
		{" ", "Alice"},
		{"alice", "Alice\n"},
		{"alice\x00", "Alice"},
	} {
		if _, err := svc.BeginRegistration(enrolled.UserID, pair[0], pair[1], nil); !errors.Is(err, webauthn.ErrInvalidInput) {
			t.Fatalf("BeginRegistration(%q, %q) = %v, want ErrInvalidInput", pair[0], pair[1], err)
		}
	}

	if _, err := svc.BeginAuthentication(enrolled.UserID, nil); !errors.Is(err, webauthn.ErrNoCredentials) {
		t.Fatalf("BeginAuthentication(nil) = %v, want ErrNoCredentials", err)
	}

	challenge, err := svc.BeginRegistration(enrolled.UserID, "alice", "Alice", [][]byte{enrolled.Passkey.CredID()})
	if err != nil {
		t.Fatalf("BeginRegistration(excluded): %v", err)
	}
	if _, err := svc.FinishRegistration(challenge.ChallengeID, auth.Register(challenge.Options)); !errors.Is(err, webauthn.ErrVerificationFailed) {
		t.Fatalf("excluded credential err = %v, want ErrVerificationFailed", err)
	}

	overflowSvc := mustService(t, webauthn.WithClock(func() uint64 { return math.MaxUint64 }))
	if _, err := overflowSvc.BeginDiscoverableAuthentication(); !errors.Is(err, webauthn.ErrInvalidClock) {
		t.Fatalf("overflow clock err = %v, want ErrInvalidClock", err)
	}
}

func TestConfigChecksOriginsHostnamePolicyAndLimits(t *testing.T) {
	badPairs := [][2]string{
		{"", testauth.Origin},
		{" example.com", testauth.Origin},
		{"example.com\n", testauth.Origin},
		{"EXAMPLE.COM", "https://EXAMPLE.COM"},
		{"example.com", "https://notexample.com"},
		{"example.com", "https://example.com/path"},
		{"example.com", "https://example.com?q=1"},
		{"example.com", "https://example.com#frag"},
		{"example.com", "https://user@example.com"},
		{"example.com", "http://example.com"},
		{"localhost", "http://localhost.evil.example.com"},
		{"127.0.0.1", "http://127.0.0.1"},
		{"127.0.0.1", "https://127.0.0.1"},
		{"-foo.example.com", "https://-foo.example.com"},
		{"foo-.example.com", "https://foo-.example.com"},
		{"example.com", "HTTPS://example.com"},
		{"example.com", "https://example.com:"},
	}
	for _, pair := range badPairs {
		if _, err := webauthn.NewConfig(pair[0], pair[1], webauthn.WithAllowInsecureLocalhost()); !errors.Is(err, webauthn.ErrInvalidConfig) {
			t.Fatalf("NewConfig(%q, %q) = %v, want ErrInvalidConfig", pair[0], pair[1], err)
		}
	}

	if _, err := webauthn.NewConfig("localhost", "http://localhost:3000"); !errors.Is(err, webauthn.ErrInvalidConfig) {
		t.Fatalf("localhost without opt-in = %v, want ErrInvalidConfig", err)
	}
	if _, err := webauthn.NewConfig("localhost", "http://localhost:3000", webauthn.WithAllowInsecureLocalhost()); err != nil {
		t.Fatalf("localhost with opt-in: %v", err)
	}

	for _, secs := range []time.Duration{29 * time.Second, 901 * time.Second} {
		if _, err := testauth.DefaultConfig(webauthn.WithChallengeTTL(secs)); !errors.Is(err, webauthn.ErrInvalidConfig) {
			t.Fatalf("TTL=%v err = %v, want ErrInvalidConfig", secs, err)
		}
	}
	for _, cap := range []int{0, -1, 1_000_001} {
		if _, err := testauth.DefaultConfig(webauthn.WithMaxPendingChallenges(cap)); !errors.Is(err, webauthn.ErrInvalidConfig) {
			t.Fatalf("max=%d err = %v, want ErrInvalidConfig", cap, err)
		}
	}
	for _, sub := range []string{"http://login.example.com", "http://localhost:3000", "https://unrelated.example.net"} {
		if _, err := testauth.DefaultConfig(webauthn.WithAllowedSubOrigin(sub)); !errors.Is(err, webauthn.ErrInvalidConfig) {
			t.Fatalf("sub=%q err = %v, want ErrInvalidConfig", sub, err)
		}
	}
	for _, name := range []string{"", "   ", "Bad\nName"} {
		if _, err := testauth.DefaultConfig(webauthn.WithRPName(name)); !errors.Is(err, webauthn.ErrInvalidConfig) {
			t.Fatalf("rpName=%q err = %v, want ErrInvalidConfig", name, err)
		}
	}

	// Zero-value Config must be rejected by NewService.
	if _, err := webauthn.NewService(webauthn.Config{}); !errors.Is(err, webauthn.ErrInvalidConfig) {
		t.Fatalf("NewService(Config{}) = %v, want ErrInvalidConfig", err)
	}
}

func TestAllowedSubOriginIsExactAndKeepsRPID(t *testing.T) {
	subOrigin := "https://login.example.com:8443"
	cfg, err := testauth.DefaultConfig(webauthn.WithAllowedSubOrigin(subOrigin))
	if err != nil {
		t.Fatalf("DefaultConfig: %v", err)
	}
	svc, err := webauthn.NewService(cfg)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	start, err := svc.BeginRegistration(uuid.New(), "alice", "Alice", nil)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	resp := testauth.New(1).RegisterWith(start.Options, func(d *testauth.CeremonyData) {
		d.Origin = subOrigin
	})
	if _, err := svc.FinishRegistration(start.ChallengeID, resp); err != nil {
		t.Fatalf("FinishRegistration(subOrigin): %v", err)
	}
}

func TestTokenParsingAndRedactionHidePendingState(t *testing.T) {
	store := webauthn.NewMemoryChallengeStore(2)
	cfg, err := testauth.DefaultConfig()
	if err != nil {
		t.Fatalf("DefaultConfig: %v", err)
	}
	svc, err := webauthn.NewService(cfg, webauthn.WithStore(store), webauthn.WithClock(func() uint64 { return 100 }))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	start, err := svc.BeginRegistration(uuid.New(), "alice", "Alice", nil)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	token := start.ChallengeID.Value()
	if len(token) != 43 {
		t.Fatalf("len(token) = %d, want 43", len(token))
	}
	parsed, err := webauthn.ParseChallengeID(token)
	if err != nil || parsed != start.ChallengeID {
		t.Fatalf("ParseChallengeID = (%v, %v), want %v", parsed, err, start.ChallengeID)
	}

	rawJSON, err := json.Marshal(token)
	if err != nil {
		t.Fatalf("marshal token: %v", err)
	}
	var fromJSON webauthn.ChallengeID
	if err := json.Unmarshal(rawJSON, &fromJSON); err != nil || fromJSON != start.ChallengeID {
		t.Fatalf("UnmarshalJSON = (%v, %v)", fromJSON, err)
	}

	for _, bad := range []string{
		"",
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB", // non-zero trailing base64 bits
		strings.Repeat("A", 42),
		strings.Repeat("A", 44),
	} {
		if _, err := webauthn.ParseChallengeID(bad); !errors.Is(err, webauthn.ErrInvalidChallengeID) {
			t.Fatalf("ParseChallengeID(%q) = %v, want ErrInvalidChallengeID", bad, err)
		}
		var cid webauthn.ChallengeID
		b, _ := json.Marshal(bad)
		if err := json.Unmarshal(b, &cid); !errors.Is(err, webauthn.ErrInvalidChallengeID) {
			t.Fatalf("UnmarshalJSON(%q) = %v, want ErrInvalidChallengeID", bad, err)
		}
	}

	for _, formatted := range []string{
		fmt.Sprintf("%s", start.ChallengeID),
		fmt.Sprintf("%v", start.ChallengeID),
		fmt.Sprintf("%+v", start.ChallengeID),
		fmt.Sprintf("%#v", start.ChallengeID),
		start.ChallengeID.LogValue().String(),
	} {
		if formatted != "ChallengeID([REDACTED])" {
			t.Fatalf("formatted ChallengeID = %q, want ChallengeID([REDACTED])", formatted)
		}
		if strings.Contains(formatted, token) {
			t.Fatalf("leaked token in formatted output: %q", formatted)
		}
	}

	if got := fmt.Sprintf("%v", store); got != "MemoryChallengeStore{entries: 1, max_entries: 2}" {
		t.Fatalf("store format = %q", got)
	}
	if got := fmt.Sprintf("%v", svc); got != "WebAuthnService{challenge_ttl_secs: 300, ..}" {
		t.Fatalf("service format = %q", got)
	}

	// Verify slog redaction too.
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))
	logger.Info("ceremony", "id", start.ChallengeID, "store", store, "service", svc)
	if strings.Contains(logBuf.String(), token) {
		t.Fatalf("token leaked into slog output: %s", logBuf.String())
	}

	stored, ok, err := store.TakeRegistration(start.ChallengeID)
	if err != nil || !ok {
		t.Fatalf("TakeRegistration = (%v, %v)", ok, err)
	}
	stored.ExpiresAtUnixSecs = 100
	if err := store.InsertRegistration(start.ChallengeID, stored, 100); !errors.Is(err, webauthn.ErrChallengeExpired) {
		t.Fatalf("insert already-expired = %v, want ErrChallengeExpired", err)
	}
}

func TestCounterlessPasskeysMayUpdateBackupState(t *testing.T) {
	svc := mustService(t)
	auth := testauth.New(1)

	regStart, err := svc.BeginRegistration(uuid.New(), "alice", "Alice", nil)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	regResp := auth.RegisterWith(regStart.Options, func(d *testauth.CeremonyData) {
		d.Flags |= testauth.FlagBackupEligible
	})
	enrolled, err := svc.FinishRegistration(regStart.ChallengeID, regResp)
	if err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}
	passkey := enrolled.Passkey

	authStart, err := svc.BeginAuthentication(enrolled.UserID, []webauthn.Passkey{passkey})
	if err != nil {
		t.Fatalf("BeginAuthentication: %v", err)
	}
	authResp := auth.AssertionWith(authStart.Options, 0, func(d *testauth.CeremonyData) {
		d.Flags |= testauth.FlagBackupEligible | testauth.FlagBackupState
	})
	verified, err := svc.FinishAuthentication(authStart.ChallengeID, authResp)
	if err != nil {
		t.Fatalf("FinishAuthentication: %v", err)
	}
	if !verified.BackupState() || !verified.BackupEligible() || !verified.NeedsUpdate() {
		t.Fatalf("got BS=%v BE=%v NeedsUpdate=%v, want all true", verified.BackupState(), verified.BackupEligible(), verified.NeedsUpdate())
	}
	if changed, matched := verified.ApplyTo(&passkey); !changed || !matched {
		t.Fatalf("ApplyTo = (%v, %v), want (true, true)", changed, matched)
	}

	raw, err := json.Marshal(passkey)
	if err != nil {
		t.Fatalf("marshal passkey: %v", err)
	}
	var saved webauthn.Passkey
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatalf("unmarshal passkey: %v", err)
	}

	nextStart, err := svc.BeginAuthentication(enrolled.UserID, []webauthn.Passkey{saved})
	if err != nil {
		t.Fatalf("BeginAuthentication(next): %v", err)
	}
	nextResp := auth.AssertionWith(nextStart.Options, 0, func(d *testauth.CeremonyData) {
		d.Flags |= testauth.FlagBackupEligible | testauth.FlagBackupState
	})
	nextVerified, err := svc.FinishAuthentication(nextStart.ChallengeID, nextResp)
	if err != nil {
		t.Fatalf("FinishAuthentication(next): %v", err)
	}
	if nextVerified.NeedsUpdate() {
		t.Fatal("expected NeedsUpdate=false after backup state persisted")
	}
}

func TestCrossCeremonyChallengeTakeConsumesAndReturnsNotFound(t *testing.T) {
	svc := mustService(t)
	start, err := svc.BeginRegistration(uuid.New(), "alice", "Alice", nil)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}

	// Probing a registration challenge at FinishAuthentication must fail with
	// ErrChallengeNotFound and consume the challenge.
	if _, err := svc.FinishAuthentication(start.ChallengeID, []byte(`{}`)); !errors.Is(err, webauthn.ErrChallengeNotFound) {
		t.Fatalf("cross-ceremony FinishAuthentication = %v, want ErrChallengeNotFound", err)
	}
	if _, err := svc.FinishRegistration(start.ChallengeID, testauth.New(1).Register(start.Options)); !errors.Is(err, webauthn.ErrChallengeNotFound) {
		t.Fatalf("subsequent FinishRegistration = %v, want ErrChallengeNotFound", err)
	}
}

func TestRegistrationRejectsMalformedCOSEPublicKey(t *testing.T) {
	svc := mustService(t)
	marshalCBOR := func(v any) []byte {
		b, err := webauthncbor.Marshal(v)
		if err != nil {
			t.Fatalf("marshal CBOR: %v", err)
		}
		return b
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey(2048): %v", err)
	}
	var rsaExp [4]byte
	binary.BigEndian.PutUint32(rsaExp[:], uint32(rsaKey.E))
	expBytes := bytes.TrimLeft(rsaExp[:], "\x00")
	smallModulus := make([]byte, 64) // 512 bits (< Go's 1024-bit RSA minimum)
	smallModulus[0] = 0x80
	smallModulus[len(smallModulus)-1] = 0x01

	cases := []struct {
		name string
		key  []byte
	}{
		{
			name: "ES256 missing x and y coordinates",
			key:  marshalCBOR(map[int]any{1: 2, 3: -7, -1: 1}),
		},
		{
			name: "ES256 invalid curve point length",
			key:  marshalCBOR(map[int]any{1: 2, 3: -7, -1: 1, -2: []byte{1, 2, 3}, -3: []byte{4, 5, 6}}),
		},
		{
			name: "ES256 point not on P-256 curve",
			key:  marshalCBOR(map[int]any{1: 2, 3: -7, -1: 1, -2: bytes.Repeat([]byte{0xff}, 32), -3: bytes.Repeat([]byte{0xff}, 32)}),
		},
		{
			name: "RSA key declaring offered EC alg ES256",
			key:  marshalCBOR(map[int]any{1: 3, 3: -7, -1: rsaKey.N.Bytes(), -2: expBytes}),
		},
		{
			name: "RSA key below 1024-bit minimum with RS256",
			key:  marshalCBOR(map[int]any{1: 3, 3: -257, -1: smallModulus, -2: expBytes}),
		},
		{
			name: "unsupported key type with offered alg",
			key:  marshalCBOR(map[int]any{1: 99, 3: -7}),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start, err := svc.BeginRegistration(uuid.New(), "alice", "Alice", nil)
			if err != nil {
				t.Fatalf("BeginRegistration: %v", err)
			}
			bad := testauth.New(1).RegisterWith(start.Options, func(d *testauth.CeremonyData) {
				d.RawCOSEKey = tc.key
			})
			if _, err := svc.FinishRegistration(start.ChallengeID, bad); !errors.Is(err, webauthn.ErrVerificationFailed) {
				t.Fatalf("FinishRegistration(%s) = %v, want ErrVerificationFailed", tc.name, err)
			}
		})
	}

	// A valid 2048-bit RSA key declaring RS256 is accepted under none attestation.
	validRSAStart, err := svc.BeginRegistration(uuid.New(), "alice", "Alice", nil)
	if err != nil {
		t.Fatalf("BeginRegistration(valid RSA): %v", err)
	}
	validRSACOSE := marshalCBOR(map[int]any{1: 3, 3: -257, -1: rsaKey.N.Bytes(), -2: expBytes})
	validRSAReg := testauth.New(1).RegisterWith(validRSAStart.Options, func(d *testauth.CeremonyData) {
		d.RawCOSEKey = validRSACOSE
	})
	if _, err := svc.FinishRegistration(validRSAStart.ChallengeID, validRSAReg); err != nil {
		t.Fatalf("FinishRegistration(valid 2048-bit RSA): %v", err)
	}
}

func TestStatelessOptionsDoNotShareMutableState(t *testing.T) {
	svc := mustService(t)
	auth := testauth.New(1)
	enrolled := enroll(t, svc, auth)

	// Registration: mutating returned Parameters and CredentialExcludeList must not alter RegistrationState.
	regOpts, regState, err := svc.StartRegistrationStateless(enrolled.UserID, "alice", "Alice", [][]byte{enrolled.Passkey.CredID()})
	if err != nil {
		t.Fatalf("StartRegistrationStateless: %v", err)
	}
	beforeReg, err := json.Marshal(regState)
	if err != nil {
		t.Fatalf("marshal regState before: %v", err)
	}
	regOpts.Response.Parameters[0].Algorithm = -99999
	regOpts.Response.CredentialExcludeList[0].CredentialID[0] ^= 0xff
	afterReg, err := json.Marshal(regState)
	if err != nil {
		t.Fatalf("marshal regState after: %v", err)
	}
	if !bytes.Equal(beforeReg, afterReg) {
		t.Fatal("mutating RegistrationStart options mutated RegistrationState")
	}

	// Verify exclusion still rejects the original credential ID despite option mutation.
	if _, err := svc.VerifyRegistrationStateless(auth.Register(regOpts), regState); !errors.Is(err, webauthn.ErrVerificationFailed) {
		t.Fatalf("expected excluded credential to remain rejected, got %v", err)
	}

	// Targeted authentication: mutating AllowedCredentials must not alter AuthenticationState.
	authOpts, authState, err := svc.StartAuthenticationStateless([]webauthn.Passkey{enrolled.Passkey})
	if err != nil {
		t.Fatalf("StartAuthenticationStateless: %v", err)
	}
	beforeAuth, err := json.Marshal(authState)
	if err != nil {
		t.Fatalf("marshal authState before: %v", err)
	}
	authOpts.Response.AllowedCredentials[0].CredentialID[0] ^= 0xff
	afterAuth, err := json.Marshal(authState)
	if err != nil {
		t.Fatalf("marshal authState after: %v", err)
	}
	if !bytes.Equal(beforeAuth, afterAuth) {
		t.Fatal("mutating AuthenticationStart options mutated AuthenticationState")
	}

	uid := enrolled.UserID
	if _, err := svc.VerifyAuthenticationStateless(&uid, auth.Assertion(authOpts, 1), authState); err != nil {
		t.Fatalf("VerifyAuthenticationStateless after option mutation: %v", err)
	}
}

func TestStructuredLoggingRedactsStartAndStoredRecords(t *testing.T) {
	store := webauthn.NewMemoryChallengeStore(4)
	cfg, err := testauth.DefaultConfig()
	if err != nil {
		t.Fatalf("DefaultConfig: %v", err)
	}
	svc, err := webauthn.NewService(cfg, webauthn.WithStore(store), webauthn.WithClock(func() uint64 { return 100 }))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	auth := testauth.New(1)
	regStart, err := svc.BeginRegistration(uuid.New(), "alice", "Alice", nil)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	storedReg, ok, err := store.TakeRegistration(regStart.ChallengeID)
	if err != nil || !ok {
		t.Fatalf("TakeRegistration = (%v, %v)", ok, err)
	}
	// Complete registration via stateless to get a passkey for auth records.
	passkey, err := svc.VerifyRegistrationStateless(auth.Register(regStart.Options), storedReg.State)
	if err != nil {
		t.Fatalf("VerifyRegistrationStateless: %v", err)
	}
	authStart, err := svc.BeginAuthentication(storedReg.UserID, []webauthn.Passkey{passkey})
	if err != nil {
		t.Fatalf("BeginAuthentication: %v", err)
	}
	storedAuth, ok, err := store.TakeAuthentication(authStart.ChallengeID)
	if err != nil || !ok {
		t.Fatalf("TakeAuthentication = (%v, %v)", ok, err)
	}
	discStart, err := svc.BeginDiscoverableAuthentication()
	if err != nil {
		t.Fatalf("BeginDiscoverableAuthentication: %v", err)
	}
	storedDisc, ok, err := store.TakeDiscoverable(discStart.ChallengeID)
	if err != nil || !ok {
		t.Fatalf("TakeDiscoverable = (%v, %v)", ok, err)
	}

	secrets := []string{
		regStart.ChallengeID.Value(),
		regStart.Options.Response.Challenge.String(),
		authStart.ChallengeID.Value(),
		authStart.Options.Response.Challenge.String(),
		discStart.ChallengeID.Value(),
		discStart.Options.Response.Challenge.String(),
	}

	for _, tc := range []struct {
		name    string
		handler func(*bytes.Buffer) slog.Handler
	}{
		{"TextHandler", func(b *bytes.Buffer) slog.Handler { return slog.NewTextHandler(b, nil) }},
		{"JSONHandler", func(b *bytes.Buffer) slog.Handler { return slog.NewJSONHandler(b, nil) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(tc.handler(&buf))
			logger.Info("webauthn",
				"reg_start", regStart,
				"auth_start", authStart,
				"disc_start", discStart,
				"stored_reg", storedReg,
				"stored_auth", storedAuth,
				"stored_disc", storedDisc,
			)
			out := buf.String()
			for _, secret := range secrets {
				if secret == "" {
					t.Fatal("empty secret in test")
				}
				if strings.Contains(out, secret) {
					t.Fatalf("%s leaked secret %q in %s", tc.name, secret, out)
				}
			}
		})
	}

	// Explicit JSON marshaling for transport and persistence remains intact.
	regWire, err := json.Marshal(regStart)
	if err != nil || !strings.Contains(string(regWire), regStart.ChallengeID.Value()) {
		t.Fatalf("json.Marshal(RegistrationStart) failed or omitted challenge_id: %v", err)
	}
	storedWire, err := json.Marshal(storedReg)
	if err != nil || !strings.Contains(string(storedWire), regStart.Options.Response.Challenge.String()) {
		t.Fatalf("json.Marshal(StoredRegistration) failed or omitted challenge: %v", err)
	}
}

func TestRejectsCrossOriginNullAndEmptyUserHandle(t *testing.T) {
	svc := mustService(t)
	auth := testauth.New(1)

	// crossOrigin: null rejected on registration.
	regStart, err := svc.BeginRegistration(uuid.New(), "alice", "Alice", nil)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	badReg := auth.RegisterWith(regStart.Options, func(d *testauth.CeremonyData) {
		ch := base64.RawURLEncoding.EncodeToString(d.Challenge)
		d.RawClientData = []byte(fmt.Sprintf(`{"type":"webauthn.create","challenge":%q,"origin":%q,"crossOrigin":null}`, ch, d.Origin))
	})
	if _, err := svc.FinishRegistration(regStart.ChallengeID, badReg); !errors.Is(err, webauthn.ErrVerificationFailed) {
		t.Fatalf("registration crossOrigin:null = %v, want ErrVerificationFailed", err)
	}

	enrolled := enroll(t, svc, auth)

	// crossOrigin: null rejected on authentication.
	authStart, err := svc.BeginAuthentication(enrolled.UserID, []webauthn.Passkey{enrolled.Passkey})
	if err != nil {
		t.Fatalf("BeginAuthentication: %v", err)
	}
	badAuth := auth.AssertionWith(authStart.Options, 1, func(d *testauth.CeremonyData) {
		ch := base64.RawURLEncoding.EncodeToString(d.Challenge)
		d.RawClientData = []byte(fmt.Sprintf(`{"type":"webauthn.get","challenge":%q,"origin":%q,"crossOrigin":null}`, ch, d.Origin))
	})
	if _, err := svc.FinishAuthentication(authStart.ChallengeID, badAuth); !errors.Is(err, webauthn.ErrVerificationFailed) {
		t.Fatalf("authentication crossOrigin:null = %v, want ErrVerificationFailed", err)
	}

	// Present empty string "" userHandle rejected on targeted auth with expected userID.
	authStart, err = svc.BeginAuthentication(enrolled.UserID, []webauthn.Passkey{enrolled.Passkey})
	if err != nil {
		t.Fatalf("BeginAuthentication(empty handle): %v", err)
	}
	var doc map[string]any
	_ = json.Unmarshal(auth.Assertion(authStart.Options, 1), &doc)
	doc["response"].(map[string]any)["userHandle"] = ""
	emptyHandleRaw, _ := json.Marshal(doc)
	if _, err := svc.FinishAuthentication(authStart.ChallengeID, emptyHandleRaw); !errors.Is(err, webauthn.ErrVerificationFailed) {
		t.Fatalf("targeted empty userHandle = %v, want ErrVerificationFailed", err)
	}

	// Present empty string "" userHandle is also rejected on stateless targeted auth when userID is nil.
	nilOpts, nilState, err := svc.StartAuthenticationStateless([]webauthn.Passkey{enrolled.Passkey})
	if err != nil {
		t.Fatalf("StartAuthenticationStateless(nil empty handle): %v", err)
	}
	var nilDoc map[string]any
	_ = json.Unmarshal(auth.Assertion(nilOpts, 1), &nilDoc)
	nilDoc["response"].(map[string]any)["userHandle"] = ""
	nilEmptyRaw, _ := json.Marshal(nilDoc)
	if _, err := svc.VerifyAuthenticationStateless(nil, nilEmptyRaw, nilState); !errors.Is(err, webauthn.ErrVerificationFailed) {
		t.Fatalf("stateless nil userID with empty userHandle = %v, want ErrVerificationFailed", err)
	}

	// Omitted userHandle and null userHandle remain accepted on targeted auth.
	for _, tc := range []struct {
		name   string
		mutate func(resp map[string]any)
	}{
		{"omitted", func(resp map[string]any) { delete(resp, "userHandle") }},
		{"null", func(resp map[string]any) { resp["userHandle"] = nil }},
	} {
		t.Run("userHandle/"+tc.name, func(t *testing.T) {
			s, err := svc.BeginAuthentication(enrolled.UserID, []webauthn.Passkey{enrolled.Passkey})
			if err != nil {
				t.Fatalf("BeginAuthentication: %v", err)
			}
			var d map[string]any
			_ = json.Unmarshal(auth.Assertion(s.Options, 2), &d)
			tc.mutate(d["response"].(map[string]any))
			raw, _ := json.Marshal(d)
			if _, err := svc.FinishAuthentication(s.ChallengeID, raw); err != nil {
				t.Fatalf("targeted %s userHandle: %v", tc.name, err)
			}
		})
	}
}
