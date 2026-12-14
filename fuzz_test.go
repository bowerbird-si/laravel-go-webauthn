package webauthn_test

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/google/uuid"

	"github.com/bowerbird-si/laravel-go-webauthn"
	"github.com/bowerbird-si/laravel-go-webauthn/internal/testauth"
)

const (
	fuzzFirstID       = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	fuzzSecondID      = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
	fuzzChallengeText = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

var (
	fuzzUserID    = uuid.MustParse("11111111-2222-3333-4444-555555555555")
	fuzzChallenge = make([]byte, 32)
)

// deterministicRegistrationFixture builds a cross-process stable RegistrationState
// and matching valid registration payload so fuzz workers verify the same challenge.
func deterministicRegistrationFixture(t testing.TB, svc *webauthn.Service) (webauthn.RegistrationState, []byte) {
	t.Helper()
	opts, state, err := svc.StartRegistrationStateless(fuzzUserID, "alice", "Alice", nil)
	if err != nil {
		t.Fatalf("StartRegistrationStateless: %v", err)
	}
	rawState, err := json.Marshal(state)
	if err != nil {
		t.Fatalf("marshal RegistrationState: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(rawState, &doc); err != nil {
		t.Fatalf("unmarshal RegistrationState map: %v", err)
	}
	doc["session"].(map[string]any)["challenge"] = fuzzChallengeText
	stableRaw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("remarshal RegistrationState: %v", err)
	}
	var stableState webauthn.RegistrationState
	if err := json.Unmarshal(stableRaw, &stableState); err != nil {
		t.Fatalf("unmarshal stable RegistrationState: %v", err)
	}

	opts.Response.Challenge = protocol.URLEncodedBase64(fuzzChallenge)
	validReg := testauth.New(1).Register(opts)
	return stableState, validReg
}

func deterministicAuthFixtures(t testing.TB, svc *webauthn.Service) (webauthn.Passkey, webauthn.AuthenticationState, []byte, webauthn.DiscoverableState, []byte) {
	t.Helper()
	regState, validReg := deterministicRegistrationFixture(t, svc)
	passkey, err := svc.VerifyRegistrationStateless(validReg, regState)
	if err != nil {
		t.Fatalf("VerifyRegistrationStateless(seed): %v", err)
	}

	auth := testauth.New(1)
	// Seed authenticator's userHandle to match fuzzUserID.
	regOpts, _, err := svc.StartRegistrationStateless(fuzzUserID, "alice", "Alice", nil)
	if err != nil {
		t.Fatalf("StartRegistrationStateless(handle): %v", err)
	}
	_ = auth.Register(regOpts)

	authOpts, authState, err := svc.StartAuthenticationStateless([]webauthn.Passkey{passkey})
	if err != nil {
		t.Fatalf("StartAuthenticationStateless: %v", err)
	}
	rawAuth, _ := json.Marshal(authState)
	var authDoc map[string]any
	_ = json.Unmarshal(rawAuth, &authDoc)
	authDoc["session"].(map[string]any)["challenge"] = fuzzChallengeText
	stableAuthRaw, _ := json.Marshal(authDoc)
	var stableAuth webauthn.AuthenticationState
	if err := json.Unmarshal(stableAuthRaw, &stableAuth); err != nil {
		t.Fatalf("unmarshal stable AuthenticationState: %v", err)
	}
	authOpts.Response.Challenge = protocol.URLEncodedBase64(fuzzChallenge)
	validTargeted := auth.Assertion(authOpts, 1)

	discOpts, discState, err := svc.StartDiscoverableStateless()
	if err != nil {
		t.Fatalf("StartDiscoverableStateless: %v", err)
	}
	rawDisc, _ := json.Marshal(discState)
	var discDoc map[string]any
	_ = json.Unmarshal(rawDisc, &discDoc)
	discDoc["session"].(map[string]any)["challenge"] = fuzzChallengeText
	stableDiscRaw, _ := json.Marshal(discDoc)
	var stableDisc webauthn.DiscoverableState
	if err := json.Unmarshal(stableDiscRaw, &stableDisc); err != nil {
		t.Fatalf("unmarshal stable DiscoverableState: %v", err)
	}
	discOpts.Response.Challenge = protocol.URLEncodedBase64(fuzzChallenge)
	validDisc := auth.Assertion(discOpts, 2)

	return passkey, stableAuth, validTargeted, stableDisc, validDisc
}

func FuzzFinishRegistration(f *testing.F) {
	cfg, err := testauth.DefaultConfig()
	if err != nil {
		f.Fatalf("DefaultConfig: %v", err)
	}
	baseSvc, err := webauthn.NewService(cfg, webauthn.WithClock(func() uint64 { return 100 }))
	if err != nil {
		f.Fatalf("NewService: %v", err)
	}
	fixedState, validReg := deterministicRegistrationFixture(f, baseSvc)
	// Confirm the deterministic valid seed actually reaches successful verification.
	if _, err := baseSvc.VerifyRegistrationStateless(validReg, fixedState); err != nil {
		f.Fatalf("deterministic valid registration seed failed: %v", err)
	}
	cid, err := webauthn.ParseChallengeID(fuzzFirstID)
	if err != nil {
		f.Fatalf("ParseChallengeID: %v", err)
	}

	f.Add(validReg)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"type":"public-key","id":"AAAA","rawId":"AAAA","response":{}}`))
	f.Add([]byte(`{"type":"invalid"}`))
	f.Add([]byte(`not json`))
	f.Add([]byte(``))

	f.Fuzz(func(t *testing.T, data []byte) {
		store := webauthn.NewMemoryChallengeStore(2)
		svc, err := webauthn.NewService(cfg, webauthn.WithStore(store), webauthn.WithClock(func() uint64 { return 100 }))
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		if err := store.InsertRegistration(cid, webauthn.StoredRegistration{
			UserID:            fuzzUserID,
			State:             fixedState,
			ExpiresAtUnixSecs: 400,
		}, 100); err != nil {
			t.Fatalf("InsertRegistration: %v", err)
		}

		// Compare stateful and stateless verification against the identical deterministic state.
		_, statelessErr := svc.VerifyRegistrationStateless(data, fixedState)
		_, statefulErr := svc.FinishRegistration(cid, data)
		if (statelessErr == nil) != (statefulErr == nil) {
			t.Fatalf("parity mismatch: stateless=%v stateful=%v", statelessErr, statefulErr)
		}
		if bytes.Equal(data, validReg) && (statelessErr != nil || statefulErr != nil) {
			t.Fatalf("valid registration seed failed: stateless=%v stateful=%v", statelessErr, statefulErr)
		}
		if _, replayErr := svc.FinishRegistration(cid, data); !errors.Is(replayErr, webauthn.ErrChallengeNotFound) {
			t.Fatalf("immediate replay err = %v, want ErrChallengeNotFound", replayErr)
		}
	})
}

func FuzzFinishAuthentication(f *testing.F) {
	cfg, err := testauth.DefaultConfig()
	if err != nil {
		f.Fatalf("DefaultConfig: %v", err)
	}
	baseSvc, err := webauthn.NewService(cfg, webauthn.WithClock(func() uint64 { return 100 }))
	if err != nil {
		f.Fatalf("NewService: %v", err)
	}
	passkey, fixedAuthState, validTargeted, fixedDiscState, validDisc := deterministicAuthFixtures(f, baseSvc)
	lookupSeed := func(user uuid.UUID, cred []byte) (webauthn.Passkey, bool) {
		if user == fuzzUserID && bytes.Equal(cred, passkey.CredID()) {
			return passkey.Clone(), true
		}
		return webauthn.Passkey{}, false
	}
	// Confirm both deterministic valid seeds reach successful verification.
	uidSeed := fuzzUserID
	if _, err := baseSvc.VerifyAuthenticationStateless(&uidSeed, validTargeted, fixedAuthState); err != nil {
		f.Fatalf("deterministic valid targeted seed failed: %v", err)
	}
	if _, err := baseSvc.VerifyDiscoverableStateless(validDisc, fixedDiscState, lookupSeed); err != nil {
		f.Fatalf("deterministic valid discoverable seed failed: %v", err)
	}

	cidA, _ := webauthn.ParseChallengeID(fuzzFirstID)
	cidD, _ := webauthn.ParseChallengeID(fuzzSecondID)

	f.Add(validTargeted)
	f.Add(validDisc)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"type":"public-key","id":"AAAA","rawId":"AAAA","response":{"clientDataJSON":"e30"}}`))
	f.Add([]byte(`not json`))
	f.Add([]byte(``))

	f.Fuzz(func(t *testing.T, data []byte) {
		store := webauthn.NewMemoryChallengeStore(4)
		svc, err := webauthn.NewService(cfg, webauthn.WithStore(store), webauthn.WithClock(func() uint64 { return 100 }))
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}

		_, _, _ = svc.IdentifyDiscoverable(data)

		if err := store.InsertAuthentication(cidA, webauthn.StoredAuthentication{
			UserID:            fuzzUserID,
			State:             fixedAuthState,
			ExpiresAtUnixSecs: 400,
		}, 100); err != nil {
			t.Fatalf("InsertAuthentication: %v", err)
		}
		uid := fuzzUserID
		_, statelessAuthErr := svc.VerifyAuthenticationStateless(&uid, data, fixedAuthState)
		_, statefulAuthErr := svc.FinishAuthentication(cidA, data)
		if (statelessAuthErr == nil) != (statefulAuthErr == nil) {
			t.Fatalf("targeted parity mismatch: stateless=%v stateful=%v", statelessAuthErr, statefulAuthErr)
		}
		if bytes.Equal(data, validTargeted) && (statelessAuthErr != nil || statefulAuthErr != nil) {
			t.Fatalf("valid targeted seed failed: stateless=%v stateful=%v", statelessAuthErr, statefulAuthErr)
		}
		if _, replayErr := svc.FinishAuthentication(cidA, data); !errors.Is(replayErr, webauthn.ErrChallengeNotFound) {
			t.Fatalf("targeted replay err = %v, want ErrChallengeNotFound", replayErr)
		}

		if err := store.InsertDiscoverable(cidD, webauthn.StoredDiscoverableAuthentication{
			State:             fixedDiscState,
			ExpiresAtUnixSecs: 400,
		}, 100); err != nil {
			t.Fatalf("InsertDiscoverable: %v", err)
		}
		_, statelessDiscErr := svc.VerifyDiscoverableStateless(data, fixedDiscState, lookupSeed)
		_, statefulDiscErr := svc.FinishDiscoverableAuthentication(cidD, data, lookupSeed)
		if (statelessDiscErr == nil) != (statefulDiscErr == nil) {
			t.Fatalf("discoverable parity mismatch: stateless=%v stateful=%v", statelessDiscErr, statefulDiscErr)
		}
		if bytes.Equal(data, validDisc) && (statelessDiscErr != nil || statefulDiscErr != nil) {
			t.Fatalf("valid discoverable seed failed: stateless=%v stateful=%v", statelessDiscErr, statefulDiscErr)
		}
		if _, replayErr := svc.FinishDiscoverableAuthentication(cidD, data, lookupSeed); !errors.Is(replayErr, webauthn.ErrChallengeNotFound) {
			t.Fatalf("discoverable replay err = %v, want ErrChallengeNotFound", replayErr)
		}
	})
}

func FuzzChallengeStoreAndConfig(f *testing.F) {
	svc, err := testauth.DefaultService()
	if err != nil {
		f.Fatalf("DefaultService: %v", err)
	}
	regState, _ := deterministicRegistrationFixture(f, svc)

	makeSeed := func(now, expires, later uint64, tail string) []byte {
		buf := make([]byte, 24+len(tail))
		binary.LittleEndian.PutUint64(buf[0:8], now)
		binary.LittleEndian.PutUint64(buf[8:16], expires)
		binary.LittleEndian.PutUint64(buf[16:24], later)
		copy(buf[24:], tail)
		return buf
	}

	_ = base64.RawURLEncoding.EncodeToString(fuzzChallenge)
	f.Add(makeSeed(100, 200, 150, fuzzFirstID+"|example.com|https://example.com"))
	f.Add(makeSeed(100, 100, 100, "invalid|localhost|http://localhost:3000"))
	f.Add(makeSeed(100, 150, 200, fuzzSecondID+"|127.0.0.1|http://127.0.0.1"))
	f.Add(makeSeed(math.MaxUint64, math.MaxUint64, math.MaxUint64, "|example.com|https://other.example.com"))
	f.Add(makeSeed(0, 1, 0, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB|example.com|https://example.com/path"))
	f.Add([]byte{})

	firstDefault, _ := webauthn.ParseChallengeID(fuzzFirstID)
	secondDefault, _ := webauthn.ParseChallengeID(fuzzSecondID)

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 24 {
			return
		}
		now := binary.LittleEndian.Uint64(data[0:8])
		expires := binary.LittleEndian.Uint64(data[8:16])
		later := binary.LittleEndian.Uint64(data[16:24])
		parts := strings.SplitN(string(data[24:]), "|", 3)
		var token, rpID, origin string
		if len(parts) > 0 {
			token = parts[0]
		}
		if len(parts) > 1 {
			rpID = parts[1]
		}
		if len(parts) > 2 {
			origin = parts[2]
		}

		first, err := webauthn.ParseChallengeID(token)
		if err != nil {
			first = firstDefault
		}
		second := secondDefault
		if first.Value() == fuzzSecondID {
			second = firstDefault
		}

		// Verify duplicate-ID overwrite rejection when store has spare capacity.
		if expires > now {
			dupStore := webauthn.NewMemoryChallengeStore(2)
			rec := webauthn.StoredRegistration{UserID: uuid.Nil, State: regState, ExpiresAtUnixSecs: expires}
			if err := dupStore.InsertRegistration(first, rec, now); err != nil {
				t.Fatalf("dupStore first insert: %v", err)
			}
			if err := dupStore.InsertRegistration(first, rec, now); !errors.Is(err, webauthn.ErrChallengeStoreUnavailable) {
				t.Fatalf("dupStore overwrite = %v, want ErrChallengeStoreUnavailable", err)
			}
		}

		store := webauthn.NewMemoryChallengeStore(1)
		pending := webauthn.StoredRegistration{
			UserID:            uuid.Nil,
			State:             regState,
			ExpiresAtUnixSecs: expires,
		}
		inserted := store.InsertRegistration(first, pending, now)
		if (inserted == nil) != (expires > now) {
			t.Fatalf("InsertRegistration(now=%d, expires=%d) = %v", now, expires, inserted)
		}

		if later < now {
			later = now
		}
		nextExpires := later + 1
		if later == math.MaxUint64 {
			nextExpires = math.MaxUint64
		}
		nextPending := pending
		nextPending.ExpiresAtUnixSecs = nextExpires
		nextErr := store.InsertRegistration(second, nextPending, later)

		switch {
		case later == math.MaxUint64:
			if !errors.Is(nextErr, webauthn.ErrChallengeExpired) {
				t.Fatalf("MaxUint64 insert = %v, want ErrChallengeExpired", nextErr)
			}
			_, ok, err := store.TakeRegistration(first)
			if err != nil || ok != (expires > now) {
				t.Fatalf("TakeRegistration(first) = (%v, %v), want (%v, nil)", ok, err, expires > now)
			}
		case expires > later:
			if !errors.Is(nextErr, webauthn.ErrChallengeStoreFull) {
				t.Fatalf("full store insert = %v, want ErrChallengeStoreFull", nextErr)
			}
			if _, ok, err := store.TakeRegistration(first); err != nil || !ok {
				t.Fatalf("TakeRegistration(first) = (%v, %v), want (true, nil)", ok, err)
			}
		default:
			if nextErr != nil {
				t.Fatalf("expected sweep insert to succeed, got %v", nextErr)
			}
			if _, ok, err := store.TakeRegistration(first); err != nil || ok {
				t.Fatalf("swept first still present: (%v, %v)", ok, err)
			}
			if _, ok, err := store.TakeRegistration(second); err != nil || !ok {
				t.Fatalf("second missing: (%v, %v)", ok, err)
			}
		}

		if _, ok, err := store.TakeRegistration(first); err != nil || ok {
			t.Fatalf("first still present on replay: (%v, %v)", ok, err)
		}
		if _, ok, err := store.TakeRegistration(second); err != nil || ok {
			t.Fatalf("second still present on replay: (%v, %v)", ok, err)
		}

		_, _ = webauthn.NewConfig(
			rpID,
			origin,
			webauthn.WithChallengeTTL(time.Duration(now%1000)*time.Second),
			webauthn.WithMaxPendingChallenges(int(expires%2_000_000)),
		)
	})
}
