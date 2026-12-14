package webauthn_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/bowerbird-si/laravel-go-webauthn"
	"github.com/bowerbird-si/laravel-go-webauthn/internal/testauth"
)

const (
	fuzzFirstID  = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	fuzzSecondID = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
)

func FuzzFinishRegistration(f *testing.F) {
	cfg, err := testauth.DefaultConfig()
	if err != nil {
		f.Fatalf("DefaultConfig: %v", err)
	}
	baseSvc, err := webauthn.NewService(cfg, webauthn.WithClock(func() uint64 { return 100 }))
	if err != nil {
		f.Fatalf("NewService: %v", err)
	}
	userID := uuid.MustParse("11111111-2222-3333-4444-555555555555")
	regOpts, fixedState, err := baseSvc.StartRegistrationStateless(userID, "alice", "Alice", nil)
	if err != nil {
		f.Fatalf("StartRegistrationStateless: %v", err)
	}
	validReg := testauth.New(1).Register(regOpts)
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
			UserID:            userID,
			State:             fixedState,
			ExpiresAtUnixSecs: 400,
		}, 100); err != nil {
			t.Fatalf("InsertRegistration: %v", err)
		}

		// Compare stateful and stateless verification against the identical pending state.
		_, statelessErr := svc.VerifyRegistrationStateless(data, fixedState)
		_, statefulErr := svc.FinishRegistration(cid, data)
		if (statelessErr == nil) != (statefulErr == nil) {
			t.Fatalf("parity mismatch: stateless=%v stateful=%v", statelessErr, statefulErr)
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
	auth := testauth.New(1)
	userID := uuid.MustParse("11111111-2222-3333-4444-555555555555")
	regOpts, regState, err := baseSvc.StartRegistrationStateless(userID, "alice", "Alice", nil)
	if err != nil {
		f.Fatalf("StartRegistrationStateless: %v", err)
	}
	passkey, err := baseSvc.VerifyRegistrationStateless(auth.Register(regOpts), regState)
	if err != nil {
		f.Fatalf("VerifyRegistrationStateless: %v", err)
	}

	authOpts, fixedAuthState, err := baseSvc.StartAuthenticationStateless([]webauthn.Passkey{passkey})
	if err != nil {
		f.Fatalf("StartAuthenticationStateless: %v", err)
	}
	discOpts, fixedDiscState, err := baseSvc.StartDiscoverableStateless()
	if err != nil {
		f.Fatalf("StartDiscoverableStateless: %v", err)
	}
	validTargeted := auth.Assertion(authOpts, 1)
	validDisc := auth.Assertion(discOpts, 2)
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
			UserID:            userID,
			State:             fixedAuthState,
			ExpiresAtUnixSecs: 400,
		}, 100); err != nil {
			t.Fatalf("InsertAuthentication: %v", err)
		}
		uid := userID
		_, statelessAuthErr := svc.VerifyAuthenticationStateless(&uid, data, fixedAuthState)
		_, statefulAuthErr := svc.FinishAuthentication(cidA, data)
		if (statelessAuthErr == nil) != (statefulAuthErr == nil) {
			t.Fatalf("targeted parity mismatch: stateless=%v stateful=%v", statelessAuthErr, statefulAuthErr)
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
		lookup := func(user uuid.UUID, cred []byte) (webauthn.Passkey, bool) {
			if user == userID && bytes.Equal(cred, passkey.CredID()) {
				return passkey.Clone(), true
			}
			return webauthn.Passkey{}, false
		}
		_, statelessDiscErr := svc.VerifyDiscoverableStateless(data, fixedDiscState, lookup)
		_, statefulDiscErr := svc.FinishDiscoverableAuthentication(cidD, data, lookup)
		if (statelessDiscErr == nil) != (statefulDiscErr == nil) {
			t.Fatalf("discoverable parity mismatch: stateless=%v stateful=%v", statelessDiscErr, statefulDiscErr)
		}
		if _, replayErr := svc.FinishDiscoverableAuthentication(cidD, data, lookup); !errors.Is(replayErr, webauthn.ErrChallengeNotFound) {
			t.Fatalf("discoverable replay err = %v, want ErrChallengeNotFound", replayErr)
		}
	})
}

func FuzzChallengeStoreAndConfig(f *testing.F) {
	svc, err := testauth.DefaultService()
	if err != nil {
		f.Fatalf("DefaultService: %v", err)
	}
	_, regState, err := svc.StartRegistrationStateless(uuid.New(), "alice", "Alice", nil)
	if err != nil {
		f.Fatalf("StartRegistrationStateless: %v", err)
	}

	makeSeed := func(now, expires, later uint64, tail string) []byte {
		buf := make([]byte, 24+len(tail))
		binary.LittleEndian.PutUint64(buf[0:8], now)
		binary.LittleEndian.PutUint64(buf[8:16], expires)
		binary.LittleEndian.PutUint64(buf[16:24], later)
		copy(buf[24:], tail)
		return buf
	}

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
