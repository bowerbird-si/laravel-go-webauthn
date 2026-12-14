package webauthn_test

import (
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
	svc, err := testauth.DefaultService()
	if err != nil {
		f.Fatalf("DefaultService: %v", err)
	}
	start, err := svc.BeginRegistration(uuid.New(), "alice", "Alice", nil)
	if err != nil {
		f.Fatalf("BeginRegistration: %v", err)
	}
	validReg := testauth.New(1).Register(start.Options)

	f.Add(validReg)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"type":"public-key","id":"AAAA","rawId":"AAAA","response":{}}`))
	f.Add([]byte(`{"type":"invalid"}`))
	f.Add([]byte(`not json`))
	f.Add([]byte(``))

	f.Fuzz(func(t *testing.T, data []byte) {
		regStart, err := svc.BeginRegistration(uuid.New(), "alice", "Alice", nil)
		if err != nil {
			t.Fatalf("BeginRegistration: %v", err)
		}
		_, statelessErr := svc.VerifyRegistrationStateless(data, webauthn.RegistrationState{})
		if statelessErr == nil {
			t.Fatal("zero RegistrationState must never verify")
		}
		_, err1 := svc.FinishRegistration(regStart.ChallengeID, data)
		_, err2 := svc.FinishRegistration(regStart.ChallengeID, data)
		if !errors.Is(err2, webauthn.ErrChallengeNotFound) {
			t.Fatalf("immediate replay err = %v, want ErrChallengeNotFound (first err=%v)", err2, err1)
		}
	})
}

func FuzzFinishAuthentication(f *testing.F) {
	svc, err := testauth.DefaultService()
	if err != nil {
		f.Fatalf("DefaultService: %v", err)
	}
	auth := testauth.New(1)
	regStart, err := svc.BeginRegistration(uuid.New(), "alice", "Alice", nil)
	if err != nil {
		f.Fatalf("BeginRegistration: %v", err)
	}
	enrolled, err := svc.FinishRegistration(regStart.ChallengeID, auth.Register(regStart.Options))
	if err != nil {
		f.Fatalf("FinishRegistration: %v", err)
	}
	authStart, err := svc.BeginAuthentication(enrolled.UserID, []webauthn.Passkey{enrolled.Passkey})
	if err != nil {
		f.Fatalf("BeginAuthentication: %v", err)
	}
	validAuth := auth.Assertion(authStart.Options, 1)

	f.Add(validAuth)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"type":"public-key","id":"AAAA","rawId":"AAAA","response":{"clientDataJSON":"e30"}}`))
	f.Add([]byte(`{"type":"invalid"}`))
	f.Add([]byte(`not json`))
	f.Add([]byte(``))

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = svc.IdentifyDiscoverable(data)

		tStart, err := svc.BeginAuthentication(enrolled.UserID, []webauthn.Passkey{enrolled.Passkey})
		if err != nil {
			t.Fatalf("BeginAuthentication: %v", err)
		}
		_, _ = svc.FinishAuthentication(tStart.ChallengeID, data)
		if _, err := svc.FinishAuthentication(tStart.ChallengeID, data); !errors.Is(err, webauthn.ErrChallengeNotFound) {
			t.Fatalf("targeted replay err = %v, want ErrChallengeNotFound", err)
		}

		dStart, err := svc.BeginDiscoverableAuthentication()
		if err != nil {
			t.Fatalf("BeginDiscoverableAuthentication: %v", err)
		}
		_, _ = svc.FinishDiscoverableAuthentication(dStart.ChallengeID, data, func(user uuid.UUID, cred []byte) (webauthn.Passkey, bool) {
			if user == enrolled.UserID {
				return enrolled.Passkey.Clone(), true
			}
			return webauthn.Passkey{}, false
		})
		if _, err := svc.FinishDiscoverableAuthentication(dStart.ChallengeID, data, func(uuid.UUID, []byte) (webauthn.Passkey, bool) {
			return enrolled.Passkey.Clone(), true
		}); !errors.Is(err, webauthn.ErrChallengeNotFound) {
			t.Fatalf("discoverable replay err = %v, want ErrChallengeNotFound", err)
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
