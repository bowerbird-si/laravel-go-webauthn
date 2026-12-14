package webauthn

import (
	"errors"
	"io"
	"testing"

	"github.com/google/uuid"
)

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) {
	return 0, io.ErrUnexpectedEOF
}

func TestRandomnessUnavailable(t *testing.T) {
	orig := randReader
	randReader = failingReader{}
	t.Cleanup(func() { randReader = orig })

	if _, err := generateChallengeID(); !errors.Is(err, ErrRandomnessUnavailable) {
		t.Fatalf("generateChallengeID = %v, want ErrRandomnessUnavailable", err)
	}
}

func TestNilReceiversAndZeroValuesFailClosed(t *testing.T) {
	var nilSvc *Service
	if _, err := nilSvc.BeginRegistration(uuid.New(), "alice", "Alice", nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nilSvc.BeginRegistration = %v, want ErrInvalidConfig", err)
	}
	if _, err := nilSvc.FinishRegistration(ChallengeID{}, nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nilSvc.FinishRegistration = %v, want ErrInvalidConfig", err)
	}
	if _, err := nilSvc.BeginAuthentication(uuid.New(), nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nilSvc.BeginAuthentication = %v, want ErrInvalidConfig", err)
	}
	if _, err := nilSvc.FinishAuthentication(ChallengeID{}, nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nilSvc.FinishAuthentication = %v, want ErrInvalidConfig", err)
	}
	if _, err := nilSvc.BeginDiscoverableAuthentication(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nilSvc.BeginDiscoverableAuthentication = %v, want ErrInvalidConfig", err)
	}
	if _, err := nilSvc.FinishDiscoverableAuthentication(ChallengeID{}, nil, nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nilSvc.FinishDiscoverableAuthentication = %v, want ErrInvalidConfig", err)
	}
	if _, _, err := nilSvc.IdentifyDiscoverable(nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nilSvc.IdentifyDiscoverable = %v, want ErrInvalidConfig", err)
	}

	var nilStore *MemoryChallengeStore
	id, err := ParseChallengeID("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	if err != nil {
		t.Fatalf("ParseChallengeID: %v", err)
	}
	if err := nilStore.InsertRegistration(id, StoredRegistration{ExpiresAtUnixSecs: 200}, 100); !errors.Is(err, ErrChallengeStoreUnavailable) {
		t.Fatalf("nilStore.InsertRegistration = %v, want ErrChallengeStoreUnavailable", err)
	}
	if _, _, err := nilStore.TakeRegistration(id); !errors.Is(err, ErrChallengeStoreUnavailable) {
		t.Fatalf("nilStore.TakeRegistration = %v, want ErrChallengeStoreUnavailable", err)
	}

	// Duplicate ID overwrite must be rejected.
	store := NewMemoryChallengeStore(4)
	if err := store.InsertRegistration(id, StoredRegistration{ExpiresAtUnixSecs: 200}, 100); err != nil {
		t.Fatalf("first insert: %v", err)
	}
	if err := store.InsertRegistration(id, StoredRegistration{ExpiresAtUnixSecs: 200}, 100); !errors.Is(err, ErrChallengeStoreUnavailable) {
		t.Fatalf("duplicate insert = %v, want ErrChallengeStoreUnavailable", err)
	}

	// Zero ChallengeID marshal must fail.
	if _, err := (ChallengeID{}).MarshalJSON(); !errors.Is(err, ErrInvalidChallengeID) {
		t.Fatalf("zero ChallengeID MarshalJSON = %v, want ErrInvalidChallengeID", err)
	}
	if _, err := (ChallengeID{}).MarshalText(); !errors.Is(err, ErrInvalidChallengeID) {
		t.Fatalf("zero ChallengeID MarshalText = %v, want ErrInvalidChallengeID", err)
	}

	// ApplyTo nil or mismatched passkey returns (false, false).
	a := VerifiedAssertion{credID: []byte{1, 2, 3}, counter: 5}
	if changed, matched := a.ApplyTo(nil); changed || matched {
		t.Fatalf("ApplyTo(nil) = (%v, %v), want (false, false)", changed, matched)
	}
	var other Passkey
	other.cred.ID = []byte{9, 9, 9}
	if changed, matched := a.ApplyTo(&other); changed || matched {
		t.Fatalf("ApplyTo(other) = (%v, %v), want (false, false)", changed, matched)
	}
}
