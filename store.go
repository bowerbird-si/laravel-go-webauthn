package webauthn

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"sync"

	"github.com/google/uuid"
)

const challengeIDRedacted = "ChallengeID([REDACTED])"

// randReader is overridden in tests to verify ErrRandomnessUnavailable.
var randReader io.Reader = rand.Reader

// ChallengeID is an opaque, canonical 43-character unpadded base64url token
// generated from 32 cryptographically random bytes.
//
// Treat ChallengeID as a secret and bind it to the initiating browser session.
// All formatting and logging methods render ChallengeID([REDACTED]); call
// [ChallengeID.Value] when serializing or persisting the token explicitly.
type ChallengeID struct {
	value string
}

// ParseChallengeID validates a canonical 32-byte unpadded base64url challenge ID.
func ParseChallengeID(raw string) (ChallengeID, error) {
	if err := validateChallengeID(raw); err != nil {
		return ChallengeID{}, err
	}
	return ChallengeID{value: raw}, nil
}

func generateChallengeID() (ChallengeID, error) {
	var buf [32]byte
	if _, err := io.ReadFull(randReader, buf[:]); err != nil {
		return ChallengeID{}, ErrRandomnessUnavailable
	}
	return ChallengeID{value: base64.RawURLEncoding.EncodeToString(buf[:])}, nil
}

func validateChallengeID(raw string) error {
	if len(raw) != 43 {
		return ErrInvalidChallengeID
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil || len(decoded) != 32 {
		return ErrInvalidChallengeID
	}
	if base64.RawURLEncoding.EncodeToString(decoded) != raw {
		return ErrInvalidChallengeID
	}
	return nil
}

// Value returns the canonical unpadded base64url string for transport or persistence.
func (id ChallengeID) Value() string {
	return id.value
}

// IsZero reports whether id is the zero value.
func (id ChallengeID) IsZero() bool {
	return id.value == ""
}

// String redacts the challenge ID.
func (id ChallengeID) String() string {
	return challengeIDRedacted
}

// GoString redacts the challenge ID.
func (id ChallengeID) GoString() string {
	return challengeIDRedacted
}

// Format redacts the challenge ID for all fmt verbs.
func (id ChallengeID) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, challengeIDRedacted)
}

// LogValue redacts the challenge ID in structured logs.
func (id ChallengeID) LogValue() slog.Value {
	return slog.StringValue(challengeIDRedacted)
}

// MarshalJSON encodes the canonical challenge ID as a JSON string.
func (id ChallengeID) MarshalJSON() ([]byte, error) {
	if err := validateChallengeID(id.value); err != nil {
		return nil, err
	}
	return json.Marshal(id.value)
}

// UnmarshalJSON decodes and validates a canonical challenge ID JSON string.
func (id *ChallengeID) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return ErrInvalidChallengeID
	}
	parsed, err := ParseChallengeID(raw)
	if err != nil {
		return err
	}
	*id = parsed
	return nil
}

// MarshalText encodes the canonical challenge ID as text.
func (id ChallengeID) MarshalText() ([]byte, error) {
	if err := validateChallengeID(id.value); err != nil {
		return nil, err
	}
	return []byte(id.value), nil
}

// UnmarshalText decodes and validates a canonical challenge ID from text.
func (id *ChallengeID) UnmarshalText(text []byte) error {
	parsed, err := ParseChallengeID(string(text))
	if err != nil {
		return err
	}
	*id = parsed
	return nil
}

// StoredRegistration is a pending registration record for trusted server-side storage.
type StoredRegistration struct {
	UserID            uuid.UUID         `json:"user_id"`
	State             RegistrationState `json:"state"`
	ExpiresAtUnixSecs uint64            `json:"expires_at_unix_secs"`
}

// String redacts confidential registration state.
func (s StoredRegistration) String() string {
	return fmt.Sprintf("StoredRegistration{state: RegistrationState([REDACTED]), expires_at_unix_secs: %d}", s.ExpiresAtUnixSecs)
}

// GoString redacts confidential registration state.
func (s StoredRegistration) GoString() string { return s.String() }

// Format redacts confidential registration state for all fmt verbs.
func (s StoredRegistration) Format(st fmt.State, _ rune) {
	_, _ = io.WriteString(st, s.String())
}

// LogValue redacts confidential registration state for both TextHandler and JSONHandler.
func (s StoredRegistration) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("state", "RegistrationState([REDACTED])"),
		slog.Uint64("expires_at_unix_secs", s.ExpiresAtUnixSecs),
	)
}

// StoredAuthentication is a pending authentication record for trusted server-side storage.
type StoredAuthentication struct {
	UserID            uuid.UUID           `json:"user_id"`
	State             AuthenticationState `json:"state"`
	ExpiresAtUnixSecs uint64              `json:"expires_at_unix_secs"`
}

// String redacts confidential authentication state.
func (s StoredAuthentication) String() string {
	return fmt.Sprintf("StoredAuthentication{state: AuthenticationState([REDACTED]), expires_at_unix_secs: %d}", s.ExpiresAtUnixSecs)
}

// GoString redacts confidential authentication state.
func (s StoredAuthentication) GoString() string { return s.String() }

// Format redacts confidential authentication state for all fmt verbs.
func (s StoredAuthentication) Format(st fmt.State, _ rune) {
	_, _ = io.WriteString(st, s.String())
}

// LogValue redacts confidential authentication state for both TextHandler and JSONHandler.
func (s StoredAuthentication) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("state", "AuthenticationState([REDACTED])"),
		slog.Uint64("expires_at_unix_secs", s.ExpiresAtUnixSecs),
	)
}

// StoredDiscoverableAuthentication is a pending discoverable authentication
// record for trusted server-side storage.
type StoredDiscoverableAuthentication struct {
	State             DiscoverableState `json:"state"`
	ExpiresAtUnixSecs uint64            `json:"expires_at_unix_secs"`
}

// String redacts confidential discoverable authentication state.
func (s StoredDiscoverableAuthentication) String() string {
	return fmt.Sprintf("StoredDiscoverableAuthentication{state: DiscoverableState([REDACTED]), expires_at_unix_secs: %d}", s.ExpiresAtUnixSecs)
}

// GoString redacts confidential discoverable authentication state.
func (s StoredDiscoverableAuthentication) GoString() string { return s.String() }

// Format redacts confidential discoverable authentication state for all fmt verbs.
func (s StoredDiscoverableAuthentication) Format(st fmt.State, _ rune) {
	_, _ = io.WriteString(st, s.String())
}

// LogValue redacts confidential discoverable authentication state for both TextHandler and JSONHandler.
func (s StoredDiscoverableAuthentication) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("state", "DiscoverableState([REDACTED])"),
		slog.Uint64("expires_at_unix_secs", s.ExpiresAtUnixSecs),
	)
}

// ChallengeStore provides server-side persistence for pending WebAuthn ceremonies.
//
// Each Take method must atomically consume the record before returning it,
// including across goroutines or application instances that share the store.
// Failed verifications must never restore a consumed record. Inserts must never
// overwrite a pending record. Use a separate store or key namespace per relying
// party and environment.
type ChallengeStore interface {
	// InsertRegistration stores a pending registration using now (Unix seconds) for expiry housekeeping.
	InsertRegistration(id ChallengeID, state StoredRegistration, now uint64) error
	// InsertAuthentication stores a pending authentication using now (Unix seconds) for expiry housekeeping.
	InsertAuthentication(id ChallengeID, state StoredAuthentication, now uint64) error
	// InsertDiscoverable stores a pending discoverable assertion using now (Unix seconds) for expiry housekeeping.
	InsertDiscoverable(id ChallengeID, state StoredDiscoverableAuthentication, now uint64) error
	// TakeRegistration atomically consumes and returns a pending registration.
	TakeRegistration(id ChallengeID) (StoredRegistration, bool, error)
	// TakeAuthentication atomically consumes and returns a pending authentication.
	TakeAuthentication(id ChallengeID) (StoredAuthentication, bool, error)
	// TakeDiscoverable atomically consumes and returns a pending discoverable assertion.
	TakeDiscoverable(id ChallengeID) (StoredDiscoverableAuthentication, bool, error)
}

type ceremonyKind uint8

const (
	ceremonyRegistration ceremonyKind = iota + 1
	ceremonyAuthentication
	ceremonyDiscoverable
)

type pendingEntry struct {
	kind         ceremonyKind
	expiresAt    uint64
	registration StoredRegistration
	auth         StoredAuthentication
	discoverable StoredDiscoverableAuthentication
}

// MemoryChallengeStore is an in-process goroutine-safe [ChallengeStore] with a
// single capacity shared across all ceremony types.
//
// Expired entries are swept before a full store rejects an insert. Use a shared
// atomic store (such as Redis GETDEL or SQL DELETE ... RETURNING) when
// ceremonies can finish on a different process.
type MemoryChallengeStore struct {
	mu         sync.Mutex
	entries    map[ChallengeID]pendingEntry
	maxEntries int
}

// NewMemoryChallengeStore returns an empty in-process store with capacity maxEntries.
// A non-positive maxEntries rejects all inserts with [ErrChallengeStoreFull].
func NewMemoryChallengeStore(maxEntries int) *MemoryChallengeStore {
	if maxEntries < 0 {
		maxEntries = 0
	}
	return &MemoryChallengeStore{
		entries:    make(map[ChallengeID]pendingEntry),
		maxEntries: maxEntries,
	}
}

// String renders only entry count and capacity without pending ceremony data.
func (s *MemoryChallengeStore) String() string {
	if s == nil {
		return "MemoryChallengeStore{entries: 0, max_entries: 0}"
	}
	s.mu.Lock()
	n := len(s.entries)
	maxEntries := s.maxEntries
	s.mu.Unlock()
	return fmt.Sprintf("MemoryChallengeStore{entries: %d, max_entries: %d}", n, maxEntries)
}

// GoString renders only entry count and capacity without pending ceremony data.
func (s *MemoryChallengeStore) GoString() string {
	return s.String()
}

// Format renders only entry count and capacity for all fmt verbs.
func (s *MemoryChallengeStore) Format(st fmt.State, _ rune) {
	_, _ = io.WriteString(st, s.String())
}

// LogValue renders only entry count and capacity in structured logs.
func (s *MemoryChallengeStore) LogValue() slog.Value {
	return slog.StringValue(s.String())
}

func (s *MemoryChallengeStore) insert(id ChallengeID, entry pendingEntry, now uint64) error {
	if s == nil {
		return ErrChallengeStoreUnavailable
	}
	if err := validateChallengeID(id.value); err != nil {
		return err
	}
	if entry.expiresAt <= now {
		return ErrChallengeExpired
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.entries == nil {
		s.entries = make(map[ChallengeID]pendingEntry)
	}
	if len(s.entries) >= s.maxEntries {
		for k, v := range s.entries {
			if v.expiresAt <= now {
				delete(s.entries, k)
			}
		}
		if len(s.entries) >= s.maxEntries {
			return ErrChallengeStoreFull
		}
	}
	if _, exists := s.entries[id]; exists {
		return ErrChallengeStoreUnavailable
	}
	s.entries[id] = entry
	return nil
}

func (s *MemoryChallengeStore) take(id ChallengeID) (pendingEntry, bool, error) {
	if s == nil {
		return pendingEntry{}, false, ErrChallengeStoreUnavailable
	}
	if err := validateChallengeID(id.value); err != nil {
		return pendingEntry{}, false, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.entries[id]
	if !ok {
		return pendingEntry{}, false, nil
	}
	delete(s.entries, id)
	return entry, true, nil
}

// InsertRegistration implements [ChallengeStore].
func (s *MemoryChallengeStore) InsertRegistration(id ChallengeID, state StoredRegistration, now uint64) error {
	cloned := StoredRegistration{
		UserID:            state.UserID,
		State:             state.State.clone(),
		ExpiresAtUnixSecs: state.ExpiresAtUnixSecs,
	}
	return s.insert(id, pendingEntry{
		kind:         ceremonyRegistration,
		expiresAt:    cloned.ExpiresAtUnixSecs,
		registration: cloned,
	}, now)
}

// InsertAuthentication implements [ChallengeStore].
func (s *MemoryChallengeStore) InsertAuthentication(id ChallengeID, state StoredAuthentication, now uint64) error {
	cloned := StoredAuthentication{
		UserID:            state.UserID,
		State:             state.State.clone(),
		ExpiresAtUnixSecs: state.ExpiresAtUnixSecs,
	}
	return s.insert(id, pendingEntry{
		kind:      ceremonyAuthentication,
		expiresAt: cloned.ExpiresAtUnixSecs,
		auth:      cloned,
	}, now)
}

// InsertDiscoverable implements [ChallengeStore].
func (s *MemoryChallengeStore) InsertDiscoverable(id ChallengeID, state StoredDiscoverableAuthentication, now uint64) error {
	cloned := StoredDiscoverableAuthentication{
		State:             state.State.clone(),
		ExpiresAtUnixSecs: state.ExpiresAtUnixSecs,
	}
	return s.insert(id, pendingEntry{
		kind:         ceremonyDiscoverable,
		expiresAt:    cloned.ExpiresAtUnixSecs,
		discoverable: cloned,
	}, now)
}

// TakeRegistration implements [ChallengeStore].
func (s *MemoryChallengeStore) TakeRegistration(id ChallengeID) (StoredRegistration, bool, error) {
	entry, ok, err := s.take(id)
	if err != nil || !ok || entry.kind != ceremonyRegistration {
		return StoredRegistration{}, false, err
	}
	return entry.registration, true, nil
}

// TakeAuthentication implements [ChallengeStore].
func (s *MemoryChallengeStore) TakeAuthentication(id ChallengeID) (StoredAuthentication, bool, error) {
	entry, ok, err := s.take(id)
	if err != nil || !ok || entry.kind != ceremonyAuthentication {
		return StoredAuthentication{}, false, err
	}
	return entry.auth, true, nil
}

// TakeDiscoverable implements [ChallengeStore].
func (s *MemoryChallengeStore) TakeDiscoverable(id ChallengeID) (StoredDiscoverableAuthentication, bool, error) {
	entry, ok, err := s.take(id)
	if err != nil || !ok || entry.kind != ceremonyDiscoverable {
		return StoredDiscoverableAuthentication{}, false, err
	}
	return entry.discoverable, true, nil
}
