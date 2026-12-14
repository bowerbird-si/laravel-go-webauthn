package webauthn

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/big"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	gw "github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
)

// Service is a relying-party WebAuthn verifier with optional single-use
// server-side ceremony persistence. Service is safe for concurrent use by
// multiple goroutines.
type Service struct {
	verifier               *gw.WebAuthn
	store                  ChallengeStore
	ttlSecs                uint64
	allowInsecureLocalhost bool
	clock                  func() (uint64, error)
}

// ServiceOption customizes [NewService].
type ServiceOption func(*serviceOptions)

type serviceOptions struct {
	store ChallengeStore
	clock func() (uint64, error)
}

// WithStore configures a custom [ChallengeStore] for stateful ceremonies.
// Passing nil falls back to the built-in [MemoryChallengeStore].
func WithStore(store ChallengeStore) ServiceOption {
	return func(o *serviceOptions) {
		o.store = store
	}
}

// WithClock configures a custom Unix clock (in seconds) for challenge expiry.
// Use a shared clock source across instances or a deterministic clock in tests.
func WithClock(clock func() uint64) ServiceOption {
	return func(o *serviceOptions) {
		if clock == nil {
			o.clock = nil
			return
		}
		o.clock = func() (uint64, error) {
			return clock(), nil
		}
	}
}

func systemClock() (uint64, error) {
	secs := time.Now().UTC().Unix()
	if secs < 0 {
		return 0, ErrInvalidClock
	}
	return uint64(secs), nil
}

// NewService constructs a [Service] from a validated [Config].
// By default it creates an in-process [MemoryChallengeStore] sized from
// cfg.MaxPendingChallenges() and uses the system UTC clock.
func NewService(cfg Config, opts ...ServiceOption) (*Service, error) {
	verifier, err := cfg.verifier()
	if err != nil {
		return nil, err
	}

	var o serviceOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}

	store := o.store
	if store == nil {
		store = NewMemoryChallengeStore(cfg.MaxPendingChallenges())
	}
	clock := o.clock
	if clock == nil {
		clock = systemClock
	}

	return &Service{
		verifier:               verifier,
		store:                  store,
		ttlSecs:                cfg.ttlSecs(),
		allowInsecureLocalhost: cfg.allowInsecureLocalhost,
		clock:                  clock,
	}, nil
}

// Validate reports whether s was constructed with a valid configuration and store.
func (s *Service) Validate() error {
	if s == nil || s.verifier == nil || s.store == nil || s.clock == nil || s.ttlSecs == 0 {
		return ErrInvalidConfig
	}
	return nil
}

// AllowInsecureLocalhost reports whether s was configured to allow http://localhost.
func (s *Service) AllowInsecureLocalhost() bool {
	if s == nil {
		return false
	}
	return s.allowInsecureLocalhost
}

// String renders only the configured TTL without exposing internal verifier or store state.
func (s *Service) String() string {
	if s == nil {
		return "WebAuthnService{challenge_ttl_secs: 0, ..}"
	}
	return fmt.Sprintf("WebAuthnService{challenge_ttl_secs: %d, ..}", s.ttlSecs)
}

// GoString renders only the configured TTL without exposing internal verifier or store state.
func (s *Service) GoString() string {
	return s.String()
}

// Format renders only the configured TTL for all fmt verbs.
func (s *Service) Format(st fmt.State, _ rune) {
	_, _ = io.WriteString(st, s.String())
}

// LogValue renders only the configured TTL in structured logs.
func (s *Service) LogValue() slog.Value {
	return slog.StringValue(s.String())
}

// BeginRegistration starts a registration ceremony for an authenticated account
// and stores its single-use state in the configured [ChallengeStore].
func (s *Service) BeginRegistration(
	userID uuid.UUID,
	username string,
	displayName string,
	excludeCredentials [][]byte,
) (RegistrationStart, error) {
	if s == nil || s.verifier == nil || s.store == nil {
		return RegistrationStart{}, ErrInvalidConfig
	}

	options, state, err := s.StartRegistrationStateless(userID, username, displayName, excludeCredentials)
	if err != nil {
		return RegistrationStart{}, err
	}

	challengeID, now, expiresAt, err := s.newChallenge()
	if err != nil {
		return RegistrationStart{}, err
	}

	if err := s.store.InsertRegistration(challengeID, StoredRegistration{
		UserID:            userID,
		State:             state,
		ExpiresAtUnixSecs: expiresAt,
	}, now); err != nil {
		return RegistrationStart{}, err
	}

	return RegistrationStart{
		ChallengeID: challengeID,
		Options:     options,
		ExpiresAt:   expiresAt,
	}, nil
}

// FinishRegistration atomically consumes the pending registration challenge,
// checks expiration, and verifies the browser's registration response JSON.
func (s *Service) FinishRegistration(
	challengeID ChallengeID,
	responseJSON []byte,
) (RegisteredPasskey, error) {
	if s == nil || s.verifier == nil || s.store == nil {
		return RegisteredPasskey{}, ErrInvalidConfig
	}

	stored, ok, err := s.store.TakeRegistration(challengeID)
	if err != nil {
		return RegisteredPasskey{}, err
	}
	if !ok {
		return RegisteredPasskey{}, ErrChallengeNotFound
	}
	if err := s.requireFresh(stored.ExpiresAtUnixSecs); err != nil {
		return RegisteredPasskey{}, err
	}

	passkey, err := s.VerifyRegistrationStateless(responseJSON, stored.State)
	if err != nil {
		return RegisteredPasskey{}, err
	}

	return RegisteredPasskey{
		UserID:  stored.UserID,
		Passkey: passkey,
	}, nil
}

// BeginAuthentication starts a targeted assertion ceremony for userID using
// allowCredentials and stores its single-use state in the [ChallengeStore].
func (s *Service) BeginAuthentication(
	userID uuid.UUID,
	allowCredentials []Passkey,
) (AuthenticationStart, error) {
	if s == nil || s.verifier == nil || s.store == nil {
		return AuthenticationStart{}, ErrInvalidConfig
	}

	options, state, err := s.StartAuthenticationStateless(allowCredentials)
	if err != nil {
		return AuthenticationStart{}, err
	}

	challengeID, now, expiresAt, err := s.newChallenge()
	if err != nil {
		return AuthenticationStart{}, err
	}

	if err := s.store.InsertAuthentication(challengeID, StoredAuthentication{
		UserID:            userID,
		State:             state,
		ExpiresAtUnixSecs: expiresAt,
	}, now); err != nil {
		return AuthenticationStart{}, err
	}

	return AuthenticationStart{
		ChallengeID: challengeID,
		Options:     options,
		ExpiresAt:   expiresAt,
	}, nil
}

// FinishAuthentication atomically consumes the pending authentication challenge,
// checks expiration, and verifies the browser's assertion response JSON.
func (s *Service) FinishAuthentication(
	challengeID ChallengeID,
	responseJSON []byte,
) (VerifiedAssertion, error) {
	if s == nil || s.verifier == nil || s.store == nil {
		return VerifiedAssertion{}, ErrInvalidConfig
	}

	stored, ok, err := s.store.TakeAuthentication(challengeID)
	if err != nil {
		return VerifiedAssertion{}, err
	}
	if !ok {
		return VerifiedAssertion{}, ErrChallengeNotFound
	}
	if err := s.requireFresh(stored.ExpiresAtUnixSecs); err != nil {
		return VerifiedAssertion{}, err
	}

	uid := stored.UserID
	return s.VerifyAuthenticationStateless(&uid, responseJSON, stored.State)
}

// BeginDiscoverableAuthentication starts a conditional assertion ceremony for a
// discoverable passkey and stores its single-use state in the [ChallengeStore].
func (s *Service) BeginDiscoverableAuthentication() (AuthenticationStart, error) {
	if s == nil || s.verifier == nil || s.store == nil {
		return AuthenticationStart{}, ErrInvalidConfig
	}

	options, state, err := s.StartDiscoverableStateless()
	if err != nil {
		return AuthenticationStart{}, err
	}

	challengeID, now, expiresAt, err := s.newChallenge()
	if err != nil {
		return AuthenticationStart{}, err
	}

	if err := s.store.InsertDiscoverable(challengeID, StoredDiscoverableAuthentication{
		State:             state,
		ExpiresAtUnixSecs: expiresAt,
	}, now); err != nil {
		return AuthenticationStart{}, err
	}

	return AuthenticationStart{
		ChallengeID: challengeID,
		Options:     options,
		ExpiresAt:   expiresAt,
	}, nil
}

// FinishDiscoverableAuthentication atomically consumes the pending discoverable
// challenge, checks expiration, looks up the matching passkey via lookup, and
// verifies the assertion response JSON. lookup must match both userID and
// credentialID in trusted storage.
func (s *Service) FinishDiscoverableAuthentication(
	challengeID ChallengeID,
	responseJSON []byte,
	lookup func(userID uuid.UUID, credentialID []byte) (Passkey, bool),
) (VerifiedAssertion, error) {
	if s == nil || s.verifier == nil || s.store == nil {
		return VerifiedAssertion{}, ErrInvalidConfig
	}

	stored, ok, err := s.store.TakeDiscoverable(challengeID)
	if err != nil {
		return VerifiedAssertion{}, err
	}
	if !ok {
		return VerifiedAssertion{}, ErrChallengeNotFound
	}
	if err := s.requireFresh(stored.ExpiresAtUnixSecs); err != nil {
		return VerifiedAssertion{}, err
	}

	return s.VerifyDiscoverableStateless(responseJSON, stored.State, lookup)
}

// StartRegistrationStateless builds registration options and confidential state.
// Callers must bind state to the authenticated account and browser session in
// trusted server-side storage and enforce single-use consumption and expiry.
func (s *Service) StartRegistrationStateless(
	userID uuid.UUID,
	username string,
	displayName string,
	excludeCredentials [][]byte,
) (*CreationOptions, RegistrationState, error) {
	if s == nil || s.verifier == nil {
		return nil, RegistrationState{}, ErrInvalidConfig
	}
	if !validName(username) || !validName(displayName) {
		return nil, RegistrationState{}, ErrInvalidInput
	}

	user := userAdapter{
		id:          userID[:],
		name:        username,
		displayName: displayName,
	}

	var opts []gw.RegistrationOption
	excluded := make([][]byte, 0, len(excludeCredentials))
	if len(excludeCredentials) > 0 {
		descriptors := make([]protocol.CredentialDescriptor, 0, len(excludeCredentials))
		for _, id := range excludeCredentials {
			if len(id) == 0 {
				return nil, RegistrationState{}, ErrInvalidInput
			}
			excluded = append(excluded, slices.Clone(id))
			descriptors = append(descriptors, protocol.CredentialDescriptor{
				Type:         protocol.PublicKeyCredentialType,
				CredentialID: protocol.URLEncodedBase64(slices.Clone(id)),
			})
		}
		opts = append(opts, gw.WithExclusions(descriptors))
	}

	creation, session, err := s.verifier.BeginRegistration(user, opts...)
	if err != nil {
		return nil, RegistrationState{}, ErrCeremonyStartFailed
	}

	return creation, RegistrationState{
		session:               cloneSessionData(*session),
		userID:                userID,
		excludedCredentialIDs: excluded,
		valid:                 true,
	}, nil
}

// VerifyRegistrationStateless verifies a registration response JSON against
// trusted state that the caller has atomically consumed and checked for expiry.
func (s *Service) VerifyRegistrationStateless(
	responseJSON []byte,
	state RegistrationState,
) (Passkey, error) {
	if s == nil || s.verifier == nil {
		return Passkey{}, ErrInvalidConfig
	}
	if !state.valid || state.session.Challenge == "" || state.session.UserVerification != protocol.VerificationRequired {
		return Passkey{}, ErrVerificationFailed
	}

	parsed, err := protocol.ParseCredentialCreationResponseBytes(responseJSON)
	if err != nil {
		return Passkey{}, ErrVerificationFailed
	}
	if parsed.Type != string(protocol.PublicKeyCredentialType) {
		return Passkey{}, ErrVerificationFailed
	}
	if err := checkSameOriginClientData(parsed.Raw.AttestationResponse.ClientDataJSON); err != nil {
		return Passkey{}, err
	}

	user := userAdapter{id: state.userID[:]}
	cred, err := s.verifier.CreateCredential(user, state.session, parsed)
	if err != nil || cred == nil {
		return Passkey{}, ErrVerificationFailed
	}

	// Validate key-specific COSE parameters and key-type/algorithm compatibility
	// (including Go's >=1024-bit RSA minimum) even when attestation is "none".
	if err := validateRegisteredCOSEPublicKey(cred.PublicKey); err != nil {
		return Passkey{}, err
	}

	for _, excludedID := range state.excludedCredentialIDs {
		if bytes.Equal(cred.ID, excludedID) {
			return Passkey{}, ErrVerificationFailed
		}
	}

	return Passkey{cred: cloneCredential(*cred)}, nil
}

// StartAuthenticationStateless builds targeted assertion options and
// confidential state from allowCredentials. Callers must persist state in
// trusted server-side storage and enforce single-use consumption and expiry.
func (s *Service) StartAuthenticationStateless(
	allowCredentials []Passkey,
) (*RequestOptions, AuthenticationState, error) {
	if s == nil || s.verifier == nil {
		return nil, AuthenticationState{}, ErrInvalidConfig
	}
	if len(allowCredentials) == 0 {
		return nil, AuthenticationState{}, ErrNoCredentials
	}

	clonedPasskeys := make([]Passkey, len(allowCredentials))
	gwCreds := make([]gw.Credential, len(allowCredentials))
	for i, pk := range allowCredentials {
		if len(pk.cred.ID) == 0 || len(pk.cred.PublicKey) == 0 {
			return nil, AuthenticationState{}, ErrInvalidInput
		}
		clonedPasskeys[i] = pk.Clone()
		gwCreds[i] = pk.Clone().cred
	}

	user := userAdapter{creds: gwCreds}
	assertion, session, err := s.verifier.BeginLogin(user)
	if err != nil {
		return nil, AuthenticationState{}, ErrCeremonyStartFailed
	}

	return assertion, AuthenticationState{
		session:     cloneSessionData(*session),
		credentials: clonedPasskeys,
		valid:       true,
	}, nil
}

// VerifyAuthenticationStateless verifies a targeted assertion response JSON
// against trusted state that the caller has atomically consumed and checked for
// expiry. Supply the original trusted account ID when persisted with state; if
// nil, the caller must identify the account by verified credential ID.
func (s *Service) VerifyAuthenticationStateless(
	userID *uuid.UUID,
	responseJSON []byte,
	state AuthenticationState,
) (VerifiedAssertion, error) {
	if s == nil || s.verifier == nil {
		return VerifiedAssertion{}, ErrInvalidConfig
	}
	if !state.valid || state.session.Challenge == "" || len(state.credentials) == 0 ||
		state.session.UserVerification != protocol.VerificationRequired {
		return VerifiedAssertion{}, ErrVerificationFailed
	}

	parsed, err := protocol.ParseCredentialRequestResponseBytes(responseJSON)
	if err != nil {
		return VerifiedAssertion{}, ErrVerificationFailed
	}
	if parsed.Type != string(protocol.PublicKeyCredentialType) {
		return VerifiedAssertion{}, ErrVerificationFailed
	}
	if err := checkSameOriginClientData(parsed.Raw.AssertionResponse.ClientDataJSON); err != nil {
		return VerifiedAssertion{}, err
	}

	if userID != nil && len(parsed.Response.UserHandle) > 0 && !bytes.Equal(parsed.Response.UserHandle, userID[:]) {
		return VerifiedAssertion{}, ErrVerificationFailed
	}
	if emptyHandle, err := hasEmptyUserHandle(responseJSON); err != nil || emptyHandle {
		return VerifiedAssertion{}, ErrVerificationFailed
	}

	gwCreds := make([]gw.Credential, len(state.credentials))
	var oldPasskey *Passkey
	for i := range state.credentials {
		gwCreds[i] = cloneCredential(state.credentials[i].cred)
		if bytes.Equal(state.credentials[i].cred.ID, parsed.RawID) {
			oldPasskey = &state.credentials[i]
		}
	}
	if oldPasskey == nil {
		return VerifiedAssertion{}, ErrVerificationFailed
	}

	sess := cloneSessionData(state.session)
	var effectiveUserID []byte
	if userID != nil {
		effectiveUserID = slices.Clone(userID[:])
	} else if len(parsed.Response.UserHandle) > 0 {
		effectiveUserID = slices.Clone(parsed.Response.UserHandle)
	}
	sess.UserID = effectiveUserID

	user := userAdapter{
		id:    effectiveUserID,
		creds: gwCreds,
	}

	cred, err := s.verifier.ValidateLogin(user, sess, parsed)
	if err != nil || cred == nil {
		return VerifiedAssertion{}, ErrVerificationFailed
	}

	var outUserID *uuid.UUID
	if userID != nil {
		u := *userID
		outUserID = &u
	}
	return buildVerifiedAssertion(parsed, *oldPasskey, cred, outUserID)
}

// StartDiscoverableStateless builds conditional discoverable assertion options
// and confidential state. Callers must persist state in trusted server-side
// storage and enforce single-use consumption and expiry.
func (s *Service) StartDiscoverableStateless() (*RequestOptions, DiscoverableState, error) {
	if s == nil || s.verifier == nil {
		return nil, DiscoverableState{}, ErrInvalidConfig
	}

	assertion, session, err := s.verifier.BeginDiscoverableMediatedLogin(protocol.MediationConditional)
	if err != nil {
		return nil, DiscoverableState{}, ErrCeremonyStartFailed
	}

	return assertion, DiscoverableState{
		session: cloneSessionData(*session),
		valid:   true,
	}, nil
}

// IdentifyDiscoverable extracts untrusted (userID, credentialID) lookup hints
// from a discoverable assertion response JSON. Callers must look up the
// matching passkey using both values and call [Service.VerifyDiscoverableStateless]
// before making any authentication decision.
func (s *Service) IdentifyDiscoverable(responseJSON []byte) (uuid.UUID, []byte, error) {
	if s == nil || s.verifier == nil {
		return uuid.Nil, nil, ErrInvalidConfig
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(responseJSON)
	if err != nil {
		return uuid.Nil, nil, ErrVerificationFailed
	}
	return extractDiscoverableIDs(parsed)
}

func extractDiscoverableIDs(parsed *protocol.ParsedCredentialAssertionData) (uuid.UUID, []byte, error) {
	if parsed == nil || len(parsed.RawID) == 0 || len(parsed.Response.UserHandle) != 16 {
		return uuid.Nil, nil, ErrVerificationFailed
	}
	userID, err := uuid.FromBytes(parsed.Response.UserHandle)
	if err != nil {
		return uuid.Nil, nil, ErrVerificationFailed
	}
	return userID, slices.Clone(parsed.RawID), nil
}

// VerifyDiscoverableStateless verifies a discoverable assertion response JSON
// against trusted state that the caller has atomically consumed and checked for
// expiry. lookup must match both userID and credentialID in trusted storage.
func (s *Service) VerifyDiscoverableStateless(
	responseJSON []byte,
	state DiscoverableState,
	lookup func(userID uuid.UUID, credentialID []byte) (Passkey, bool),
) (VerifiedAssertion, error) {
	if s == nil || s.verifier == nil {
		return VerifiedAssertion{}, ErrInvalidConfig
	}
	if !state.valid || state.session.Challenge == "" || len(state.session.UserID) != 0 ||
		state.session.UserVerification != protocol.VerificationRequired {
		return VerifiedAssertion{}, ErrVerificationFailed
	}
	if lookup == nil {
		return VerifiedAssertion{}, ErrCredentialNotFound
	}

	parsed, err := protocol.ParseCredentialRequestResponseBytes(responseJSON)
	if err != nil {
		return VerifiedAssertion{}, ErrVerificationFailed
	}
	if parsed.Type != string(protocol.PublicKeyCredentialType) {
		return VerifiedAssertion{}, ErrVerificationFailed
	}

	userID, credentialID, err := extractDiscoverableIDs(parsed)
	if err != nil {
		return VerifiedAssertion{}, err
	}

	passkey, found := lookup(userID, credentialID)
	if !found {
		return VerifiedAssertion{}, ErrCredentialNotFound
	}
	if len(passkey.cred.ID) == 0 || len(passkey.cred.PublicKey) == 0 {
		return VerifiedAssertion{}, ErrVerificationFailed
	}
	if !bytes.Equal(passkey.cred.ID, credentialID) {
		return VerifiedAssertion{}, ErrVerificationFailed
	}
	if err := checkSameOriginClientData(parsed.Raw.AssertionResponse.ClientDataJSON); err != nil {
		return VerifiedAssertion{}, err
	}

	clonedPasskey := passkey.Clone()
	handler := func(rawID, userHandle []byte) (gw.User, error) {
		if !bytes.Equal(rawID, credentialID) || !bytes.Equal(userHandle, userID[:]) {
			return nil, ErrVerificationFailed
		}
		return userAdapter{
			id:    userID[:],
			creds: []gw.Credential{clonedPasskey.cred},
		}, nil
	}

	_, cred, err := s.verifier.ValidatePasskeyLogin(handler, state.session, parsed)
	if err != nil || cred == nil {
		return VerifiedAssertion{}, ErrVerificationFailed
	}

	uid := userID
	return buildVerifiedAssertion(parsed, passkey, cred, &uid)
}

func buildVerifiedAssertion(
	parsed *protocol.ParsedCredentialAssertionData,
	oldPasskey Passkey,
	updatedCred *gw.Credential,
	userID *uuid.UUID,
) (VerifiedAssertion, error) {
	oldCount := oldPasskey.cred.Authenticator.SignCount
	newCount := parsed.Response.AuthenticatorData.Counter

	// Enforce monotonic non-zero signature counter (WebAuthn §7.2 step 17).
	// go-webauthn sets CloneWarning instead of returning an error, so fail closed here.
	if updatedCred.Authenticator.CloneWarning || ((oldCount != 0 || newCount != 0) && newCount <= oldCount) {
		return VerifiedAssertion{}, ErrVerificationFailed
	}

	flags := parsed.Response.AuthenticatorData.Flags
	backupState := flags.HasBackupState()
	backupEligible := flags.HasBackupEligible()
	needsUpdate := newCount > oldCount || backupState != oldPasskey.cred.Flags.BackupState

	return VerifiedAssertion{
		UserID:         userID,
		credID:         slices.Clone(updatedCred.ID),
		counter:        newCount,
		needsUpdate:    needsUpdate,
		userVerified:   flags.HasUserVerified(),
		backupState:    backupState,
		backupEligible: backupEligible,
	}, nil
}

func (s *Service) newChallenge() (ChallengeID, uint64, uint64, error) {
	now, err := s.clock()
	if err != nil {
		return ChallengeID{}, 0, 0, err
	}
	if s.ttlSecs > math.MaxUint64-now {
		return ChallengeID{}, 0, 0, ErrInvalidClock
	}
	expiresAt := now + s.ttlSecs
	id, err := generateChallengeID()
	if err != nil {
		return ChallengeID{}, 0, 0, err
	}
	return id, now, expiresAt, nil
}

func (s *Service) requireFresh(expiresAt uint64) error {
	now, err := s.clock()
	if err != nil {
		return err
	}
	if now >= expiresAt {
		return ErrChallengeExpired
	}
	return nil
}

// checkSameOriginClientData enforces the package's same-origin policy directly
// on raw clientDataJSON bytes: it rejects crossOrigin: true, non-boolean
// crossOrigin, any non-null topOrigin (including empty string ""), duplicate
// crossOrigin/topOrigin keys, invalid UTF-8, and trailing JSON tokens.
func checkSameOriginClientData(rawClientDataJSON []byte) error {
	if !utf8.Valid(rawClientDataJSON) {
		return ErrVerificationFailed
	}
	dec := json.NewDecoder(bytes.NewReader(rawClientDataJSON))
	tok, err := dec.Token()
	if err != nil {
		return ErrVerificationFailed
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return ErrVerificationFailed
	}

	var seenCrossOrigin, seenTopOrigin bool
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return ErrVerificationFailed
		}
		key, ok := keyTok.(string)
		if !ok {
			return ErrVerificationFailed
		}

		var rawVal json.RawMessage
		if err := dec.Decode(&rawVal); err != nil {
			return ErrVerificationFailed
		}

		switch key {
		case "crossOrigin":
			if seenCrossOrigin {
				return ErrVerificationFailed
			}
			seenCrossOrigin = true
			trimmed := bytes.TrimSpace(rawVal)
			if bytes.Equal(trimmed, []byte("null")) {
				return ErrVerificationFailed
			}
			var crossOrigin bool
			if err := json.Unmarshal(trimmed, &crossOrigin); err != nil || crossOrigin {
				return ErrVerificationFailed
			}
		case "topOrigin":
			if seenTopOrigin {
				return ErrVerificationFailed
			}
			seenTopOrigin = true
			trimmed := bytes.TrimSpace(rawVal)
			if !bytes.Equal(trimmed, []byte("null")) {
				return ErrVerificationFailed
			}
		}
	}

	endTok, err := dec.Token()
	if err != nil {
		return ErrVerificationFailed
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return ErrVerificationFailed
	}
	if _, err := dec.Token(); err != io.EOF {
		return ErrVerificationFailed
	}
	return nil
}

type userAdapter struct {
	id          []byte
	name        string
	displayName string
	creds       []gw.Credential
}

func (u userAdapter) WebAuthnID() []byte                   { return u.id }
func (u userAdapter) WebAuthnName() string                 { return u.name }
func (u userAdapter) WebAuthnDisplayName() string          { return u.displayName }
func (u userAdapter) WebAuthnCredentials() []gw.Credential { return u.creds }

func validateRegisteredCOSEPublicKey(keyBytes []byte) error {
	parsedKey, err := webauthncose.ParsePublicKey(keyBytes)
	if err != nil || parsedKey == nil {
		return ErrVerificationFailed
	}
	switch k := parsedKey.(type) {
	case webauthncose.RSAPublicKeyData:
		switch webauthncose.COSEAlgorithmIdentifier(k.Algorithm) {
		case webauthncose.AlgPS256, webauthncose.AlgPS384, webauthncose.AlgPS512,
			webauthncose.AlgRS1, webauthncose.AlgRS256, webauthncose.AlgRS384, webauthncose.AlgRS512:
		default:
			return ErrVerificationFailed
		}
		// Match Go crypto/rsa's minimum modulus size so registered keys are usable at sign-in.
		if new(big.Int).SetBytes(k.Modulus).BitLen() < 1024 {
			return ErrVerificationFailed
		}
	case webauthncose.EC2PublicKeyData:
		switch webauthncose.COSEAlgorithmIdentifier(k.Algorithm) {
		case webauthncose.AlgES256, webauthncose.AlgES384, webauthncose.AlgES512, webauthncose.AlgES256K:
		default:
			return ErrVerificationFailed
		}
	case webauthncose.OKPPublicKeyData:
		if webauthncose.COSEAlgorithmIdentifier(k.Algorithm) != webauthncose.AlgEdDSA {
			return ErrVerificationFailed
		}
	}
	return nil
}

// hasEmptyUserHandle reports whether the assertion JSON carries an explicit
// non-null empty string "" for response.userHandle. Omitted or null userHandle
// returns false.
func hasEmptyUserHandle(responseJSON []byte) (bool, error) {
	var outer struct {
		Response struct {
			UserHandle *json.RawMessage `json:"userHandle"`
		} `json:"response"`
	}
	if err := json.Unmarshal(responseJSON, &outer); err != nil {
		return false, err
	}
	if outer.Response.UserHandle == nil {
		return false, nil
	}
	trimmed := bytes.TrimSpace(*outer.Response.UserHandle)
	if bytes.Equal(trimmed, []byte("null")) {
		return false, nil
	}
	var handle string
	if err := json.Unmarshal(trimmed, &handle); err != nil {
		return false, err
	}
	return len(handle) == 0, nil
}
