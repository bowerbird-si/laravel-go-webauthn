package webauthn

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"slices"

	"github.com/go-webauthn/webauthn/protocol"
	gw "github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
)

// CreationOptions is the W3C PublicKeyCredentialCreationOptions wrapper returned
// to the browser for navigator.credentials.create().
type CreationOptions = protocol.CredentialCreation

// RequestOptions is the W3C PublicKeyCredentialRequestOptions wrapper returned
// to the browser for navigator.credentials.get().
type RequestOptions = protocol.CredentialAssertion

// Passkey holds a verified WebAuthn passkey credential record for persistence.
// Persist Passkey using JSON encoding and update it atomically via
// [VerifiedAssertion.ApplyTo] after each successful authentication.
type Passkey struct {
	cred gw.Credential
}

// CredID returns a copy of the credential's raw ID bytes.
func (p Passkey) CredID() []byte {
	return slices.Clone(p.cred.ID)
}

// Counter returns the credential's last persisted signature counter.
func (p Passkey) Counter() uint32 {
	return p.cred.Authenticator.SignCount
}

// UserVerified reports whether the credential's uvInitialized flag is set.
func (p Passkey) UserVerified() bool {
	return p.cred.Flags.UserVerified
}

// BackupEligible reports whether the credential is eligible for backup.
func (p Passkey) BackupEligible() bool {
	return p.cred.Flags.BackupEligible
}

// BackupState reports whether the credential is currently backed up.
func (p Passkey) BackupState() bool {
	return p.cred.Flags.BackupState
}

// Clone returns a deep copy of p.
func (p Passkey) Clone() Passkey {
	return Passkey{cred: cloneCredential(p.cred)}
}

// Credential returns a deep copy of the underlying go-webauthn credential.
func (p Passkey) Credential() gw.Credential {
	return cloneCredential(p.cred)
}

// MarshalJSON serializes p as a JSON credential record.
func (p Passkey) MarshalJSON() ([]byte, error) {
	return json.Marshal(p.cred)
}

// UnmarshalJSON deserializes p from a JSON credential record.
func (p *Passkey) UnmarshalJSON(data []byte) error {
	var cred gw.Credential
	if err := json.Unmarshal(data, &cred); err != nil {
		return err
	}
	p.cred = cred
	return nil
}

func cloneCredential(c gw.Credential) gw.Credential {
	out := c
	out.ID = slices.Clone(c.ID)
	out.PublicKey = slices.Clone(c.PublicKey)
	out.Transport = slices.Clone(c.Transport)
	out.Authenticator.AAGUID = slices.Clone(c.Authenticator.AAGUID)
	out.Attestation.ClientDataJSON = slices.Clone(c.Attestation.ClientDataJSON)
	out.Attestation.ClientDataHash = slices.Clone(c.Attestation.ClientDataHash)
	out.Attestation.AuthenticatorData = slices.Clone(c.Attestation.AuthenticatorData)
	out.Attestation.Object = slices.Clone(c.Attestation.Object)
	out.Extensions.RK = clonePtr(c.Extensions.RK)
	out.Extensions.MinPinLength = clonePtr(c.Extensions.MinPinLength)
	out.Extensions.PRFEnabled = clonePtr(c.Extensions.PRFEnabled)
	out.Extensions.LargeBlobSupported = clonePtr(c.Extensions.LargeBlobSupported)
	out.Extensions.HMACSecret = clonePtr(c.Extensions.HMACSecret)
	out.Extensions.CredBlobSet = clonePtr(c.Extensions.CredBlobSet)
	return out
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneByteSlices(in [][]byte) [][]byte {
	if in == nil {
		return nil
	}
	out := make([][]byte, len(in))
	for i, b := range in {
		out[i] = slices.Clone(b)
	}
	return out
}

func cloneSessionData(s gw.SessionData) gw.SessionData {
	out := s
	out.UserID = slices.Clone(s.UserID)
	out.AllowedCredentialIDs = cloneByteSlices(s.AllowedCredentialIDs)
	out.CredParams = slices.Clone(s.CredParams)
	out.Extensions.Requested = slices.Clone(s.Extensions.Requested)
	if s.Extensions.Extra != nil {
		extra := make(map[string]any, len(s.Extensions.Extra))
		for k, v := range s.Extensions.Extra {
			extra[k] = v
		}
		out.Extensions.Extra = extra
	}
	return out
}

// RegistrationStart is returned by [Service.BeginRegistration] to send to the browser.
type RegistrationStart struct {
	ChallengeID ChallengeID      `json:"challenge_id"`
	Options     *CreationOptions `json:"options"`
	ExpiresAt   uint64           `json:"expires_at"`
}

// String redacts challenge ID and WebAuthn challenge bytes.
func (r RegistrationStart) String() string {
	return fmt.Sprintf("RegistrationStart{challenge_id: %s, expires_at: %d}", challengeIDRedacted, r.ExpiresAt)
}

// GoString redacts challenge ID and WebAuthn challenge bytes.
func (r RegistrationStart) GoString() string { return r.String() }

// Format redacts challenge ID and WebAuthn challenge bytes for all fmt verbs.
func (r RegistrationStart) Format(st fmt.State, _ rune) {
	_, _ = io.WriteString(st, r.String())
}

// LogValue redacts challenge ID and WebAuthn challenge bytes for both TextHandler and JSONHandler.
func (r RegistrationStart) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("challenge_id", challengeIDRedacted),
		slog.Uint64("expires_at", r.ExpiresAt),
	)
}

// AuthenticationStart is returned by [Service.BeginAuthentication] and
// [Service.BeginDiscoverableAuthentication] to send to the browser.
type AuthenticationStart struct {
	ChallengeID ChallengeID     `json:"challenge_id"`
	Options     *RequestOptions `json:"options"`
	ExpiresAt   uint64          `json:"expires_at"`
}

// String redacts challenge ID and WebAuthn challenge bytes.
func (a AuthenticationStart) String() string {
	return fmt.Sprintf("AuthenticationStart{challenge_id: %s, expires_at: %d}", challengeIDRedacted, a.ExpiresAt)
}

// GoString redacts challenge ID and WebAuthn challenge bytes.
func (a AuthenticationStart) GoString() string { return a.String() }

// Format redacts challenge ID and WebAuthn challenge bytes for all fmt verbs.
func (a AuthenticationStart) Format(st fmt.State, _ rune) {
	_, _ = io.WriteString(st, a.String())
}

// LogValue redacts challenge ID and WebAuthn challenge bytes for both TextHandler and JSONHandler.
func (a AuthenticationStart) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("challenge_id", challengeIDRedacted),
		slog.Uint64("expires_at", a.ExpiresAt),
	)
}

// RegisteredPasskey is a verified enrollment returned by [Service.FinishRegistration].
// Store Passkey under a unique credential ID associated with UserID.
type RegisteredPasskey struct {
	UserID  uuid.UUID
	Passkey Passkey
}

// VerifiedAssertion is a cryptographically verified WebAuthn assertion.
//
// Persist updates to the credential before issuing a login session. To guard
// against concurrent assertions based on stale credential state, compare against
// the latest stored counter in the same database transaction that persists the update.
type VerifiedAssertion struct {
	// UserID is the account bound to the ceremony, when supplied or resolved.
	UserID *uuid.UUID

	credID         []byte
	counter        uint32
	needsUpdate    bool
	userVerified   bool
	backupState    bool
	backupEligible bool
}

// CredentialID returns a copy of the ID of the credential that signed the assertion.
func (a VerifiedAssertion) CredentialID() []byte {
	return slices.Clone(a.credID)
}

// Counter returns the authenticator's signature counter from the verified assertion.
func (a VerifiedAssertion) Counter() uint32 {
	return a.counter
}

// NeedsUpdate reports whether the credential snapshot used during verification
// needs to be persisted with an updated counter or backup state.
func (a VerifiedAssertion) NeedsUpdate() bool {
	return a.needsUpdate
}

// UserVerified reports whether the authenticator verified the user during this ceremony.
func (a VerifiedAssertion) UserVerified() bool {
	return a.userVerified
}

// BackupState reports whether the authenticator reported this credential as backed up.
func (a VerifiedAssertion) BackupState() bool {
	return a.backupState
}

// BackupEligible reports whether the credential can be backed up.
func (a VerifiedAssertion) BackupEligible() bool {
	return a.backupEligible
}

// ApplyTo updates passkey with the verified counter and backup state if its
// credential ID matches. It returns (false, false) if passkey is nil or has a
// different credential ID, and (changed, true) when the credential ID matches.
// ApplyTo never rolls back a higher signature counter already stored on passkey.
func (a VerifiedAssertion) ApplyTo(passkey *Passkey) (changed bool, matched bool) {
	if passkey == nil || len(a.credID) == 0 || !bytes.Equal(passkey.cred.ID, a.credID) {
		return false, false
	}

	if a.counter > passkey.cred.Authenticator.SignCount {
		passkey.cred.Authenticator.SignCount = a.counter
		changed = true
	}
	if a.backupState != passkey.cred.Flags.BackupState {
		passkey.cred.Flags.BackupState = a.backupState
		changed = true
	}
	return changed, true
}

// RegistrationState holds confidential server-side state for stateless
// registration ceremonies. Persist it in trusted server-side storage using JSON.
type RegistrationState struct {
	session               gw.SessionData
	userID                uuid.UUID
	excludedCredentialIDs [][]byte
	valid                 bool
}

type registrationStateWire struct {
	Kind                  string         `json:"kind"`
	Session               gw.SessionData `json:"session"`
	UserID                uuid.UUID      `json:"user_id"`
	ExcludedCredentialIDs [][]byte       `json:"excluded_credential_ids,omitempty"`
}

func (s RegistrationState) clone() RegistrationState {
	return RegistrationState{
		session:               cloneSessionData(s.session),
		userID:                s.userID,
		excludedCredentialIDs: cloneByteSlices(s.excludedCredentialIDs),
		valid:                 s.valid,
	}
}

// String redacts confidential registration state.
func (s RegistrationState) String() string { return "RegistrationState([REDACTED])" }

// GoString redacts confidential registration state.
func (s RegistrationState) GoString() string { return "RegistrationState([REDACTED])" }

// Format redacts confidential registration state for all fmt verbs.
func (s RegistrationState) Format(st fmt.State, _ rune) {
	_, _ = io.WriteString(st, "RegistrationState([REDACTED])")
}

// LogValue redacts confidential registration state in structured logs.
func (s RegistrationState) LogValue() slog.Value {
	return slog.StringValue("RegistrationState([REDACTED])")
}

// MarshalJSON encodes s for trusted server-side storage.
func (s RegistrationState) MarshalJSON() ([]byte, error) {
	if !s.valid {
		return nil, ErrVerificationFailed
	}
	return json.Marshal(registrationStateWire{
		Kind:                  "registration",
		Session:               s.session,
		UserID:                s.userID,
		ExcludedCredentialIDs: s.excludedCredentialIDs,
	})
}

// UnmarshalJSON decodes s from trusted server-side storage.
func (s *RegistrationState) UnmarshalJSON(data []byte) error {
	var wire registrationStateWire
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	if wire.Kind != "registration" || wire.Session.Challenge == "" {
		return ErrVerificationFailed
	}
	*s = RegistrationState{
		session:               wire.Session,
		userID:                wire.UserID,
		excludedCredentialIDs: wire.ExcludedCredentialIDs,
		valid:                 true,
	}
	return nil
}

// AuthenticationState holds confidential server-side state for stateless
// targeted authentication ceremonies. Persist it in trusted server-side storage using JSON.
type AuthenticationState struct {
	session     gw.SessionData
	credentials []Passkey
	valid       bool
}

type authenticationStateWire struct {
	Kind        string         `json:"kind"`
	Session     gw.SessionData `json:"session"`
	Credentials []Passkey      `json:"credentials"`
}

func (s AuthenticationState) clone() AuthenticationState {
	creds := make([]Passkey, len(s.credentials))
	for i, c := range s.credentials {
		creds[i] = c.Clone()
	}
	return AuthenticationState{
		session:     cloneSessionData(s.session),
		credentials: creds,
		valid:       s.valid,
	}
}

// String redacts confidential authentication state.
func (s AuthenticationState) String() string { return "AuthenticationState([REDACTED])" }

// GoString redacts confidential authentication state.
func (s AuthenticationState) GoString() string { return "AuthenticationState([REDACTED])" }

// Format redacts confidential authentication state for all fmt verbs.
func (s AuthenticationState) Format(st fmt.State, _ rune) {
	_, _ = io.WriteString(st, "AuthenticationState([REDACTED])")
}

// LogValue redacts confidential authentication state in structured logs.
func (s AuthenticationState) LogValue() slog.Value {
	return slog.StringValue("AuthenticationState([REDACTED])")
}

// MarshalJSON encodes s for trusted server-side storage.
func (s AuthenticationState) MarshalJSON() ([]byte, error) {
	if !s.valid {
		return nil, ErrVerificationFailed
	}
	return json.Marshal(authenticationStateWire{
		Kind:        "authentication",
		Session:     s.session,
		Credentials: s.credentials,
	})
}

// UnmarshalJSON decodes s from trusted server-side storage.
func (s *AuthenticationState) UnmarshalJSON(data []byte) error {
	var wire authenticationStateWire
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	if wire.Kind != "authentication" || wire.Session.Challenge == "" || len(wire.Credentials) == 0 {
		return ErrVerificationFailed
	}
	*s = AuthenticationState{
		session:     wire.Session,
		credentials: wire.Credentials,
		valid:       true,
	}
	return nil
}

// DiscoverableState holds confidential server-side state for stateless
// discoverable authentication ceremonies. Persist it in trusted server-side storage using JSON.
type DiscoverableState struct {
	session gw.SessionData
	valid   bool
}

type discoverableStateWire struct {
	Kind    string         `json:"kind"`
	Session gw.SessionData `json:"session"`
}

func (s DiscoverableState) clone() DiscoverableState {
	return DiscoverableState{
		session: cloneSessionData(s.session),
		valid:   s.valid,
	}
}

// String redacts confidential discoverable authentication state.
func (s DiscoverableState) String() string { return "DiscoverableState([REDACTED])" }

// GoString redacts confidential discoverable authentication state.
func (s DiscoverableState) GoString() string { return "DiscoverableState([REDACTED])" }

// Format redacts confidential discoverable authentication state for all fmt verbs.
func (s DiscoverableState) Format(st fmt.State, _ rune) {
	_, _ = io.WriteString(st, "DiscoverableState([REDACTED])")
}

// LogValue redacts confidential discoverable authentication state in structured logs.
func (s DiscoverableState) LogValue() slog.Value {
	return slog.StringValue("DiscoverableState([REDACTED])")
}

// MarshalJSON encodes s for trusted server-side storage.
func (s DiscoverableState) MarshalJSON() ([]byte, error) {
	if !s.valid {
		return nil, ErrVerificationFailed
	}
	return json.Marshal(discoverableStateWire{
		Kind:    "discoverable",
		Session: s.session,
	})
}

// UnmarshalJSON decodes s from trusted server-side storage.
func (s *DiscoverableState) UnmarshalJSON(data []byte) error {
	var wire discoverableStateWire
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	if wire.Kind != "discoverable" || wire.Session.Challenge == "" {
		return ErrVerificationFailed
	}
	*s = DiscoverableState{
		session: wire.Session,
		valid:   true,
	}
	return nil
}
