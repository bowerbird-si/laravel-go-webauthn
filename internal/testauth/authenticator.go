// Package testauth provides a synthetic ES256 WebAuthn authenticator for tests
// and examples using generated test material and example.com origins.
package testauth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"

	"github.com/bowerbird-si/laravel-go-webauthn"
)

const (
	// RPID is the synthetic relying party ID used across tests.
	RPID = "example.com"
	// Origin is the synthetic primary origin used across tests.
	Origin = "https://example.com"

	// FlagUserPresent is the WebAuthn UP bit (0x01).
	FlagUserPresent byte = 0x01
	// FlagUserVerified is the WebAuthn UV bit (0x04).
	FlagUserVerified byte = 0x04
	// FlagBackupEligible is the WebAuthn BE bit (0x08).
	FlagBackupEligible byte = 0x08
	// FlagBackupState is the WebAuthn BS bit (0x10).
	FlagBackupState byte = 0x10
	// FlagAttestedData is the WebAuthn AT bit (0x40).
	FlagAttestedData byte = 0x40
)

// DefaultConfig returns a validated synthetic Config for example.com.
func DefaultConfig(opts ...webauthn.ConfigOption) (webauthn.Config, error) {
	return webauthn.NewConfig(RPID, Origin, opts...)
}

// DefaultService returns a Service configured for example.com.
func DefaultService(opts ...webauthn.ServiceOption) (*webauthn.Service, error) {
	cfg, err := DefaultConfig()
	if err != nil {
		return nil, err
	}
	return webauthn.NewService(cfg, opts...)
}

// CeremonyData holds mutable clientDataJSON and authenticatorData fields for
// building valid or intentionally tampered WebAuthn ceremony payloads.
type CeremonyData struct {
	Type           string
	Challenge      []byte
	Origin         string
	CrossOrigin    bool
	HasCrossOrigin bool
	TopOrigin      *string
	RPID           string
	Flags          byte
	CredentialType string
	// RawClientData overrides the generated clientDataJSON bytes when non-empty.
	RawClientData []byte
	// RawCOSEKey overrides the generated CBOR COSE public key bytes during registration when non-empty.
	RawCOSEKey []byte
}

func newCeremonyData(kind string, challenge []byte, rpID string, flags byte) CeremonyData {
	return CeremonyData{
		Type:           kind,
		Challenge:      append([]byte(nil), challenge...),
		Origin:         Origin,
		CrossOrigin:    false,
		HasCrossOrigin: true,
		RPID:           rpID,
		Flags:          flags,
		CredentialType: "public-key",
	}
}

func (c CeremonyData) clientDataJSON() []byte {
	if len(c.RawClientData) > 0 {
		return append([]byte(nil), c.RawClientData...)
	}
	obj := map[string]any{
		"type":      c.Type,
		"challenge": base64.RawURLEncoding.EncodeToString(c.Challenge),
		"origin":    c.Origin,
	}
	if c.HasCrossOrigin {
		obj["crossOrigin"] = c.CrossOrigin
	}
	if c.TopOrigin != nil {
		obj["topOrigin"] = *c.TopOrigin
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		panic(fmt.Sprintf("testauth: marshal clientDataJSON: %v", err))
	}
	return raw
}

func (c CeremonyData) authenticatorData(counter uint32) []byte {
	hash := sha256.Sum256([]byte(c.RPID))
	var out bytes.Buffer
	out.Write(hash[:])
	out.WriteByte(c.Flags)
	var cnt [4]byte
	binary.BigEndian.PutUint32(cnt[:], counter)
	out.Write(cnt[:])
	return out.Bytes()
}

// Authenticator is a synthetic P-256 (ES256) software authenticator for tests.
type Authenticator struct {
	key          *ecdsa.PrivateKey
	pubX         []byte
	pubY         []byte
	credentialID [32]byte
	userHandle   []byte
}

// New constructs a deterministic synthetic ES256 authenticator from seed (must be non-zero).
func New(seed byte) *Authenticator {
	if seed == 0 {
		seed = 1
	}
	var privBytes [32]byte
	for i := range privBytes {
		privBytes[i] = seed
	}

	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), privBytes[:])
	if err != nil {
		panic(fmt.Sprintf("testauth: synthetic key: %v", err))
	}
	uncompressed, err := priv.PublicKey.Bytes()
	if err != nil {
		panic(fmt.Sprintf("testauth: synthetic public key bytes: %v", err))
	}
	pubX := append([]byte(nil), uncompressed[1:33]...)
	pubY := append([]byte(nil), uncompressed[33:65]...)

	var credID [32]byte
	for i := range credID {
		credID[i] = seed
	}
	return &Authenticator{
		key:          priv,
		pubX:         pubX,
		pubY:         pubY,
		credentialID: credID,
	}
}

// CredentialID returns a copy of the synthetic credential ID.
func (a *Authenticator) CredentialID() []byte {
	return append([]byte(nil), a.credentialID[:]...)
}

// Register builds a valid registration response JSON for options.
func (a *Authenticator) Register(options *webauthn.CreationOptions) []byte {
	return a.RegisterWith(options, nil)
}

// RegisterWith builds a registration response JSON after applying configure to CeremonyData.
func (a *Authenticator) RegisterWith(options *webauthn.CreationOptions, configure func(*CeremonyData)) []byte {
	pub := options.Response
	switch uid := pub.User.ID.(type) {
	case protocol.URLEncodedBase64:
		a.userHandle = append([]byte(nil), uid...)
	case []byte:
		a.userHandle = append([]byte(nil), uid...)
	case string:
		decoded, err := base64.RawURLEncoding.DecodeString(uid)
		if err != nil {
			panic(fmt.Sprintf("testauth: decode user.id: %v", err))
		}
		a.userHandle = decoded
	}

	ceremony := newCeremonyData(
		"webauthn.create",
		pub.Challenge,
		pub.RelyingParty.ID,
		FlagUserPresent|FlagUserVerified|FlagAttestedData,
	)
	if configure != nil {
		configure(&ceremony)
	}

	var coseBytes []byte
	if len(ceremony.RawCOSEKey) > 0 {
		coseBytes = append([]byte(nil), ceremony.RawCOSEKey...)
	} else {
		coseKey := map[int]any{
			1:  2,      // kty: EC2
			3:  -7,     // alg: ES256
			-1: 1,      // crv: P-256
			-2: a.pubX, // x
			-3: a.pubY, // y
		}
		var err error
		coseBytes, err = webauthncbor.Marshal(coseKey)
		if err != nil {
			panic(fmt.Sprintf("testauth: marshal COSE key: %v", err))
		}
	}

	var authData bytes.Buffer
	authData.Write(ceremony.authenticatorData(0))
	authData.Write(make([]byte, 16)) // zero AAGUID for none attestation
	var credLen [2]byte
	binary.BigEndian.PutUint16(credLen[:], uint16(len(a.credentialID)))
	authData.Write(credLen[:])
	authData.Write(a.credentialID[:])
	authData.Write(coseBytes)

	attestation := map[string]any{
		"fmt":      "none",
		"attStmt":  map[string]any{},
		"authData": authData.Bytes(),
	}
	attBytes, err := webauthncbor.Marshal(attestation)
	if err != nil {
		panic(fmt.Sprintf("testauth: marshal attestation: %v", err))
	}

	id := base64.RawURLEncoding.EncodeToString(a.credentialID[:])
	payload := map[string]any{
		"type":  ceremony.CredentialType,
		"id":    id,
		"rawId": id,
		"response": map[string]any{
			"attestationObject": base64.RawURLEncoding.EncodeToString(attBytes),
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(ceremony.clientDataJSON()),
			"transports":        []string{"internal"},
		},
		"clientExtensionResults": map[string]any{},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		panic(fmt.Sprintf("testauth: marshal registration payload: %v", err))
	}
	return raw
}

// Assertion builds a valid assertion response JSON for options and counter.
func (a *Authenticator) Assertion(options *webauthn.RequestOptions, counter uint32) []byte {
	return a.AssertionWith(options, counter, nil)
}

// AssertionWith builds an assertion response JSON after applying configure to CeremonyData.
func (a *Authenticator) AssertionWith(options *webauthn.RequestOptions, counter uint32, configure func(*CeremonyData)) []byte {
	pub := options.Response
	ceremony := newCeremonyData(
		"webauthn.get",
		pub.Challenge,
		pub.RelyingPartyID,
		FlagUserPresent|FlagUserVerified,
	)
	if configure != nil {
		configure(&ceremony)
	}

	authData := ceremony.authenticatorData(counter)
	clientData := ceremony.clientDataJSON()
	sig := a.Sign(authData, clientData)

	resp := map[string]any{
		"authenticatorData": base64.RawURLEncoding.EncodeToString(authData),
		"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
		"signature":         base64.RawURLEncoding.EncodeToString(sig),
	}
	if len(a.userHandle) > 0 {
		resp["userHandle"] = base64.RawURLEncoding.EncodeToString(a.userHandle)
	}

	id := base64.RawURLEncoding.EncodeToString(a.credentialID[:])
	payload := map[string]any{
		"type":                   ceremony.CredentialType,
		"id":                     id,
		"rawId":                  id,
		"response":               resp,
		"clientExtensionResults": map[string]any{},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		panic(fmt.Sprintf("testauth: marshal assertion payload: %v", err))
	}
	return raw
}

// Sign computes a DER-encoded ECDSA SHA-256 signature over authData || SHA-256(clientData).
func (a *Authenticator) Sign(authData, clientData []byte) []byte {
	clientHash := sha256.Sum256(clientData)
	signed := make([]byte, 0, len(authData)+len(clientHash))
	signed = append(signed, authData...)
	signed = append(signed, clientHash[:]...)
	digest := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		panic(fmt.Sprintf("testauth: sign assertion: %v", err))
	}
	return sig
}
