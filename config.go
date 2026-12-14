package webauthn

import (
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/go-webauthn/webauthn/protocol"
	gw "github.com/go-webauthn/webauthn/webauthn"
)

const (
	// DefaultChallengeTTL is the default ceremony challenge lifetime (5 minutes).
	DefaultChallengeTTL = 300 * time.Second
	// MinChallengeTTL is the shortest permitted ceremony challenge lifetime.
	MinChallengeTTL = 30 * time.Second
	// MaxChallengeTTL is the longest permitted ceremony challenge lifetime.
	MaxChallengeTTL = 900 * time.Second

	// DefaultMaxPendingChallenges is the default capacity for the built-in store.
	DefaultMaxPendingChallenges = 10_000
	// MinMaxPendingChallenges is the smallest permitted capacity for the built-in store.
	MinMaxPendingChallenges = 1
	// MaxMaxPendingChallenges is the largest permitted capacity for the built-in store.
	MaxMaxPendingChallenges = 1_000_000
)

// Config holds validated relying-party settings constructed with [NewConfig].
type Config struct {
	rpID                   string
	rpOrigin               string
	rpName                 string
	hasRPName              bool
	subOrigins             []string
	allowInsecureLocalhost bool
	challengeTTL           time.Duration
	maxPendingChallenges   int
	validated              bool
}

// ConfigOption customizes [NewConfig].
type ConfigOption func(*configDraft)

type configDraft struct {
	rpName                 string
	hasRPName              bool
	subOrigins             []string
	allowInsecureLocalhost bool
	challengeTTL           time.Duration
	maxPendingChallenges   int
}

// WithAllowInsecureLocalhost permits an http://localhost primary origin (with
// optional port) when rpID is "localhost", for local development. Allowed
// sub-origins always require https://.
func WithAllowInsecureLocalhost() ConfigOption {
	return func(d *configDraft) {
		d.allowInsecureLocalhost = true
	}
}

// WithRPName sets the relying party display name presented by the browser.
// When omitted, the relying party ID is used as the display name.
func WithRPName(name string) ConfigOption {
	return func(d *configDraft) {
		d.rpName = name
		d.hasRPName = true
	}
}

// WithAllowedSubOrigin permits an additional HTTPS origin within the RP ID's
// domain. The configured port is part of the origin.
func WithAllowedSubOrigin(origin string) ConfigOption {
	return func(d *configDraft) {
		d.subOrigins = append(d.subOrigins, origin)
	}
}

// WithChallengeTTL sets the challenge lifetime, from 30 seconds to 900 seconds
// inclusive. Fractional seconds are rounded up to the next whole second when
// computing challenge store expiration timestamps.
func WithChallengeTTL(ttl time.Duration) ConfigOption {
	return func(d *configDraft) {
		d.challengeTTL = ttl
	}
}

// WithMaxPendingChallenges sets the built-in store capacity, from 1 to
// 1,000,000 entries inclusive.
func WithMaxPendingChallenges(max int) ConfigOption {
	return func(d *configDraft) {
		d.maxPendingChallenges = max
	}
}

// NewConfig validates and constructs a relying-party [Config].
//
// rpID must be a canonical lowercase DNS hostname (no IP literals, whitespace,
// or control characters). rpOrigin must be an https:// origin matching rpID or
// a strict subdomain, with empty userinfo, empty or "/" path, and no query or
// fragment. Use [WithAllowInsecureLocalhost] to permit http://localhost during
// local development.
func NewConfig(rpID, rpOrigin string, opts ...ConfigOption) (Config, error) {
	draft := configDraft{
		challengeTTL:         DefaultChallengeTTL,
		maxPendingChallenges: DefaultMaxPendingChallenges,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&draft)
		}
	}

	if !validHostname(rpID) {
		return Config{}, ErrInvalidConfig
	}

	normalizedOrigin, ok := normalizeValidOrigin(rpOrigin, rpID, draft.allowInsecureLocalhost)
	if !ok {
		return Config{}, ErrInvalidConfig
	}

	normalizedSubs := make([]string, 0, len(draft.subOrigins))
	for _, sub := range draft.subOrigins {
		normSub, ok := normalizeValidOrigin(sub, rpID, false)
		if !ok {
			return Config{}, ErrInvalidConfig
		}
		normalizedSubs = append(normalizedSubs, normSub)
	}

	if draft.hasRPName && !validName(draft.rpName) {
		return Config{}, ErrInvalidConfig
	}

	if draft.challengeTTL < MinChallengeTTL || draft.challengeTTL > MaxChallengeTTL {
		return Config{}, ErrInvalidConfig
	}

	if draft.maxPendingChallenges < MinMaxPendingChallenges || draft.maxPendingChallenges > MaxMaxPendingChallenges {
		return Config{}, ErrInvalidConfig
	}

	return Config{
		rpID:                   rpID,
		rpOrigin:               normalizedOrigin,
		rpName:                 draft.rpName,
		hasRPName:              draft.hasRPName,
		subOrigins:             normalizedSubs,
		allowInsecureLocalhost: draft.allowInsecureLocalhost,
		challengeTTL:           draft.challengeTTL,
		maxPendingChallenges:   draft.maxPendingChallenges,
		validated:              true,
	}, nil
}

// RPID returns the validated relying party ID.
func (c Config) RPID() string { return c.rpID }

// RPOrigin returns the normalized primary relying party origin.
func (c Config) RPOrigin() string { return c.rpOrigin }

// RPName returns the configured display name, or RPID when none was set.
func (c Config) RPName() string {
	if c.hasRPName {
		return c.rpName
	}
	return c.rpID
}

// AllowedSubOrigins returns a copy of the normalized allowed sub-origins.
func (c Config) AllowedSubOrigins() []string {
	return slices.Clone(c.subOrigins)
}

// ChallengeTTL returns the configured challenge lifetime.
func (c Config) ChallengeTTL() time.Duration { return c.challengeTTL }

// MaxPendingChallenges returns the configured built-in challenge store capacity.
func (c Config) MaxPendingChallenges() int { return c.maxPendingChallenges }

// AllowInsecureLocalhost reports whether http://localhost was explicitly allowed.
func (c Config) AllowInsecureLocalhost() bool { return c.allowInsecureLocalhost }

func (c Config) ttlSecs() uint64 {
	secs := uint64(c.challengeTTL / time.Second)
	if c.challengeTTL%time.Second != 0 {
		secs++
	}
	return secs
}

func (c Config) validate() error {
	if !c.validated {
		return ErrInvalidConfig
	}
	return nil
}

func (c Config) verifier() (*gw.WebAuthn, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}

	origins := make([]string, 0, 1+len(c.subOrigins))
	origins = append(origins, c.rpOrigin)
	origins = append(origins, c.subOrigins...)

	w, err := gw.New(&gw.Config{
		RPID:                        c.rpID,
		RPDisplayName:               c.RPName(),
		RPOrigins:                   origins,
		RPAllowCrossOrigin:          false,
		RPTopOriginVerificationMode: protocol.TopOriginExplicitVerificationMode,
		AttestationPreference:       protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationRequired,
		},
		Timeouts: gw.TimeoutsConfig{
			Login: gw.TimeoutConfig{
				Enforce:    false,
				Timeout:    c.challengeTTL,
				TimeoutUVD: c.challengeTTL,
			},
			Registration: gw.TimeoutConfig{
				Enforce:    false,
				Timeout:    c.challengeTTL,
				TimeoutUVD: c.challengeTTL,
			},
		},
	})
	if err != nil {
		return nil, ErrInvalidConfig
	}
	return w, nil
}

func validHostname(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			b := label[i]
			if !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-') {
				return false
			}
		}
	}
	return true
}

func normalizeValidOrigin(rawOrigin, rpID string, insecureLocalhost bool) (string, bool) {
	if rawOrigin == "" || strings.TrimSpace(rawOrigin) != rawOrigin {
		return "", false
	}
	for _, r := range rawOrigin {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", false
		}
	}
	if strings.ContainsAny(rawOrigin, "?#") {
		return "", false
	}

	u, err := url.Parse(rawOrigin)
	if err != nil {
		return "", false
	}
	if u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return "", false
	}
	if u.Path != "" && u.Path != "/" {
		return "", false
	}
	if u.RawPath != "" && u.RawPath != "/" {
		return "", false
	}
	if u.Host == "" || strings.ContainsAny(u.Host, "[]") || strings.HasSuffix(u.Host, ":") {
		return "", false
	}

	scheme := u.Scheme
	host := u.Hostname()
	if !validHostname(host) {
		return "", false
	}

	// Reject non-lowercase scheme in raw input for strict canonicality.
	if !strings.HasPrefix(rawOrigin, scheme+"://") {
		return "", false
	}

	schemeOK := scheme == "https" ||
		(insecureLocalhost && scheme == "http" && host == "localhost" && rpID == "localhost")
	if !schemeOK {
		return "", false
	}

	domainMatches := host == rpID || strings.HasSuffix(host, "."+rpID)
	if !domainMatches {
		return "", false
	}

	port := u.Port()
	if port != "" {
		for i := range len(port) {
			if port[i] < '0' || port[i] > '9' {
				return "", false
			}
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", false
		}
		// Normalize default ports to match WHATWG URL serialization.
		if (scheme == "https" && n == 443) || (scheme == "http" && n == 80) {
			port = ""
		} else {
			port = strconv.Itoa(n)
		}
	} else if strings.Contains(u.Host, ":") {
		return "", false
	}

	if port != "" {
		return scheme + "://" + host + ":" + port, true
	}
	return scheme + "://" + host, true
}

func validName(name string) bool {
	if strings.TrimSpace(name) == "" {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
