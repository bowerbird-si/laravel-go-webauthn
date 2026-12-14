package laravelwebauthn

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/config"

	"github.com/bowerbird-si/laravel-go-webauthn"
)

// Config holds Laravel for Go WebAuthn settings. [New] reads WEBAUTHN_*
// environment variables first, then applies each configure callback in order.
type Config struct {
	// RPID is the canonical lowercase DNS relying party ID (WEBAUTHN_RP_ID).
	RPID string

	// RPOrigin is the primary relying party origin (WEBAUTHN_RP_ORIGIN).
	RPOrigin string

	// RPName is the optional relying party display name (WEBAUTHN_RP_NAME).
	// When empty, RPID is used.
	RPName string

	// AllowedSubOrigins lists additional HTTPS origins within RPID
	// (WEBAUTHN_ALLOWED_SUB_ORIGINS, comma-separated).
	AllowedSubOrigins []string

	// AllowInsecureLocalhost permits http://localhost when RPID is "localhost"
	// outside APP_ENV=production (WEBAUTHN_ALLOW_INSECURE_LOCALHOST, default false).
	AllowInsecureLocalhost bool

	// ChallengeTTL bounds pending challenge lifetimes from 30s to 900s
	// (WEBAUTHN_CHALLENGE_TTL, Go duration or integer seconds, default 300s).
	ChallengeTTL time.Duration

	// MaxPendingChallenges sets the built-in MemoryChallengeStore capacity from
	// 1 to 1,000,000 (WEBAUTHN_MAX_PENDING_CHALLENGES, default 10000).
	MaxPendingChallenges int

	// MaxBodyBytes is the default inclusive JSON body limit used by
	// [ReadRequestJSON] (WEBAUTHN_MAX_BODY_BYTES, default 65536).
	MaxBodyBytes int64

	// WebPaths lists route path patterns (matching [web.Request.Is], such as
	// "/webauthn/*") on Laravel's Web route group whose bodies should be
	// bounded before ValidateCSRFToken calls ParseInput
	// (WEBAUTHN_WEB_PATHS, comma-separated).
	WebPaths []string

	// Store replaces the built-in MemoryChallengeStore with a custom atomic
	// ChallengeStore implementation (code-only).
	Store webauthn.ChallengeStore

	// Clock overrides the Unix-second clock used for expiry checks (code-only).
	Clock func() uint64

	// Service installs a prebuilt *webauthn.Service directly, bypassing
	// construction from RPID/RPOrigin (code-only).
	Service *webauthn.Service
}

// DefaultConfig returns a [Config] populated with safe defaults.
func DefaultConfig() Config {
	return Config{
		ChallengeTTL:         webauthn.DefaultChallengeTTL,
		MaxPendingChallenges: webauthn.DefaultMaxPendingChallenges,
		MaxBodyBytes:         DefaultMaxBodyBytes,
	}
}

func (c *Config) readFrom(env *config.Env) {
	c.RPID = env.String("WEBAUTHN_RP_ID", c.RPID)
	c.RPOrigin = env.String("WEBAUTHN_RP_ORIGIN", c.RPOrigin)
	c.RPName = env.String("WEBAUTHN_RP_NAME", c.RPName)
	if raw, ok := env.Lookup("WEBAUTHN_ALLOWED_SUB_ORIGINS"); ok && strings.TrimSpace(raw) != "" {
		parts := strings.Split(raw, ",")
		subs := make([]string, len(parts))
		for i, p := range parts {
			subs[i] = strings.TrimSpace(p)
		}
		c.AllowedSubOrigins = subs
	}
	c.AllowInsecureLocalhost = env.Bool("WEBAUTHN_ALLOW_INSECURE_LOCALHOST", c.AllowInsecureLocalhost)
	c.ChallengeTTL = env.Value("WEBAUTHN_CHALLENGE_TTL", c.ChallengeTTL, parseDurationOrSeconds)
	c.MaxPendingChallenges = env.Int("WEBAUTHN_MAX_PENDING_CHALLENGES", c.MaxPendingChallenges)
	c.MaxBodyBytes = env.Value("WEBAUTHN_MAX_BODY_BYTES", c.MaxBodyBytes, parsePositiveInt64)
	if raw, ok := env.Lookup("WEBAUTHN_WEB_PATHS"); ok && strings.TrimSpace(raw) != "" {
		parts := strings.Split(raw, ",")
		paths := make([]string, len(parts))
		for i, p := range parts {
			paths[i] = strings.TrimSpace(p)
		}
		c.WebPaths = paths
	}
}

func parseDurationOrSeconds(raw string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if secs, err := strconv.ParseInt(raw, 10, 64); err == nil {
		if secs <= 0 || secs > math.MaxInt64/int64(time.Second) {
			return 0, errors.New("must be a positive duration")
		}
		return time.Duration(secs) * time.Second, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, errors.New("must be a positive duration such as 300s or 5m")
	}
	return d, nil
}

func parsePositiveInt64(raw string) (int64, error) {
	n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || n <= 0 {
		return 0, errors.New("must be a positive integer byte limit")
	}
	return n, nil
}

// ToCoreConfig builds and validates the core [webauthn.Config].
func (c Config) ToCoreConfig() (webauthn.Config, error) {
	opts := []webauthn.ConfigOption{
		webauthn.WithChallengeTTL(c.ChallengeTTL),
		webauthn.WithMaxPendingChallenges(c.MaxPendingChallenges),
	}
	if c.RPName != "" {
		opts = append(opts, webauthn.WithRPName(c.RPName))
	}
	if c.AllowInsecureLocalhost {
		opts = append(opts, webauthn.WithAllowInsecureLocalhost())
	}
	for _, sub := range c.AllowedSubOrigins {
		opts = append(opts, webauthn.WithAllowedSubOrigin(sub))
	}
	return webauthn.NewConfig(c.RPID, c.RPOrigin, opts...)
}

// String renders non-secret configuration fields for logging.
func (c Config) String() string {
	return fmt.Sprintf(
		"laravelwebauthn.Config{RPID:%q, RPOrigin:%q, RPName:%q, AllowedSubOrigins:%v, AllowInsecureLocalhost:%t, ChallengeTTL:%s, MaxPendingChallenges:%d, MaxBodyBytes:%d}",
		c.RPID, c.RPOrigin, c.RPName, c.AllowedSubOrigins, c.AllowInsecureLocalhost, c.ChallengeTTL, c.MaxPendingChallenges, c.MaxBodyBytes,
	)
}

// GoString renders non-secret configuration fields.
func (c Config) GoString() string { return c.String() }

// Format renders non-secret configuration fields for all fmt verbs.
func (c Config) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, c.String())
}

// LogValue renders non-secret configuration fields in structured logs.
func (c Config) LogValue() slog.Value {
	return slog.StringValue(c.String())
}

func (c Config) clone() Config {
	out := c
	out.AllowedSubOrigins = slices.Clone(c.AllowedSubOrigins)
	out.WebPaths = slices.Clone(c.WebPaths)
	return out
}
