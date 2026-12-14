package laravelwebauthn

import (
	"context"
	"errors"
	"fmt"
	"slices"

	laravel "go.laravel.com"
	"go.laravel.com/config"

	"github.com/bowerbird-si/laravel-go-webauthn"
)

// Package installs WebAuthn verification into a Laravel for Go application.
// Register builds fresh immutable state per application, so one Package value
// can be reused across parallel tests.
type Package struct {
	configure []func(cfg *Config)
}

// New returns a [*Package]. Each configure callback runs after WEBAUTHN_*
// environment variables have been read:
//
//	laravel.Options{
//		Packages: []laravel.Package{
//			laravelwebauthn.New(func(cfg *laravelwebauthn.Config) {
//				cfg.RPID = "example.com"
//				cfg.RPOrigin = "https://example.com"
//				cfg.RPName = "Example"
//			}),
//		},
//	}
func New(configure ...func(cfg *Config)) *Package {
	return &Package{configure: slices.Clone(configure)}
}

// Register installs the validated [*webauthn.Service] and [Config] in app.
// It returns an error on invalid configuration or when AllowInsecureLocalhost
// is enabled in APP_ENV=production.
func (p *Package) Register(app *laravel.Registrar) error {
	if p == nil {
		return errors.New("laravelwebauthn: package is nil; construct it with New")
	}

	cfg := DefaultConfig()
	cfg.readFrom(app.Env())
	if err := app.Env().Err(); err != nil {
		return fmt.Errorf("laravelwebauthn: %w", err)
	}
	for _, change := range p.configure {
		if change != nil {
			change(&cfg)
		}
	}

	svc, err := newAppService(cfg, app.Config().App.Env)
	if err != nil {
		return fmt.Errorf("laravelwebauthn: %w", err)
	}

	app.Services(svc)
	if len(svc.config.WebPaths) > 0 {
		paths := slices.Clone(svc.config.WebPaths)
		limit := svc.config.MaxBodyBytes
		app.Middleware(func(m *laravel.Middleware) {
			m.Web.Prepend(MiddlewareForPaths(paths, limit))
		})
	}
	return nil
}

type appService struct {
	webauthn *webauthn.Service
	config   Config
}

func newAppService(cfg Config, env config.Environment) (*appService, error) {
	if cfg.MaxBodyBytes <= 0 {
		return nil, fmt.Errorf("MaxBodyBytes must be positive: %w", webauthn.ErrInvalidConfig)
	}
	if env == config.Production && cfg.AllowInsecureLocalhost {
		return nil, errors.New("AllowInsecureLocalhost cannot be enabled when APP_ENV=production")
	}
	for _, p := range cfg.WebPaths {
		if p == "" {
			return nil, fmt.Errorf("WebPaths contains an empty pattern: %w", webauthn.ErrInvalidConfig)
		}
	}

	svc := cfg.Service
	if svc != nil {
		if err := svc.Validate(); err != nil {
			return nil, err
		}
		if env == config.Production && svc.AllowInsecureLocalhost() {
			return nil, errors.New("Config.Service allows insecure localhost, which cannot be enabled when APP_ENV=production")
		}
	} else {
		coreCfg, err := cfg.ToCoreConfig()
		if err != nil {
			return nil, err
		}
		var opts []webauthn.ServiceOption
		if cfg.Store != nil {
			opts = append(opts, webauthn.WithStore(cfg.Store))
		}
		if cfg.Clock != nil {
			opts = append(opts, webauthn.WithClock(cfg.Clock))
		}
		svc, err = webauthn.NewService(coreCfg, opts...)
		if err != nil {
			return nil, err
		}
	}

	return &appService{
		webauthn: svc,
		config:   cfg.clone(),
	}, nil
}

func appServiceFrom(ctx context.Context) *appService {
	return laravel.ServicesOf[*appService](ctx)
}

// From returns the application's registered [*webauthn.Service].
// Like [laravel.ServicesOf], From panics when ctx carries no application that
// registered [Package].
func From(ctx context.Context) *webauthn.Service {
	return appServiceFrom(ctx).webauthn
}

// ConfigFrom returns a copy of the application's validated [Config].
func ConfigFrom(ctx context.Context) Config {
	return appServiceFrom(ctx).config.clone()
}
