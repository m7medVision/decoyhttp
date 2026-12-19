package catalog

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"github.com/m7medVision/decoyhttp"
	cve2026142748 "github.com/m7medVision/decoyhttp/emulators/CVE-2026-142748"
	exposureenvfile "github.com/m7medVision/decoyhttp/emulators/EXPOSURE-ENV-FILE"
	exposuregitconfig "github.com/m7medVision/decoyhttp/emulators/EXPOSURE-GIT-CONFIG"
	"github.com/m7medVision/decoyhttp/personas/iis"
	"github.com/m7medVision/decoyhttp/personas/nginx"
)

type Config struct {
	Enabled       bool
	Vulnerability string
	// Canary overrides the honeytoken token embedded by exposure emulators.
	// When empty, one is generated per middleware instance.
	Canary string
}

// Resolved is the concrete profile selected for one vulnerability ID.
type Resolved struct {
	ID         string
	Persona    decoyhttp.Persona
	Handler    http.Handler
	ErrorPage  string
	Canary     string
	Middleware func(http.Handler) http.Handler
}

type profile struct {
	persona   decoyhttp.Persona
	emulator  decoyhttp.Emulator
	handler   http.Handler
	errorPage string
	canary    string
}

var canaryPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{8,128}$`)

var profiles = map[string]func(Config) (profile, error){
	cve2026142748.ID: buildCVE,
	exposuregitconfig.ID: func(cfg Config) (profile, error) {
		return buildExposure(cfg, "dcy_git_", func(canary string) decoyhttp.Emulator {
			emulator := exposuregitconfig.New()
			emulator.Canary = canary
			return emulator
		})
	},
	exposureenvfile.ID: func(cfg Config) (profile, error) {
		return buildExposure(cfg, "dcy_env_", func(canary string) decoyhttp.Emulator {
			emulator := exposureenvfile.New()
			emulator.Canary = canary
			return emulator
		})
	},
}

func buildCVE(Config) (profile, error) {
	return profile{
		persona:   iis.NewPersona(),
		emulator:  cve2026142748.New(),
		handler:   iis.NewHandler(),
		errorPage: iis.BadRequestPage(),
	}, nil
}

func buildExposure(cfg Config, prefix string, newEmulator func(string) decoyhttp.Emulator) (profile, error) {
	canary, err := resolveCanary(cfg.Canary, prefix)
	if err != nil {
		return profile{}, err
	}
	return profile{
		persona:   nginx.NewPersona(),
		emulator:  newEmulator(canary),
		handler:   nginx.NewHandler(),
		errorPage: nginx.BadRequestPage(),
		canary:    canary,
	}, nil
}

func resolveCanary(configured, prefix string) (string, error) {
	token := strings.TrimSpace(configured)
	if token == "" {
		buf := make([]byte, 16)
		if _, err := rand.Read(buf); err != nil {
			return "", fmt.Errorf("catalog: generate canary: %w", err)
		}
		return prefix + hex.EncodeToString(buf), nil
	}
	if !canaryPattern.MatchString(token) {
		return "", errors.New("catalog: canary must be 8-128 characters of [A-Za-z0-9_-]")
	}
	return token, nil
}

func IDs() []string {
	ids := make([]string, 0, len(profiles))
	for id := range profiles {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func Middleware(cfg Config, opts ...decoyhttp.Option) (func(http.Handler) http.Handler, error) {
	if !cfg.Enabled {
		return identity, nil
	}
	resolved, err := Resolve(cfg, opts...)
	if err != nil {
		return nil, err
	}
	return resolved.Middleware, nil
}

// Resolve returns the persona, standalone handler, error page, canary token,
// and configured middleware for one vulnerability ID.
func Resolve(cfg Config, opts ...decoyhttp.Option) (*Resolved, error) {
	id := strings.TrimSpace(cfg.Vulnerability)
	if id == "" {
		return nil, errors.New("catalog: vulnerability is required when enabled")
	}
	build, ok := profiles[id]
	if !ok {
		return nil, fmt.Errorf("catalog: unknown vulnerability %q; known: %s", id, strings.Join(IDs(), ", "))
	}

	selected, err := build(cfg)
	if err != nil {
		return nil, err
	}
	engine, err := decoyhttp.New(selected.persona, selected.emulator, opts...)
	if err != nil {
		return nil, err
	}
	middleware := engine.Middleware
	if !cfg.Enabled {
		middleware = identity
	}
	return &Resolved{
		ID:         id,
		Persona:    selected.persona,
		Handler:    selected.handler,
		ErrorPage:  selected.errorPage,
		Canary:     selected.canary,
		Middleware: middleware,
	}, nil
}

func identity(next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	return next
}
