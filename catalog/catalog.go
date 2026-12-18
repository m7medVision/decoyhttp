package catalog

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/m7medVision/decoyhttp"
	cve2026142748 "github.com/m7medVision/decoyhttp/emulators/CVE-2026-142748"
	"github.com/m7medVision/decoyhttp/personas/iis"
)

type Config struct {
	Enabled       bool
	Vulnerability string
}

type profile struct {
	persona  decoyhttp.Persona
	emulator decoyhttp.Emulator
}

var profiles = map[string]func() profile{
	cve2026142748.ID: func() profile {
		return profile{
			persona:  iis.NewPersona(),
			emulator: cve2026142748.New(),
		}
	},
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
		return func(next http.Handler) http.Handler {
			if next == nil {
				next = http.NotFoundHandler()
			}
			return next
		}, nil
	}

	id := strings.TrimSpace(cfg.Vulnerability)
	if id == "" {
		return nil, errors.New("catalog: vulnerability is required when enabled")
	}
	build, ok := profiles[id]
	if !ok {
		return nil, fmt.Errorf("catalog: unknown vulnerability %q; known: %s", id, strings.Join(IDs(), ", "))
	}

	selected := build()
	engine, err := decoyhttp.New(selected.persona, selected.emulator, opts...)
	if err != nil {
		return nil, err
	}
	return engine.Middleware, nil
}
