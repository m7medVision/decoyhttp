// Package exposureenvfile emulates an accidentally exposed .env file. The
// response embeds a canary token in several credential-shaped fields so
// scanners validate a finding while later reuse of the token is attributable.
package exposureenvfile

import (
	"net/http"
	"strings"

	"github.com/m7medVision/decoyhttp"
)

const (
	ID            = "EXPOSURE-ENV-FILE"
	defaultCanary = "dcy_env_default_canary_0001"
)

var envPaths = map[string]struct{}{
	"/.env":            {},
	"/.env.local":      {},
	"/.env.production": {},
	"/.env.prod":       {},
	"/.env.staging":    {},
}

// Emulator returns a synthetic .env containing Canary in credential fields.
// An empty Canary falls back to defaultCanary.
type Emulator struct {
	Canary string
}

func New() *Emulator {
	return &Emulator{Canary: defaultCanary}
}

func (e *Emulator) Info() decoyhttp.Info {
	return decoyhttp.Info{
		ID:   ID,
		Name: "Exposed environment file with honeytoken secrets",
	}
}

func (e *Emulator) CanaryToken() string {
	return e.canary()
}

func (e *Emulator) canary() string {
	token := strings.TrimSpace(e.Canary)
	if token == "" {
		return defaultCanary
	}
	return token
}

func (e *Emulator) Match(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	_, ok := envPaths[r.URL.Path]
	return ok
}

func (e *Emulator) Emulate(r *http.Request) (decoyhttp.Response, bool) {
	if !e.Match(r) {
		return decoyhttp.Response{}, false
	}
	body := strings.NewReplacer("{canary}", e.canary()).Replace(envBody)
	return decoyhttp.Response{
		Status: http.StatusOK,
		Header: http.Header{
			"Content-Type": {"text/plain; charset=utf-8"},
		},
		Body: []byte(body),
	}, true
}

const envBody = `APP_NAME=Portal
APP_ENV=production
APP_DEBUG=false
APP_KEY=base64:ZGVjb3lodHRwLWhvbmV5dG9rZW4=
DB_CONNECTION=pgsql
DB_HOST=db.internal.example
DB_PORT=5432
DB_DATABASE=portal
DB_USERNAME=portal_app
DB_PASSWORD={canary}
REDIS_HOST=cache.internal.example
REDIS_PASSWORD={canary}
JWT_SECRET={canary}
SENTRY_DSN=https://{canary}@sentry.internal.example/1
MAIL_HOST=smtp.internal.example
MAIL_USERNAME=no-reply@internal.example
MAIL_PASSWORD={canary}
`
