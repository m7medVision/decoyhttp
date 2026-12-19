// Package exposuregitconfig emulates an accidentally exposed Git repository
// configuration. The response embeds a canary token in the remote credential
// so scanners validate a finding while any later reuse of the token is
// attributable.
package exposuregitconfig

import (
	"net/http"
	"strings"

	"github.com/m7medVision/decoyhttp"
)

const (
	ID            = "EXPOSURE-GIT-CONFIG"
	defaultCanary = "dcg_default_canary_0001"
	configPath    = "/.git/config"
)

// Emulator returns a synthetic .git/config containing Canary in the remote
// URL credential. An empty Canary falls back to defaultCanary.
type Emulator struct {
	Canary string
}

func New() *Emulator {
	return &Emulator{Canary: defaultCanary}
}

func (e *Emulator) Info() decoyhttp.Info {
	return decoyhttp.Info{
		ID:   ID,
		Name: "Exposed Git configuration with honeytoken credential",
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
	return r.URL.Path == configPath
}

func (e *Emulator) Emulate(r *http.Request) (decoyhttp.Response, bool) {
	if !e.Match(r) {
		return decoyhttp.Response{}, false
	}
	body := strings.NewReplacer("{canary}", e.canary()).Replace(configBody)
	return decoyhttp.Response{
		Status: http.StatusOK,
		Header: http.Header{
			"Content-Type": {"text/plain; charset=utf-8"},
		},
		Body: []byte(body),
	}, true
}

const configBody = `[core]
	repositoryformatversion = 0
	filemode = true
	bare = false
	logallrefupdates = true
[remote "origin"]
	url = https://deploy:{canary}@git.internal.example/company/portal.git
	fetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
	remote = origin
	merge = refs/heads/main
[user]
	name = Deploy Bot
	email = deploy-bot@internal.example
[credential]
	helper = store
`
