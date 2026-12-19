package decoyhttp

import "net/http"

type Info struct {
	ID   string
	Name string
}

type Emulator interface {
	Info() Info
	Match(r *http.Request) bool
	Emulate(r *http.Request) (Response, bool)
}

// CanaryEmulator is implemented by emulators that embed a honeytoken token in
// their synthetic response. The engine copies the token into Hit.Canary.
type CanaryEmulator interface {
	CanaryToken() string
}
