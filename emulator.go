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
