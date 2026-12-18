package decoyhttp

import "net/http"

type Persona struct {
	Name    string
	Headers http.Header
}
