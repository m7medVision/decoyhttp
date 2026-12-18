package decoyhttp

import (
	"fmt"
	"net/http"
)

type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

func (r Response) validate() error {
	status := r.Status
	if status == 0 {
		status = http.StatusOK
	}
	if status < 100 || status > 999 {
		return fmt.Errorf("invalid status %d", r.Status)
	}
	return validateHeaders(r.Header)
}

func (r Response) writeTo(w http.ResponseWriter) {
	status := r.Status
	if status == 0 {
		status = http.StatusOK
	}
	for key, values := range r.Header {
		w.Header().Del(key)
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(status)
	if len(r.Body) > 0 {
		_, _ = w.Write(r.Body)
	}
}
