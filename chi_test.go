package decoyhttp_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7medVision/decoyhttp"
	"github.com/m7medVision/decoyhttp/internal/testutil/rawhttp"
)

func TestChiMiddleware(t *testing.T) {
	emulator := matchingStub("decoy")
	emulator.matchFunc = func(r *http.Request) bool { return r.URL.Path == "/probe" }
	engine := newEngine(t, decoyhttp.Persona{
		Name:    "iis",
		Headers: http.Header{"Server": {"Microsoft-IIS/10.0"}},
	}, emulator)

	router := chi.NewRouter()
	router.Use(engine.Middleware)
	router.Get("/health", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	})
	server := httptest.NewServer(router)
	defer server.Close()

	resp, body := rawhttp.Get(t, server.URL, "/health")
	if resp.StatusCode != http.StatusOK || body != "ok" {
		t.Fatalf("health response = %d %q", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Server"); got != "Microsoft-IIS/10.0" {
		t.Fatalf("Server = %q", got)
	}

	resp, body = rawhttp.Get(t, server.URL, "/probe")
	if resp.StatusCode != http.StatusOK || body != "decoy" {
		t.Fatalf("decoy response = %d %q", resp.StatusCode, body)
	}
	if got := resp.Header.Get("X-Decoy"); got != "1" {
		t.Fatalf("X-Decoy = %q", got)
	}
}
