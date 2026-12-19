package exposureenvfile_test

import (
	"net/http"
	"strings"
	"testing"

	exposureenvfile "github.com/m7medVision/decoyhttp/emulators/EXPOSURE-ENV-FILE"
	"github.com/m7medVision/decoyhttp/internal/testutil/rawhttp"
)

func TestEmulatorServesCanary(t *testing.T) {
	emulator := exposureenvfile.New()
	req := rawhttp.Request(t, "/.env")

	resp, ok := emulator.Emulate(req)
	if !ok {
		t.Fatal("Emulate ok = false, want true")
	}
	if resp.Status != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.Status)
	}
	token := emulator.CanaryToken()
	if token == "" {
		t.Fatal("CanaryToken is empty")
	}
	if !strings.Contains(string(resp.Body), "DB_PASSWORD="+token) {
		t.Fatalf("body does not contain canary %q:\n%s", token, resp.Body)
	}
}

func TestMatchAcceptsCommonEnvPaths(t *testing.T) {
	emulator := exposureenvfile.New()
	for _, path := range []string{"/.env", "/.env.local", "/.env.production", "/.env.prod", "/.env.staging"} {
		req := rawhttp.Request(t, path)
		if !emulator.Match(req) {
			t.Errorf("path %q did not match", path)
		}
	}
}

func TestMatchRejectsOtherRequests(t *testing.T) {
	emulator := exposureenvfile.New()
	cases := []struct {
		name   string
		method string
		target string
	}{
		{name: "root", method: http.MethodGet, target: "/"},
		{name: "similar path", method: http.MethodGet, target: "/.env.example"},
		{name: "nested path", method: http.MethodGet, target: "/app/.env"},
		{name: "post", method: http.MethodPost, target: "/.env"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := rawhttp.Request(t, tc.target)
			req.Method = tc.method
			if emulator.Match(req) {
				t.Fatal("Match = true, want false")
			}
			if _, ok := emulator.Emulate(req); ok {
				t.Fatal("Emulate ok = true, want false")
			}
		})
	}
}

func TestEmptyCanaryFallsBackToDefault(t *testing.T) {
	emulator := &exposureenvfile.Emulator{}
	req := rawhttp.Request(t, "/.env")
	resp, ok := emulator.Emulate(req)
	if !ok {
		t.Fatal("Emulate ok = false, want true")
	}
	if token := emulator.CanaryToken(); token != "dcy_env_default_canary_0001" {
		t.Fatalf("CanaryToken = %q", token)
	}
	if !strings.Contains(string(resp.Body), "dcy_env_default_canary_0001") {
		t.Fatalf("body missing fallback canary:\n%s", resp.Body)
	}
}
