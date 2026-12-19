package exposuregitconfig_test

import (
	"net/http"
	"strings"
	"testing"

	exposuregitconfig "github.com/m7medVision/decoyhttp/emulators/EXPOSURE-GIT-CONFIG"
	"github.com/m7medVision/decoyhttp/internal/testutil/rawhttp"
)

func TestEmulatorServesCanary(t *testing.T) {
	emulator := exposuregitconfig.New()
	req := rawhttp.Request(t, "/.git/config")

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
	if !strings.Contains(string(resp.Body), token) {
		t.Fatalf("body does not contain canary %q:\n%s", token, resp.Body)
	}
	if !strings.Contains(string(resp.Body), "[remote \"origin\"]") {
		t.Fatalf("body is not git-config shaped:\n%s", resp.Body)
	}
}

func TestEmulatorUsesCustomCanary(t *testing.T) {
	emulator := &exposuregitconfig.Emulator{Canary: "dcy_custom_git_token"}
	req := rawhttp.Request(t, "/.git/config")
	resp, ok := emulator.Emulate(req)
	if !ok {
		t.Fatal("Emulate ok = false, want true")
	}
	if got := emulator.CanaryToken(); got != "dcy_custom_git_token" {
		t.Fatalf("CanaryToken = %q", got)
	}
	if !strings.Contains(string(resp.Body), "dcy_custom_git_token") {
		t.Fatalf("body does not contain custom canary:\n%s", resp.Body)
	}
}

func TestMatchRejectsOtherRequests(t *testing.T) {
	emulator := exposuregitconfig.New()
	cases := []struct {
		name   string
		method string
		target string
	}{
		{name: "root", method: http.MethodGet, target: "/"},
		{name: "git head", method: http.MethodGet, target: "/.git/HEAD"},
		{name: "other path", method: http.MethodGet, target: "/api/config"},
		{name: "post", method: http.MethodPost, target: "/.git/config"},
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

func TestMatchAcceptsHeadAndQuery(t *testing.T) {
	emulator := exposuregitconfig.New()
	req := rawhttp.Request(t, "/.git/config?x=1")
	if !emulator.Match(req) {
		t.Fatal("GET with query did not match")
	}
	req.Method = http.MethodHead
	if !emulator.Match(req) {
		t.Fatal("HEAD did not match")
	}
}
