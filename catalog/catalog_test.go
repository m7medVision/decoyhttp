package catalog_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/m7medVision/decoyhttp"
	"github.com/m7medVision/decoyhttp/catalog"
	cve2026142748 "github.com/m7medVision/decoyhttp/emulators/CVE-2026-142748"
	exposureenvfile "github.com/m7medVision/decoyhttp/emulators/EXPOSURE-ENV-FILE"
	exposuregitconfig "github.com/m7medVision/decoyhttp/emulators/EXPOSURE-GIT-CONFIG"
	"github.com/m7medVision/decoyhttp/internal/testutil/rawhttp"
	"github.com/m7medVision/decoyhttp/personas/iis"
)

const exploitTarget = `/(X(A))/:%E2%80%9D,1)%E2%80%A8Shared%20Sub%20New%E2%80%A8r.AppendHeader(%E2%80%9CX-Marker%E2%80%9D,%E2%80%9Cabcdefghijkl%E2%80%9D)%E2%80%A8/.../Windows/WinSxS/x/default.aspx`

func TestIDs(t *testing.T) {
	want := []string{cve2026142748.ID, exposureenvfile.ID, exposuregitconfig.ID}
	if got := catalog.IDs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("IDs = %#v, want %#v", got, want)
	}
}

func TestMiddlewareDisabled(t *testing.T) {
	middleware, err := catalog.Middleware(catalog.Config{})
	if err != nil {
		t.Fatalf("Middleware: %v", err)
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Real-App", "yes")
		_, _ = io.WriteString(w, "real")
	})
	rec := httptest.NewRecorder()
	middleware(next).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	if rec.Body.String() != "real" {
		t.Fatalf("body = %q", rec.Body.String())
	}
	if got := rec.Header().Get("Server"); got != "" {
		t.Fatalf("Server = %q", got)
	}
	if got := rec.Header().Get("X-Real-App"); got != "yes" {
		t.Fatalf("X-Real-App = %q", got)
	}
}

func TestMiddlewareRejectsInvalidConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  catalog.Config
		want string
	}{
		{name: "empty vulnerability", cfg: catalog.Config{Enabled: true}, want: "vulnerability is required"},
		{name: "unknown vulnerability", cfg: catalog.Config{Enabled: true, Vulnerability: "CVE-0000-0000"}, want: "unknown vulnerability"},
		{name: "invalid canary", cfg: catalog.Config{Enabled: true, Vulnerability: exposureenvfile.ID, Canary: "bad canary"}, want: "canary must be"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := catalog.Middleware(tc.cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestMiddlewareUsesConfiguredVulnerability(t *testing.T) {
	var hits int
	middleware, err := catalog.Middleware(
		catalog.Config{Enabled: true, Vulnerability: cve2026142748.ID},
		decoyhttp.WithOnHit(func(decoyhttp.Hit) { hits++ }),
	)
	if err != nil {
		t.Fatalf("Middleware: %v", err)
	}
	server := httptest.NewServer(middleware(iis.NewHandler()))
	defer server.Close()

	resp, body := rawhttp.Get(t, server.URL, "/")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Internet Information Services") {
		t.Fatalf("root response = %d %q", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Server"); got != "Microsoft-IIS/10.0" {
		t.Fatalf("Server = %q", got)
	}

	resp, body = rawhttp.Get(t, server.URL, exploitTarget)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("exploit status = %d", resp.StatusCode)
	}
	if got := resp.Header.Get("X-Marker"); got != "abcdefghijkl" {
		t.Fatalf("X-Marker = %q", got)
	}
	if !strings.Contains(body, "NEMESIIS-RCE:") {
		t.Fatalf("exploit body = %q", body)
	}
	if hits != 1 {
		t.Fatalf("hits = %d, want 1", hits)
	}
}

func TestResolveExposureProfile(t *testing.T) {
	resolved, err := catalog.Resolve(catalog.Config{
		Enabled:       true,
		Vulnerability: exposuregitconfig.ID,
		Canary:        "dcy_custom_canary_1234",
	})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resolved.ID != exposuregitconfig.ID || resolved.Canary != "dcy_custom_canary_1234" {
		t.Fatalf("resolved = %#v", resolved)
	}
	if got := resolved.Persona.Headers.Get("Server"); got != "nginx/1.24.0" {
		t.Fatalf("Server = %q", got)
	}
	if resolved.Handler == nil || resolved.Middleware == nil || resolved.ErrorPage == "" {
		t.Fatal("resolved profile is incomplete")
	}
}

func TestMiddlewareHoneytokenServesCanaryAndHit(t *testing.T) {
	for _, tc := range []struct {
		name   string
		id     string
		target string
	}{
		{name: "git config", id: exposuregitconfig.ID, target: "/.git/config"},
		{name: "env file", id: exposureenvfile.ID, target: "/.env"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const canary = "dcy_test_canary_abcdef"
			var hits []decoyhttp.Hit
			middleware, err := catalog.Middleware(
				catalog.Config{Enabled: true, Vulnerability: tc.id, Canary: canary},
				decoyhttp.WithOnHit(func(hit decoyhttp.Hit) { hits = append(hits, hit) }),
			)
			if err != nil {
				t.Fatalf("Middleware: %v", err)
			}
			server := httptest.NewServer(middleware(http.NotFoundHandler()))
			defer server.Close()

			resp, body := rawhttp.Get(t, server.URL, tc.target)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
			if got := resp.Header.Get("Server"); got != "nginx/1.24.0" {
				t.Fatalf("Server = %q", got)
			}
			if !strings.Contains(body, canary) {
				t.Fatalf("body missing canary %q:\n%s", canary, body)
			}
			if len(hits) != 1 || hits[0].Emulator.ID != tc.id || hits[0].Canary != canary {
				t.Fatalf("hits = %#v", hits)
			}
		})
	}
}

func TestMiddlewareGeneratesCanaryWhenUnset(t *testing.T) {
	var hit decoyhttp.Hit
	middleware, err := catalog.Middleware(
		catalog.Config{Enabled: true, Vulnerability: exposuregitconfig.ID},
		decoyhttp.WithOnHit(func(got decoyhttp.Hit) { hit = got }),
	)
	if err != nil {
		t.Fatalf("Middleware: %v", err)
	}
	server := httptest.NewServer(middleware(http.NotFoundHandler()))
	defer server.Close()

	resp, body := rawhttp.Get(t, server.URL, "/.git/config")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if !regexp.MustCompile(`^dcy_git_[0-9a-f]{32}$`).MatchString(hit.Canary) {
		t.Fatalf("generated canary = %q", hit.Canary)
	}
	if !strings.Contains(body, hit.Canary) {
		t.Fatalf("body missing generated canary %q", hit.Canary)
	}
}
