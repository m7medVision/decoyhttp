package catalog_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/m7medVision/decoyhttp"
	"github.com/m7medVision/decoyhttp/catalog"
	cve2026142748 "github.com/m7medVision/decoyhttp/emulators/CVE-2026-142748"
	"github.com/m7medVision/decoyhttp/internal/testutil/rawhttp"
	"github.com/m7medVision/decoyhttp/personas/iis"
)

const exploitTarget = `/(X(A))/:%E2%80%9D,1)%E2%80%A8Shared%20Sub%20New%E2%80%A8r.AppendHeader(%E2%80%9CX-Marker%E2%80%9D,%E2%80%9Cabcdefghijkl%E2%80%9D)%E2%80%A8/.../Windows/WinSxS/x/default.aspx`

func TestIDs(t *testing.T) {
	want := []string{cve2026142748.ID}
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
