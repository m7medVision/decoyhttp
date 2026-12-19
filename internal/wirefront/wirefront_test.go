package wirefront_test

import (
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/m7medVision/decoyhttp"
	cve2026142748 "github.com/m7medVision/decoyhttp/emulators/CVE-2026-142748"
	"github.com/m7medVision/decoyhttp/internal/wirefront"
	"github.com/m7medVision/decoyhttp/personas/iis"
)

const exploitTarget = `/(X(A))/:%E2%80%9D,1)%E2%80%A8Shared%20Sub%20New%E2%80%A8r.AppendHeader(%E2%80%9CX-Marker%E2%80%9D,%E2%80%9Cabcdefghijkl%E2%80%9D)%E2%80%A8/.../Windows/WinSxS/x/default.aspx`

func startDecoy(t *testing.T) string {
	t.Helper()

	engine, err := decoyhttp.New(iis.NewPersona(), cve2026142748.New())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	wrapped := wirefront.Listener(listener, wirefront.Options{
		Persona:        iis.NewPersona(),
		BadRequestPage: iis.BadRequestPage(),
	})
	server := &http.Server{
		Handler:           engine.Middleware(iis.NewHandler()),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = server.Serve(wrapped) }()
	t.Cleanup(func() { _ = server.Close() })

	return listener.Addr().String()
}

func roundTrip(t *testing.T, addr, request string) string {
	t.Helper()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("deadline: %v", err)
	}
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatalf("write: %v", err)
	}
	response, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return string(response)
}

func TestMalformedHeaderGetsPersonaBadRequest(t *testing.T) {
	addr := startDecoy(t)
	resp := roundTrip(t, addr, "GET / HTTP/1.1\r\nHost: x\r\nBad Header: y\r\nConnection: close\r\n\r\n")

	if !strings.HasPrefix(resp, "HTTP/1.1 400 Bad Request\r\n") {
		t.Fatalf("response = %q", firstLine(resp))
	}
	for _, want := range []string{
		"Server: Microsoft-IIS/10.0\r\n",
		"X-AspNet-Version: 4.0.30319\r\n",
		"X-Powered-By: ASP.NET\r\n",
		"<h1>HTTP Error 400.0 - Bad Request</h1>",
	} {
		if !strings.Contains(resp, want) {
			t.Errorf("response missing %q:\n%s", want, resp)
		}
	}
	for _, leak := range []string{"invalid header name", "X-Aspnet-Version"} {
		if strings.Contains(resp, leak) {
			t.Errorf("response leaked %q:\n%s", leak, resp)
		}
	}
}

func TestUnsupportedHTTPVersionIsRewritten(t *testing.T) {
	addr := startDecoy(t)
	resp := roundTrip(t, addr, "GET / HTTP/9.9\r\nHost: x\r\nConnection: close\r\n\r\n")

	if !strings.HasPrefix(resp, "HTTP/1.1 400 Bad Request\r\n") {
		t.Fatalf("response = %q", firstLine(resp))
	}
	for _, leak := range []string{"505", "unsupported protocol version"} {
		if strings.Contains(resp, leak) {
			t.Errorf("response leaked %q:\n%s", leak, resp)
		}
	}
	if !strings.Contains(resp, "Server: Microsoft-IIS/10.0\r\n") {
		t.Errorf("response missing persona headers:\n%s", resp)
	}
}

func TestOptionsStarCarriesPersonaHeaders(t *testing.T) {
	addr := startDecoy(t)
	resp := roundTrip(t, addr, "OPTIONS * HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")

	if !strings.HasPrefix(resp, "HTTP/1.1 200 OK\r\n") {
		t.Fatalf("response = %q", firstLine(resp))
	}
	for _, want := range []string{
		"Server: Microsoft-IIS/10.0\r\n",
		"X-AspNet-Version: 4.0.30319\r\n",
		"X-Powered-By: ASP.NET\r\n",
	} {
		if !strings.Contains(resp, want) {
			t.Errorf("response missing %q:\n%s", want, resp)
		}
	}
}

func TestNormalResponsesUseExactPersonaHeaderCase(t *testing.T) {
	addr := startDecoy(t)

	root := roundTrip(t, addr, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	if !strings.HasPrefix(root, "HTTP/1.1 200 OK\r\n") {
		t.Fatalf("root response = %q", firstLine(root))
	}
	for _, want := range []string{
		"Server: Microsoft-IIS/10.0\r\n",
		"X-AspNet-Version: 4.0.30319\r\n",
		"X-Powered-By: ASP.NET\r\n",
	} {
		if !strings.Contains(root, want) {
			t.Errorf("root response missing %q:\n%s", want, root)
		}
	}
	if strings.Contains(root, "X-Aspnet-Version") {
		t.Errorf("root response used canonicalized header case:\n%s", root)
	}

	exploit := roundTrip(t, addr, "GET "+exploitTarget+" HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	if !strings.HasPrefix(exploit, "HTTP/1.1 200 OK\r\n") {
		t.Fatalf("exploit response = %q", firstLine(exploit))
	}
	for _, want := range []string{
		"X-Marker: abcdefghijkl\r\n",
		"X-AspNet-Version: 4.0.30319\r\n",
		"NEMESIIS-RCE:WIN-DECOY01",
	} {
		if !strings.Contains(exploit, want) {
			t.Errorf("exploit response missing %q:\n%s", want, exploit)
		}
	}
}

func firstLine(resp string) string {
	line, _, _ := strings.Cut(resp, "\r\n")
	return line
}
