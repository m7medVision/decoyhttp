package main_test

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/m7medVision/decoyhttp/internal/testutil/rawhttp"
)

const exploitTarget = `/(X(A))/:%E2%80%9D,1)%E2%80%A8Shared%20Sub%20New%E2%80%A8r.AppendHeader(%E2%80%9CX-Marker%E2%80%9D,%E2%80%9Cabcdefghijkl%E2%80%9D)%E2%80%A8/.../Windows/WinSxS/x/default.aspx`

// TestServerEmulatesConfiguredVulnerability runs the shipped binary the way an
// operator would and proves the decoy answers over a real socket.
func TestServerEmulatesConfiguredVulnerability(t *testing.T) {
	addr := startServer(t, "-enabled=true")

	resp, body := rawhttp.Get(t, "http://"+addr, "/")
	if resp.StatusCode != 200 || !strings.Contains(body, "Internet Information Services") {
		t.Fatalf("root response = %d %q, want the IIS default page", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Server"); got != "Microsoft-IIS/10.0" {
		t.Fatalf("Server = %q, want the IIS persona header", got)
	}

	resp, body = rawhttp.Get(t, "http://"+addr, exploitTarget)
	if resp.StatusCode != 200 {
		t.Fatalf("exploit status = %d, want 200", resp.StatusCode)
	}
	if got := resp.Header.Get("X-Marker"); got != "abcdefghijkl" {
		t.Fatalf("X-Marker = %q, want the scanner marker echoed back", got)
	}
	if !strings.Contains(body, "NEMESIIS-RCE:") {
		t.Fatalf("exploit body = %q, want the synthetic NemesIIS body", body)
	}
}

type hookEvent struct {
	Event    string `json:"event"`
	Emulator struct {
		ID string `json:"id"`
	} `json:"emulator"`
	Path    string   `json:"path"`
	Canary  string   `json:"canary_token"`
	Signals []string `json:"signals"`
}

func TestServerHoneytokenWebhookAndCanaryReplay(t *testing.T) {
	const canary = "dcy_cmd_test_token_1234"
	events := make(chan hookEvent, 4)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var event hookEvent
		if err := json.NewDecoder(r.Body).Decode(&event); err != nil {
			t.Errorf("decode webhook payload: %v", err)
		}
		events <- event
		w.WriteHeader(http.StatusNoContent)
	}))
	defer hook.Close()

	addr := startServer(t,
		"-vulnerability=EXPOSURE-GIT-CONFIG",
		"-canary="+canary,
		"-webhook-url="+hook.URL,
	)

	resp, body := rawhttp.Get(t, "http://"+addr, "/.git/config")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, canary) {
		t.Fatalf("git config response = %d %q, want canary", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Server"); got != "nginx/1.24.0" {
		t.Fatalf("Server = %q, want nginx persona", got)
	}

	first := waitEvent(t, events)
	if first.Event != "decoy.hit" || first.Emulator.ID != "EXPOSURE-GIT-CONFIG" ||
		first.Path != "/.git/config" || first.Canary != canary {
		t.Fatalf("first webhook event = %#v", first)
	}

	req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+canary)
	client := &http.Client{Timeout: 3 * time.Second}
	replayResp, err := client.Do(req)
	if err != nil {
		t.Fatalf("canary replay request: %v", err)
	}
	_, _ = io.Copy(io.Discard, replayResp.Body)
	_ = replayResp.Body.Close()

	second := waitEvent(t, events)
	if second.Event != "canary.replay" || second.Emulator.ID != "CANARY-REPLAY" || second.Canary != canary {
		t.Fatalf("second webhook event = %#v", second)
	}
}

func waitEvent(t *testing.T, events <-chan hookEvent) hookEvent {
	t.Helper()
	select {
	case event := <-events:
		return event
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for webhook event")
		return hookEvent{}
	}
}

// TestServerDisabledDelegates proves the disabled configuration is an identity
// middleware: the exploit path falls through to the persona's own 404.
func TestServerDisabledDelegates(t *testing.T) {
	addr := startServer(t, "-enabled=false")

	resp, body := rawhttp.Get(t, "http://"+addr, exploitTarget)
	if resp.StatusCode != 404 {
		t.Fatalf("exploit status = %d, want 404 from the persona handler", resp.StatusCode)
	}
	if got := resp.Header.Get("X-Marker"); got != "" {
		t.Fatalf("X-Marker = %q, want no decoy response while disabled", got)
	}
	if !strings.Contains(body, "404.0 - Not Found") {
		t.Fatalf("body = %q, want the IIS not-found page", body)
	}
}

func startServer(t *testing.T, args ...string) string {
	t.Helper()

	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skipf("go toolchain unavailable: %v", err)
	}

	binary := filepath.Join(t.TempDir(), "decoyhttp")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	build := exec.Command(goTool, "build", "-o", binary, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build server: %v\n%s", err, out)
	}

	addr := freeAddr(t)
	logFile, err := os.CreateTemp(t.TempDir(), "server-*.log")
	if err != nil {
		t.Fatalf("create log file: %v", err)
	}
	t.Cleanup(func() { _ = logFile.Close() })

	cmd := exec.Command(binary, append([]string{"-addr", addr}, args...)...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-done
	})

	waitReady(t, addr, done, logFile)
	return addr
}

func freeAddr(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	addr := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatalf("release port: %v", err)
	}
	return addr
}

func waitReady(t *testing.T, addr string, done <-chan struct{}, logFile *os.File) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-done:
			t.Fatalf("server exited before accepting connections\n%s", readLog(logFile))
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("server never accepted connections on %s\n%s", addr, readLog(logFile))
}

func readLog(logFile *os.File) string {
	data, err := os.ReadFile(logFile.Name())
	if err != nil {
		return "(server log unavailable: " + err.Error() + ")"
	}
	return string(data)
}
