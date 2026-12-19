package webhook_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/m7medVision/decoyhttp"
	"github.com/m7medVision/decoyhttp/detect"
	"github.com/m7medVision/decoyhttp/webhook"
)

type received struct {
	header http.Header
	body   []byte
}

func TestNotifyDeliversSignedPayload(t *testing.T) {
	const secret = "webhook-secret"
	got := make(chan received, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- received{header: r.Header.Clone(), body: body}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	notifier, err := webhook.New(webhook.Config{
		URL:         server.URL,
		Secret:      secret,
		QueueSize:   8,
		Timeout:     2 * time.Second,
		MaxAttempts: 1,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	hit := decoyhttp.Hit{
		Time:       time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC),
		Emulator:   decoyhttp.Info{ID: "EXPOSURE-GIT-CONFIG", Name: "exposed git config"},
		Method:     http.MethodGet,
		Path:       "/.git/config",
		RawQuery:   "x=1",
		RemoteAddr: "203.0.113.4:5555",
		ClientIP:   "203.0.113.4",
		UserAgent:  "Nuclei - Open-source project",
		Referer:    "http://example.test/",
		Canary:     "dcy_git_token_1234",
	}
	notifier.Notify(hit)

	var req received
	select {
	case req = <-got:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for webhook")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := notifier.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	if got := req.header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q", got)
	}
	if got := req.header.Get("X-Decoy-Event"); got != "decoy.hit" {
		t.Fatalf("X-Decoy-Event = %q", got)
	}
	timestamp := req.header.Get("X-Decoy-Timestamp")
	if timestamp == "" {
		t.Fatal("X-Decoy-Timestamp is empty")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(req.body)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if got := req.header.Get("X-Decoy-Signature"); got != wantSig {
		t.Fatalf("X-Decoy-Signature = %q, want %q", got, wantSig)
	}

	var payload struct {
		Event    string `json:"event"`
		Emulator struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"emulator"`
		Method      string   `json:"method"`
		Path        string   `json:"path"`
		Query       string   `json:"query"`
		ClientIP    string   `json:"client_ip"`
		UserAgent   string   `json:"user_agent"`
		Referer     string   `json:"referer"`
		CanaryToken string   `json:"canary_token"`
		Signals     []string `json:"signals"`
	}
	if err := json.Unmarshal(req.body, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v\n%s", err, req.body)
	}
	if payload.Event != "decoy.hit" || payload.Emulator.ID != "EXPOSURE-GIT-CONFIG" || payload.Method != http.MethodGet {
		t.Fatalf("payload = %#v", payload)
	}
	if payload.Path != "/.git/config" || payload.Query != "x=1" || payload.ClientIP != "203.0.113.4" {
		t.Fatalf("payload request fields = %#v", payload)
	}
	if payload.CanaryToken != "dcy_git_token_1234" || payload.UserAgent != hit.UserAgent || payload.Referer != hit.Referer {
		t.Fatalf("payload attribution fields = %#v", payload)
	}
	if len(payload.Signals) != 2 || payload.Signals[0] != "scanner:nuclei" || payload.Signals[1] != "honeytoken:issued" {
		t.Fatalf("payload signals = %#v", payload.Signals)
	}
}

func TestNotifyRetriesTransientFailures(t *testing.T) {
	var attempts atomic.Int32
	delivered := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) < 3 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		delivered <- struct{}{}
	}))
	defer server.Close()

	notifier, err := webhook.New(webhook.Config{
		URL:         server.URL,
		QueueSize:   2,
		Timeout:     time.Second,
		MaxAttempts: 3,
		Backoff:     5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	notifier.Enqueue(decoyhttp.Hit{Method: http.MethodGet, Path: "/.env"})

	select {
	case <-delivered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for retried delivery")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := notifier.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if got := attempts.Load(); got != 3 {
		t.Fatalf("attempts = %d, want 3", got)
	}
}

func TestBoundedQueueDropsAndDrains(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var delivered atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if delivered.Add(1) == 1 {
			started <- struct{}{}
			<-release
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	notifier, err := webhook.New(webhook.Config{
		URL:         server.URL,
		QueueSize:   1,
		Timeout:     5 * time.Second,
		MaxAttempts: 1,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if !notifier.Enqueue(decoyhttp.Hit{Path: "/first"}) {
		t.Fatal("first enqueue rejected")
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("worker never started first delivery")
	}
	if !notifier.Enqueue(decoyhttp.Hit{Path: "/second"}) {
		t.Fatal("second enqueue rejected")
	}
	if notifier.Enqueue(decoyhttp.Hit{Path: "/third"}) {
		t.Fatal("third enqueue accepted despite full queue")
	}
	if got := notifier.Dropped(); got != 1 {
		t.Fatalf("Dropped = %d, want 1", got)
	}

	close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := notifier.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if got := delivered.Load(); got != 2 {
		t.Fatalf("delivered = %d, want 2", got)
	}
	if notifier.Enqueue(decoyhttp.Hit{Path: "/after"}) {
		t.Fatal("enqueue accepted after shutdown")
	}
}

func TestFailedDeliveryReportsError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()

	errs := make(chan error, 1)
	notifier, err := webhook.New(webhook.Config{
		URL:         server.URL,
		QueueSize:   1,
		Timeout:     time.Second,
		MaxAttempts: 2,
		Backoff:     time.Millisecond,
		OnError:     func(err error) { errs <- err },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	notifier.Notify(decoyhttp.Hit{Path: "/.env"})

	select {
	case err := <-errs:
		if !strings.Contains(err.Error(), "after 2 attempts") || !strings.Contains(err.Error(), "status 400") {
			t.Fatalf("error = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for delivery error")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := notifier.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
}

func TestCanaryReplayUsesReplayEvent(t *testing.T) {
	var wg sync.WaitGroup
	wg.Add(1)
	var event string
	var payload map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer wg.Done()
		event = r.Header.Get("X-Decoy-Event")
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &payload)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	notifier, err := webhook.New(webhook.Config{URL: server.URL, MaxAttempts: 1})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	notifier.Enqueue(decoyhttp.Hit{
		Emulator: decoyhttp.Info{ID: detect.CanaryReplayID},
		Path:     "/api",
		Canary:   "dcy_replayed_token",
	})
	wg.Wait()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := notifier.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if event != "canary.replay" {
		t.Fatalf("event = %q", event)
	}
	signals, _ := payload["signals"].([]any)
	if len(signals) != 1 || signals[0] != "canary:replay" {
		t.Fatalf("payload signals = %#v", payload["signals"])
	}
}

func TestNewRejectsInvalidConfig(t *testing.T) {
	cases := []webhook.Config{
		{},
		{URL: "ftp://example.test/hook"},
		{URL: "not a url"},
		{URL: "http://example.test/hook", QueueSize: -1},
		{URL: "http://example.test/hook", Timeout: -time.Second},
		{URL: "http://example.test/hook", MaxAttempts: -1},
		{URL: "http://example.test/hook", Backoff: -time.Second},
	}
	for i, cfg := range cases {
		if _, err := webhook.New(cfg); err == nil {
			t.Errorf("case %d: New returned nil error", i)
		}
	}
}
