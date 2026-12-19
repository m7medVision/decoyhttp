package detect_test

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/m7medVision/decoyhttp"
	"github.com/m7medVision/decoyhttp/detect"
)

func TestSignalsClassifyUserAgents(t *testing.T) {
	cases := []struct {
		name string
		ua   string
		want []string
	}{
		{name: "strix", ua: "Strix/1.0", want: []string{"agent:strix"}},
		{name: "artex", ua: "ARTEX worker", want: []string{"agent:artex"}},
		{name: "nuclei", ua: "Nuclei - Open-source project", want: []string{"scanner:nuclei"}},
		{name: "sqlmap", ua: "sqlmap/1.8", want: []string{"scanner:sqlmap"}},
		{name: "headless", ua: "Mozilla/5.0 HeadlessChrome/120.0", want: []string{"client:headless-browser"}},
		{name: "curl", ua: "curl/8.5.0", want: []string{"client:curl"}},
		{name: "browser", ua: "Mozilla/5.0 Firefox/120.0", want: nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := detect.Signals(decoyhttp.Hit{UserAgent: tc.ua})
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("Signals(%q) = %#v, want %#v", tc.ua, got, tc.want)
			}
		})
	}
}

func TestSignalsHoneytokenAndReplay(t *testing.T) {
	issued := detect.Signals(decoyhttp.Hit{
		Emulator: decoyhttp.Info{ID: "EXPOSURE-GIT-CONFIG"},
		Canary:   "dcy_git_token",
	})
	if !reflect.DeepEqual(issued, []string{"honeytoken:issued"}) {
		t.Fatalf("issued signals = %#v", issued)
	}

	replay := detect.Signals(decoyhttp.Hit{
		Emulator:  decoyhttp.Info{ID: detect.CanaryReplayID},
		Canary:    "dcy_git_token",
		UserAgent: "nuclei",
	})
	if !reflect.DeepEqual(replay, []string{"scanner:nuclei", "canary:replay"}) {
		t.Fatalf("replay signals = %#v", replay)
	}
}

func TestCanaryWatcherEmitsOnHeaderAndQuery(t *testing.T) {
	const canary = "dcy_watch_token_1234"
	var hits []decoyhttp.Hit
	nextCalled := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled++
		w.WriteHeader(http.StatusOK)
	})
	handler := detect.CanaryWatcher(canary, func(hit decoyhttp.Hit) {
		hits = append(hits, hit)
	}, next)

	req := httptest.NewRequest(http.MethodGet, "http://example.test/api?token="+canary, nil)
	req.Header.Set("Authorization", "Bearer "+canary)
	req.RemoteAddr = "203.0.113.7:4444"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || nextCalled != 1 {
		t.Fatalf("response = %d, nextCalls = %d", rec.Code, nextCalled)
	}
	if len(hits) != 1 {
		t.Fatalf("hits = %d, want 1", len(hits))
	}
	hit := hits[0]
	if hit.Emulator.ID != detect.CanaryReplayID {
		t.Fatalf("emulator = %#v", hit.Emulator)
	}
	if hit.Canary != canary || hit.ClientIP != "203.0.113.7" || hit.RawQuery != "token="+canary {
		t.Fatalf("hit = %#v", hit)
	}
}

func TestCanaryWatcherDelegatesWhenAbsentOrEmpty(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("next"))
	})
	called := false
	handler := detect.CanaryWatcher("dcy_canary_token_1234", func(decoyhttp.Hit) { called = true }, next)

	req := httptest.NewRequest(http.MethodGet, "http://example.test/api", strings.NewReader("dcy_canary_token_1234"))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if called {
		t.Fatal("canary in request body must not trigger a replay hit")
	}
	if rec.Body.String() != "next" {
		t.Fatalf("body = %q", rec.Body.String())
	}

	if got := detect.CanaryWatcher("", func(decoyhttp.Hit) { called = true }, next); got == nil {
		t.Fatal("empty canary watcher returned nil handler")
	}
}

func TestCanaryWatcherContainsCallbackPanic(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	})
	handler := detect.CanaryWatcher("dcy_canary_token_1234", func(decoyhttp.Hit) {
		panic("callback")
	}, next)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.test/dcy_canary_token_1234", nil))

	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202", rec.Code)
	}
}
