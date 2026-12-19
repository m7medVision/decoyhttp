package decoyhttp_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/m7medVision/decoyhttp"
)

type stubEmulator struct {
	info         decoyhttp.Info
	match        bool
	matchFunc    func(*http.Request) bool
	emulateOK    bool
	response     decoyhttp.Response
	panicInfo    bool
	panicMatch   bool
	panicEmulate bool
	panicCanary  bool
	canary       string
	infoCalls    int
	matchCalls   int
	emulateCalls int
}

func (s *stubEmulator) Info() decoyhttp.Info {
	s.infoCalls++
	if s.panicInfo {
		panic("info panic")
	}
	return s.info
}

func (s *stubEmulator) CanaryToken() string {
	if s.panicCanary {
		panic("canary panic")
	}
	return s.canary
}

func (s *stubEmulator) Match(r *http.Request) bool {
	s.matchCalls++
	if s.panicMatch {
		panic("match panic")
	}
	if s.matchFunc != nil {
		return s.matchFunc(r)
	}
	return s.match
}

func (s *stubEmulator) Emulate(*http.Request) (decoyhttp.Response, bool) {
	s.emulateCalls++
	if s.panicEmulate {
		panic("emulate panic")
	}
	if !s.emulateOK {
		return decoyhttp.Response{}, false
	}
	return s.response, true
}

func matchingStub(body string) *stubEmulator {
	return &stubEmulator{
		info:      decoyhttp.Info{ID: "CVE-TEST", Name: "test emulator"},
		match:     true,
		emulateOK: true,
		response: decoyhttp.Response{
			Status: http.StatusOK,
			Header: http.Header{"X-Decoy": {"1"}},
			Body:   []byte(body),
		},
	}
}

func newEngine(t *testing.T, persona decoyhttp.Persona, emulator decoyhttp.Emulator, opts ...decoyhttp.Option) *decoyhttp.Engine {
	t.Helper()
	engine, err := decoyhttp.New(persona, emulator, opts...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return engine
}

func TestNewRejectsInvalidConfiguration(t *testing.T) {
	cases := []struct {
		name     string
		persona  decoyhttp.Persona
		emulator decoyhttp.Emulator
		want     string
	}{
		{name: "nil emulator", want: "emulator is required"},
		{name: "empty ID", emulator: &stubEmulator{info: decoyhttp.Info{Name: "test"}}, want: "emulator ID is required"},
		{name: "empty name", emulator: &stubEmulator{info: decoyhttp.Info{ID: "CVE-TEST"}}, want: "emulator name is required"},
		{name: "info panic", emulator: &stubEmulator{panicInfo: true}, want: "Info panicked"},
		{name: "canary panic", emulator: &stubEmulator{info: decoyhttp.Info{ID: "CVE-TEST", Name: "test"}, panicCanary: true}, want: "CanaryToken panicked"},
		{name: "invalid persona header name", persona: decoyhttp.Persona{Headers: http.Header{"Bad Header": {"value"}}}, emulator: matchingStub("x"), want: "invalid header name"},
		{name: "invalid persona header value", persona: decoyhttp.Persona{Headers: http.Header{"X-Test": {"a\r\nb"}}}, emulator: matchingStub("x"), want: "invalid value"},
		{name: "managed persona header", persona: decoyhttp.Persona{Headers: http.Header{"Content-Length": {"1"}}}, emulator: matchingStub("x"), want: "managed by net/http"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := decoyhttp.New(tc.persona, tc.emulator)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestEngineInterceptsAndAppliesPersonaHeaders(t *testing.T) {
	emulator := matchingStub("decoy")
	emulator.canary = "dcy_testtoken"
	persona := decoyhttp.Persona{
		Name: "iis",
		Headers: http.Header{
			"Server":       {"Microsoft-IIS/10.0"},
			"X-Powered-By": {"ASP.NET"},
		},
	}

	var gotHit decoyhttp.Hit
	nextCalled := false
	engine := newEngine(t, persona, emulator, decoyhttp.WithOnHit(func(hit decoyhttp.Hit) {
		gotHit = hit
	}))
	handler := engine.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		nextCalled = true
	}))

	req := httptest.NewRequest(http.MethodGet, "http://example.test/probe?token=abc", nil)
	req.RemoteAddr = "203.0.113.9:4321"
	req.Header.Set("User-Agent", "scanner/1.0")
	req.Header.Set("Referer", "http://example.test/")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if nextCalled {
		t.Fatal("next handler was called for a matched request")
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if got := rec.Body.String(); got != "decoy" {
		t.Fatalf("body = %q, want %q", got, "decoy")
	}
	if got := rec.Header().Get("Server"); got != "Microsoft-IIS/10.0" {
		t.Fatalf("Server = %q", got)
	}
	if got := rec.Header().Get("X-Powered-By"); got != "ASP.NET" {
		t.Fatalf("X-Powered-By = %q", got)
	}
	if got := rec.Header().Get("X-Decoy"); got != "1" {
		t.Fatalf("X-Decoy = %q", got)
	}
	if gotHit.Time.IsZero() {
		t.Fatal("hit time is zero")
	}
	if gotHit.Emulator != emulator.info {
		t.Fatalf("hit emulator = %#v, want %#v", gotHit.Emulator, emulator.info)
	}
	if gotHit.Method != http.MethodGet || gotHit.Path != "/probe" || gotHit.RawQuery != "token=abc" {
		t.Fatalf("hit method/path/query = %s %s %q", gotHit.Method, gotHit.Path, gotHit.RawQuery)
	}
	if gotHit.RemoteAddr != "203.0.113.9:4321" || gotHit.ClientIP != "203.0.113.9" || gotHit.UserAgent != "scanner/1.0" {
		t.Fatalf("hit remote/ip/ua = %q %q %q", gotHit.RemoteAddr, gotHit.ClientIP, gotHit.UserAgent)
	}
	if gotHit.Referer != "http://example.test/" || gotHit.Canary != "dcy_testtoken" {
		t.Fatalf("hit referer/canary = %q %q", gotHit.Referer, gotHit.Canary)
	}
	if emulator.infoCalls != 1 {
		t.Fatalf("Info calls = %d, want 1", emulator.infoCalls)
	}
}

func TestEnginePassesThroughWhenNoEmulatorMatches(t *testing.T) {
	emulator := matchingStub("unused")
	emulator.match = false
	persona := decoyhttp.Persona{
		Name:    "iis",
		Headers: http.Header{"Server": {"Microsoft-IIS/10.0"}},
	}
	nextCalled := false
	engine := newEngine(t, persona, emulator)
	handler := engine.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.Header().Set("X-Real-App", "1")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("real"))
	}))

	req := httptest.NewRequest(http.MethodGet, "http://example.test/health", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if !nextCalled {
		t.Fatal("next handler was not called")
	}
	if rec.Code != http.StatusOK || rec.Body.String() != "real" {
		t.Fatalf("response = %d %q", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Server"); got != "Microsoft-IIS/10.0" {
		t.Fatalf("Server = %q", got)
	}
	if got := rec.Header().Get("X-Real-App"); got != "1" {
		t.Fatalf("X-Real-App = %q", got)
	}
	if got := rec.Header().Get("X-Decoy"); got != "" {
		t.Fatalf("unexpected X-Decoy = %q", got)
	}
	if emulator.matchCalls != 1 || emulator.emulateCalls != 0 {
		t.Fatalf("calls = match:%d emulate:%d", emulator.matchCalls, emulator.emulateCalls)
	}
}

func TestEngineResponseHeadersOverridePersona(t *testing.T) {
	emulator := matchingStub("x")
	emulator.response.Header = http.Header{"Server": {"Microsoft-IIS/8.5"}}
	persona := decoyhttp.Persona{
		Name:    "iis",
		Headers: http.Header{"Server": {"Microsoft-IIS/10.0"}},
	}
	engine := newEngine(t, persona, emulator)
	rec := httptest.NewRecorder()
	engine.Middleware(http.NotFoundHandler()).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	values := rec.Header().Values("Server")
	if len(values) != 1 || values[0] != "Microsoft-IIS/8.5" {
		t.Fatalf("Server values = %#v", values)
	}
}

func TestEngineFailsOpenOnEmulatorPanic(t *testing.T) {
	for _, tc := range []struct {
		name      string
		configure func(*stubEmulator)
	}{
		{name: "match panic", configure: func(e *stubEmulator) { e.panicMatch = true }},
		{name: "emulate panic", configure: func(e *stubEmulator) { e.panicEmulate = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			emulator := matchingStub("decoy")
			tc.configure(emulator)
			var errs []string
			engine := newEngine(t, decoyhttp.Persona{}, emulator, decoyhttp.WithOnError(func(err error) {
				errs = append(errs, err.Error())
			}))
			nextCalled := false
			handler := engine.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				nextCalled = true
				w.WriteHeader(http.StatusAccepted)
				_, _ = w.Write([]byte("next"))
			}))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

			if !nextCalled {
				t.Fatal("next handler was not called")
			}
			if rec.Code != http.StatusAccepted || rec.Body.String() != "next" {
				t.Fatalf("response = %d %q, want 202 next", rec.Code, rec.Body.String())
			}
			if len(errs) != 1 || !strings.Contains(errs[0], "panicked") {
				t.Fatalf("errors = %#v", errs)
			}
		})
	}
}

func TestEngineFailsOpenOnInvalidResponse(t *testing.T) {
	for _, tc := range []struct {
		name     string
		response decoyhttp.Response
		want     string
	}{
		{name: "status", response: decoyhttp.Response{Status: 99}, want: "invalid status"},
		{name: "header value", response: decoyhttp.Response{Status: http.StatusOK, Header: http.Header{"X-Test": {"a\r\nb"}}}, want: "invalid value"},
		{name: "managed header", response: decoyhttp.Response{Status: http.StatusOK, Header: http.Header{"Content-Length": {"1"}}}, want: "managed by net/http"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			emulator := matchingStub("decoy")
			emulator.response = tc.response
			var errs []string
			engine := newEngine(t, decoyhttp.Persona{}, emulator, decoyhttp.WithOnError(func(err error) {
				errs = append(errs, err.Error())
			}))
			nextCalled := false
			handler := engine.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				nextCalled = true
				w.WriteHeader(http.StatusAccepted)
				_, _ = w.Write([]byte("next"))
			}))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

			if !nextCalled {
				t.Fatal("next handler was not called")
			}
			if rec.Code != http.StatusAccepted || rec.Body.String() != "next" {
				t.Fatalf("response = %d %q, want 202 next", rec.Code, rec.Body.String())
			}
			if len(errs) != 1 || !strings.Contains(errs[0], tc.want) {
				t.Fatalf("errors = %#v, want substring %q", errs, tc.want)
			}
		})
	}
}

func TestEngineRecoversFromOnHitPanic(t *testing.T) {
	var errs []string
	engine := newEngine(t, decoyhttp.Persona{}, matchingStub("decoy"),
		decoyhttp.WithOnHit(func(decoyhttp.Hit) { panic("callback panic") }),
		decoyhttp.WithOnError(func(err error) { errs = append(errs, err.Error()) }),
	)
	rec := httptest.NewRecorder()
	engine.Middleware(http.NotFoundHandler()).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	if rec.Code != http.StatusOK || rec.Body.String() != "decoy" {
		t.Fatalf("response = %d %q", rec.Code, rec.Body.String())
	}
	if len(errs) != 1 || !strings.Contains(errs[0], "OnHit callback panicked") {
		t.Fatalf("errors = %#v", errs)
	}
}
