// Package detect classifies decoy hits for alerting and watches requests for
// replay of a honeytoken canary.
package detect

import (
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/m7medVision/decoyhttp"
)

// CanaryReplayID is the synthetic emulator ID used when a request references
// the active honeytoken canary.
const CanaryReplayID = "CANARY-REPLAY"

type signalRule struct {
	needle string
	label  string
}

var userAgentRules = []signalRule{
	{needle: "strix", label: "agent:strix"},
	{needle: "artex", label: "agent:artex"},
	{needle: "nuclei", label: "scanner:nuclei"},
	{needle: "sqlmap", label: "scanner:sqlmap"},
	{needle: "nikto", label: "scanner:nikto"},
	{needle: "ffuf", label: "scanner:ffuf"},
	{needle: "gobuster", label: "scanner:gobuster"},
	{needle: "feroxbuster", label: "scanner:feroxbuster"},
	{needle: "dirsearch", label: "scanner:dirsearch"},
	{needle: "wfuzz", label: "scanner:wfuzz"},
	{needle: "httpx", label: "scanner:httpx"},
	{needle: "nmap", label: "scanner:nmap"},
	{needle: "masscan", label: "scanner:masscan"},
	{needle: "zgrab", label: "scanner:zgrab"},
	{needle: "censys", label: "scanner:censys"},
	{needle: "shodan", label: "scanner:shodan"},
	{needle: "headlesschrome", label: "client:headless-browser"},
	{needle: "playwright", label: "client:playwright"},
	{needle: "puppeteer", label: "client:puppeteer"},
	{needle: "python-requests", label: "client:python-requests"},
	{needle: "go-http-client", label: "client:go-http-client"},
	{needle: "curl/", label: "client:curl"},
	{needle: "wget/", label: "client:wget"},
}

// Signals returns deterministic labels derived from one hit. It recognizes
// common scanner and agent user agents plus honeytoken issuance and replay.
func Signals(hit decoyhttp.Hit) []string {
	ua := strings.ToLower(hit.UserAgent)
	seen := map[string]struct{}{}
	var out []string
	add := func(label string) {
		if _, ok := seen[label]; ok {
			return
		}
		seen[label] = struct{}{}
		out = append(out, label)
	}

	for _, rule := range userAgentRules {
		if strings.Contains(ua, rule.needle) {
			add(rule.label)
		}
	}
	if hit.Emulator.ID == CanaryReplayID {
		add("canary:replay")
	} else if hit.Canary != "" {
		add("honeytoken:issued")
	}
	return out
}

// RequestContainsCanary reports whether the request URL, host, or headers
// contain the canary token. Request bodies are not inspected.
func RequestContainsCanary(r *http.Request, canary string) bool {
	if r == nil || canary == "" {
		return false
	}
	if r.URL != nil {
		if strings.Contains(r.URL.Path, canary) ||
			strings.Contains(r.URL.RawQuery, canary) ||
			strings.Contains(r.URL.Fragment, canary) {
			return true
		}
	}
	if strings.Contains(r.Host, canary) {
		return true
	}
	for name, values := range r.Header {
		if strings.Contains(name, canary) {
			return true
		}
		for _, value := range values {
			if strings.Contains(value, canary) {
				return true
			}
		}
	}
	return false
}

// CanaryWatcher emits a synthetic CANARY-REPLAY hit when an incoming request
// contains canary, then delegates to next. Callback panics are contained.
func CanaryWatcher(canary string, onHit func(decoyhttp.Hit), next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	canary = strings.TrimSpace(canary)
	if canary == "" || onHit == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if RequestContainsCanary(r, canary) {
			emit(onHit, canaryHit(canary, r))
		}
		next.ServeHTTP(w, r)
	})
}

func canaryHit(canary string, r *http.Request) decoyhttp.Hit {
	path := ""
	query := ""
	if r.URL != nil {
		path = r.URL.Path
		query = r.URL.RawQuery
	}
	return decoyhttp.Hit{
		Time:       time.Now(),
		Emulator:   decoyhttp.Info{ID: CanaryReplayID, Name: "Honeytoken canary replayed in request"},
		Method:     r.Method,
		Path:       path,
		RawQuery:   query,
		RemoteAddr: r.RemoteAddr,
		ClientIP:   ClientIP(r.RemoteAddr),
		UserAgent:  r.UserAgent(),
		Referer:    r.Referer(),
		Canary:     canary,
	}
}

func emit(fn func(decoyhttp.Hit), hit decoyhttp.Hit) {
	defer func() { _ = recover() }()
	fn(hit)
}

// ClientIP strips the port from a net/http RemoteAddr when possible.
func ClientIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err == nil {
		return host
	}
	return strings.Trim(remoteAddr, "[]")
}
