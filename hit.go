package decoyhttp

import "time"

// Hit describes one request that triggered the active decoy emulator.
type Hit struct {
	Time       time.Time
	Emulator   Info
	Method     string
	Path       string
	RawQuery   string
	RemoteAddr string
	ClientIP   string
	UserAgent  string
	Referer    string
	// Canary is the honeytoken token served by the emulator, when it has one.
	Canary string
}
