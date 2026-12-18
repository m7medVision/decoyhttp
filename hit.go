package decoyhttp

import "time"

type Hit struct {
	Time       time.Time
	Emulator   Info
	Method     string
	Path       string
	RemoteAddr string
	UserAgent  string
}
