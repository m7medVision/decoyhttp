package iis

import (
	"io"
	"net/http"

	"github.com/m7medVision/decoyhttp"
)

const (
	defaultPage = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Internet Information Services</title></head>
<body><h1>Internet Information Services</h1><p>Welcome to the IIS default page.</p></body>
</html>
`
	notFoundPage = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>404 - File or directory not found.</title></head>
<body><h1>HTTP Error 404.0 - Not Found</h1><p>The resource you are looking for has been removed, had its name changed, or is temporarily unavailable.</p></body>
</html>
`
)

// BadRequestPage returns the IIS-styled body used for server-level parse
// errors that never reach the decoy middleware.
func BadRequestPage() string {
	return `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>400 - Bad Request</title></head>
<body><h1>HTTP Error 400.0 - Bad Request</h1><p>The request cannot be understood by the server.</p></body>
</html>
`
}

func NewPersona() decoyhttp.Persona {
	return decoyhttp.Persona{
		Name: "iis-aspnet-framework-48",
		Headers: http.Header{
			"Server":           {"Microsoft-IIS/10.0"},
			"X-Powered-By":     {"ASP.NET"},
			"X-AspNet-Version": {"4.0.30319"},
		},
	}
}

func NewHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, defaultPage)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, notFoundPage)
	})
}
