// Package nginx provides an nginx server identity and matching standalone
// pages for exposure honeytoken emulators.
package nginx

import (
	"io"
	"net/http"

	"github.com/m7medVision/decoyhttp"
)

const (
	defaultPage = `<!DOCTYPE html>
<html>
<head>
<title>Welcome to nginx!</title>
</head>
<body>
<h1>Welcome to nginx!</h1>
<p>If you see this page, the nginx web server is successfully installed and working. Further configuration is required.</p>
</body>
</html>
`
	notFoundPage = `<html>
<head><title>404 Not Found</title></head>
<body>
<center><h1>404 Not Found</h1></center>
<hr><center>nginx/1.24.0</center>
</body>
</html>
`
	methodNotAllowedPage = `<html>
<head><title>405 Not Allowed</title></head>
<body>
<center><h1>405 Not Allowed</h1></center>
<hr><center>nginx/1.24.0</center>
</body>
</html>
`
)

// BadRequestPage returns the nginx-styled body used for server-level parse
// errors that never reach the decoy middleware.
func BadRequestPage() string {
	return `<html>
<head><title>400 Bad Request</title></head>
<body>
<center><h1>400 Bad Request</h1></center>
<hr><center>nginx/1.24.0</center>
</body>
</html>
`
}

func NewPersona() decoyhttp.Persona {
	return decoyhttp.Persona{
		Name: "nginx-1.24",
		Headers: http.Header{
			"Server": {"nginx/1.24.0"},
		},
	}
}

func NewHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			_, _ = io.WriteString(w, methodNotAllowedPage)
			return
		}
		if r.URL.Path == "/" {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, defaultPage)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, notFoundPage)
	})
}
