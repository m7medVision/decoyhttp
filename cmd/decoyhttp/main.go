// Command decoyhttp runs a standalone decoy HTTP server for one configured
// vulnerability. It is the binary published by the release pipeline.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/m7medVision/decoyhttp"
	"github.com/m7medVision/decoyhttp/catalog"
	cve2026142748 "github.com/m7medVision/decoyhttp/emulators/CVE-2026-142748"
	"github.com/m7medVision/decoyhttp/personas/iis"
)

func main() {
	addr := flag.String("addr", ":8080", "listen address")
	enabled := flag.Bool("enabled", true, "enable the decoy")
	vulnerability := flag.String("vulnerability", cve2026142748.ID, "vulnerability ID")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	middleware, err := catalog.Middleware(
		catalog.Config{Enabled: *enabled, Vulnerability: *vulnerability},
		decoyhttp.WithOnHit(func(hit decoyhttp.Hit) {
			logger.Info("decoy hit",
				"vulnerability", hit.Emulator.ID,
				"method", hit.Method,
				"path", hit.Path,
				"remote", hit.RemoteAddr,
				"user_agent", hit.UserAgent,
			)
		}),
		decoyhttp.WithOnError(func(err error) {
			logger.Error("decoy error", "error", err)
		}),
	)
	if err != nil {
		logger.Error("invalid decoy configuration", "error", err)
		os.Exit(1)
	}

	server := &http.Server{
		Addr:              *addr,
		Handler:           middleware(iis.NewHandler()),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", "error", err)
		}
	}()

	logger.Info("decoy listening", "addr", *addr, "enabled", *enabled, "vulnerability", *vulnerability)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("server stopped", "error", err)
		os.Exit(1)
	}
}
