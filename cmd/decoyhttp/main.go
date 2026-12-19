// Command decoyhttp runs a standalone decoy HTTP server for one configured
// vulnerability. It is the binary published by the release pipeline.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/m7medVision/decoyhttp"
	"github.com/m7medVision/decoyhttp/catalog"
	"github.com/m7medVision/decoyhttp/detect"
	cve2026142748 "github.com/m7medVision/decoyhttp/emulators/CVE-2026-142748"
	"github.com/m7medVision/decoyhttp/internal/wirefront"
	"github.com/m7medVision/decoyhttp/webhook"
)

func main() {
	addr := flag.String("addr", ":8080", "listen address")
	enabled := flag.Bool("enabled", true, "enable the decoy")
	vulnerability := flag.String("vulnerability", cve2026142748.ID, "vulnerability ID")
	canary := flag.String("canary", "", "honeytoken canary token (default: generate one)")
	webhookURL := flag.String("webhook-url", "", "POST decoy hits to this webhook URL")
	webhookSecret := flag.String("webhook-secret", "", "HMAC-SHA256 secret for webhook signatures")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	var notifier *webhook.Notifier
	if strings.TrimSpace(*webhookURL) != "" {
		var err error
		notifier, err = webhook.New(webhook.Config{
			URL:    *webhookURL,
			Secret: *webhookSecret,
			OnError: func(err error) {
				logger.Error("webhook delivery failed", "error", err)
			},
		})
		if err != nil {
			logger.Error("invalid webhook configuration", "error", err)
			os.Exit(1)
		}
	}

	deliver := func(hit decoyhttp.Hit) {
		event := "decoy.hit"
		if hit.Emulator.ID == detect.CanaryReplayID {
			event = "canary.replay"
		}
		attrs := []any{
			"event", event,
			"emulator", hit.Emulator.ID,
			"method", hit.Method,
			"path", hit.Path,
			"query", hit.RawQuery,
			"remote", hit.RemoteAddr,
			"client_ip", hit.ClientIP,
			"user_agent", hit.UserAgent,
			"referer", hit.Referer,
			"signals", detect.Signals(hit),
		}
		if hit.Canary != "" {
			attrs = append(attrs, "canary", hit.Canary)
		}
		logger.Info("decoy hit", attrs...)
		if notifier != nil {
			notifier.Notify(hit)
		}
	}

	resolved, err := catalog.Resolve(
		catalog.Config{
			Enabled:       *enabled,
			Vulnerability: *vulnerability,
			Canary:        *canary,
		},
		decoyhttp.WithOnHit(deliver),
		decoyhttp.WithOnError(func(err error) {
			logger.Error("decoy error", "error", err)
		}),
	)
	if err != nil {
		logger.Error("invalid decoy configuration", "error", err)
		os.Exit(1)
	}

	handler := resolved.Middleware(resolved.Handler)
	if resolved.Canary != "" {
		handler = detect.CanaryWatcher(resolved.Canary, deliver, handler)
	}

	server := &http.Server{
		Addr:              *addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(context.Background(), "tcp", *addr)
	if err != nil {
		logger.Error("listen failed", "error", err)
		os.Exit(1)
	}
	listener = wirefront.Listener(listener, wirefront.Options{
		Persona:        resolved.Persona,
		BadRequestPage: resolved.ErrorPage,
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- server.Serve(listener)
	}()

	startup := []any{
		"addr", *addr,
		"enabled", *enabled,
		"vulnerability", resolved.ID,
		"webhook", notifier != nil,
	}
	if resolved.Canary != "" {
		startup = append(startup, "canary", resolved.Canary)
	}
	logger.Info("decoy listening", startup...)

	var runErr error
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := server.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", "error", err)
		}
		cancel()
		runErr = <-serveErr
	case runErr = <-serveErr:
	}

	if notifier != nil {
		drainCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := notifier.Shutdown(drainCtx); err != nil {
			logger.Error("webhook drain failed", "error", err)
		}
		cancel()
	}

	if runErr != nil && !errors.Is(runErr, http.ErrServerClosed) {
		logger.Error("server stopped", "error", runErr)
		os.Exit(1)
	}
}
