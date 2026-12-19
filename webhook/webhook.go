// Package webhook delivers decoy hits to an operator HTTP endpoint through a
// bounded asynchronous queue. It is an adapter outside the core contract.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/m7medVision/decoyhttp"
	"github.com/m7medVision/decoyhttp/detect"
)

const (
	defaultQueueSize   = 256
	defaultTimeout     = 5 * time.Second
	defaultMaxAttempts = 3
	defaultBackoff     = 200 * time.Millisecond
	maxBackoff         = 30 * time.Second
	maxFieldLength     = 2048
)

// Config configures a Notifier. Zero values select the defaults documented on
// New.
type Config struct {
	URL         string
	Secret      string
	QueueSize   int
	Timeout     time.Duration
	MaxAttempts int
	Backoff     time.Duration
	Client      *http.Client
	OnError     func(error)
}

// Notifier asynchronously POSTs each hit as JSON to the configured endpoint.
// Notify and Enqueue never block on network I/O. When the queue is full the
// hit is dropped and Dropped is incremented.
type Notifier struct {
	url    string
	cfg    Config
	client *http.Client

	queue chan decoyhttp.Hit
	done  chan struct{}
	ctx   context.Context
	stop  context.CancelFunc

	mu        sync.RWMutex
	closed    bool
	closeOnce sync.Once
	dropped   atomic.Uint64
}

// New validates cfg, starts the delivery worker, and returns a Notifier.
// Zero QueueSize, Timeout, MaxAttempts, and Backoff select 256, 5s, 3, and
// 200ms. The default Client does not follow redirects.
func New(cfg Config) (*Notifier, error) {
	endpoint := strings.TrimSpace(cfg.URL)
	if endpoint == "" {
		return nil, errors.New("webhook: URL is required")
	}
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("webhook: invalid URL: %w", err)
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, errors.New("webhook: URL must be an absolute http or https URL")
	}
	if cfg.QueueSize == 0 {
		cfg.QueueSize = defaultQueueSize
	}
	if cfg.QueueSize < 0 {
		return nil, errors.New("webhook: queue size must be positive")
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = defaultTimeout
	}
	if cfg.Timeout < 0 {
		return nil, errors.New("webhook: timeout must be positive")
	}
	if cfg.MaxAttempts == 0 {
		cfg.MaxAttempts = defaultMaxAttempts
	}
	if cfg.MaxAttempts < 0 {
		return nil, errors.New("webhook: max attempts must be positive")
	}
	if cfg.Backoff == 0 {
		cfg.Backoff = defaultBackoff
	}
	if cfg.Backoff < 0 {
		return nil, errors.New("webhook: backoff must not be negative")
	}

	client := cfg.Client
	if client == nil {
		client = &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	ctx, stop := context.WithCancel(context.Background())
	notifier := &Notifier{
		url:    endpoint,
		cfg:    cfg,
		client: client,
		queue:  make(chan decoyhttp.Hit, cfg.QueueSize),
		done:   make(chan struct{}),
		ctx:    ctx,
		stop:   stop,
	}
	go notifier.run()
	return notifier, nil
}

// Notify implements the decoyhttp.WithOnHit callback signature.
func (n *Notifier) Notify(hit decoyhttp.Hit) {
	n.Enqueue(hit)
}

// Enqueue attempts to queue hit without blocking. It reports false when the
// queue is full or the notifier has been shut down. String fields are clipped
// before queueing so bounded queue slots also bound memory use.
func (n *Notifier) Enqueue(hit decoyhttp.Hit) bool {
	hit = boundedHit(hit)
	n.mu.RLock()
	defer n.mu.RUnlock()
	if n.closed {
		return false
	}
	select {
	case n.queue <- hit:
		return true
	default:
		n.dropped.Add(1)
		return false
	}
}

// Dropped returns the number of hits rejected because the queue was full.
func (n *Notifier) Dropped() uint64 {
	return n.dropped.Load()
}

// Shutdown stops accepting hits and waits for queued hits to drain or for ctx
// to expire. On expiry, in-flight retries are cancelled.
func (n *Notifier) Shutdown(ctx context.Context) error {
	n.closeOnce.Do(func() {
		n.mu.Lock()
		n.closed = true
		close(n.queue)
		n.mu.Unlock()
	})
	select {
	case <-n.done:
		n.stop()
		return nil
	case <-ctx.Done():
		n.stop()
		return ctx.Err()
	}
}

func (n *Notifier) run() {
	defer close(n.done)
	for {
		select {
		case hit, ok := <-n.queue:
			if !ok {
				return
			}
			n.deliver(hit)
		case <-n.ctx.Done():
			return
		}
	}
}

func (n *Notifier) deliver(hit decoyhttp.Hit) {
	body, err := encodeHit(hit)
	if err != nil {
		n.reportError(fmt.Errorf("webhook: encode hit: %w", err))
		return
	}

	var lastErr error
	for attempt := 1; attempt <= n.cfg.MaxAttempts; attempt++ {
		lastErr = n.post(body, eventName(hit))
		if lastErr == nil {
			return
		}
		if attempt == n.cfg.MaxAttempts {
			break
		}
		if !n.wait(backoffFor(n.cfg.Backoff, attempt)) {
			return
		}
	}
	n.reportError(fmt.Errorf("webhook: delivery failed after %d attempts: %w", n.cfg.MaxAttempts, lastErr))
}

func (n *Notifier) post(body []byte, event string) error {
	attemptCtx, cancel := context.WithTimeout(n.ctx, n.cfg.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(attemptCtx, http.MethodPost, n.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "decoyhttp-webhook/1")
	req.Header.Set("X-Decoy-Event", event)

	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	req.Header.Set("X-Decoy-Timestamp", timestamp)
	if n.cfg.Secret != "" {
		req.Header.Set("X-Decoy-Signature", "sha256="+sign(n.cfg.Secret, timestamp, body))
	}

	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	return fmt.Errorf("status %d", resp.StatusCode)
}

func (n *Notifier) wait(delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-n.ctx.Done():
		return false
	}
}

func (n *Notifier) reportError(err error) {
	if n.cfg.OnError == nil {
		return
	}
	defer func() { _ = recover() }()
	n.cfg.OnError(err)
}

func sign(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func backoffFor(base time.Duration, attempt int) time.Duration {
	delay := base
	for i := 1; i < attempt; i++ {
		if delay >= maxBackoff/2 {
			return maxBackoff
		}
		delay *= 2
	}
	if delay > maxBackoff {
		return maxBackoff
	}
	return delay
}

func eventName(hit decoyhttp.Hit) string {
	if hit.Emulator.ID == detect.CanaryReplayID {
		return "canary.replay"
	}
	return "decoy.hit"
}

type emulatorPayload struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type hitPayload struct {
	Event       string          `json:"event"`
	Time        time.Time       `json:"time"`
	Emulator    emulatorPayload `json:"emulator"`
	Method      string          `json:"method"`
	Path        string          `json:"path"`
	Query       string          `json:"query,omitempty"`
	RemoteAddr  string          `json:"remote_addr,omitempty"`
	ClientIP    string          `json:"client_ip,omitempty"`
	UserAgent   string          `json:"user_agent,omitempty"`
	Referer     string          `json:"referer,omitempty"`
	CanaryToken string          `json:"canary_token,omitempty"`
	Signals     []string        `json:"signals,omitempty"`
}

func encodeHit(hit decoyhttp.Hit) ([]byte, error) {
	payload := hitPayload{
		Event:       eventName(hit),
		Time:        hit.Time,
		Emulator:    emulatorPayload{ID: hit.Emulator.ID, Name: hit.Emulator.Name},
		Method:      clip(hit.Method),
		Path:        hit.Path,
		Query:       hit.RawQuery,
		RemoteAddr:  hit.RemoteAddr,
		ClientIP:    hit.ClientIP,
		UserAgent:   hit.UserAgent,
		Referer:     hit.Referer,
		CanaryToken: hit.Canary,
		Signals:     detect.Signals(hit),
	}
	return json.Marshal(payload)
}

func boundedHit(hit decoyhttp.Hit) decoyhttp.Hit {
	hit.Emulator.ID = clip(hit.Emulator.ID)
	hit.Emulator.Name = clip(hit.Emulator.Name)
	hit.Method = clip(hit.Method)
	hit.Path = clip(hit.Path)
	hit.RawQuery = clip(hit.RawQuery)
	hit.RemoteAddr = clip(hit.RemoteAddr)
	hit.ClientIP = clip(hit.ClientIP)
	hit.UserAgent = clip(hit.UserAgent)
	hit.Referer = clip(hit.Referer)
	hit.Canary = clip(hit.Canary)
	return hit
}

func clip(value string) string {
	if len(value) <= maxFieldLength {
		return value
	}
	return value[:maxFieldLength]
}
