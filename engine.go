package decoyhttp

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

type Option func(*Engine)

func WithOnHit(fn func(Hit)) Option {
	return func(e *Engine) { e.onHit = fn }
}

func WithOnError(fn func(error)) Option {
	return func(e *Engine) { e.onError = fn }
}

type Engine struct {
	persona  Persona
	emulator Emulator
	info     Info
	canary   string
	onHit    func(Hit)
	onError  func(error)
}

func New(persona Persona, emulator Emulator, opts ...Option) (*Engine, error) {
	if emulator == nil {
		return nil, errors.New("decoyhttp: emulator is required")
	}
	info, err := readInfo(emulator)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(info.ID) == "" {
		return nil, errors.New("decoyhttp: emulator ID is required")
	}
	if strings.TrimSpace(info.Name) == "" {
		return nil, errors.New("decoyhttp: emulator name is required")
	}
	if err := validateHeaders(persona.Headers); err != nil {
		return nil, fmt.Errorf("decoyhttp: persona: %w", err)
	}
	canary, err := readCanary(emulator)
	if err != nil {
		return nil, err
	}

	engine := &Engine{
		persona: Persona{
			Name:    persona.Name,
			Headers: cloneHeader(persona.Headers),
		},
		emulator: emulator,
		info:     info,
		canary:   canary,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(engine)
		}
	}
	return engine, nil
}

func (e *Engine) Middleware(next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	if e == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		applyHeaderSet(w.Header(), e.persona.Headers)
		resp, ok := e.emulate(r)
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		resp.writeTo(w)
		e.notifyHit(r)
	})
}

func (e *Engine) emulate(r *http.Request) (resp Response, ok bool) {
	defer func() {
		if recovered := recover(); recovered != nil {
			resp = Response{}
			ok = false
			e.reportError(fmt.Errorf("decoyhttp: emulator %q panicked: %v", e.info.ID, recovered))
		}
	}()

	if !e.emulator.Match(r) {
		return Response{}, false
	}
	resp, ok = e.emulator.Emulate(r)
	if !ok {
		return Response{}, false
	}
	if err := resp.validate(); err != nil {
		e.reportError(fmt.Errorf("decoyhttp: emulator %q returned an invalid response: %w", e.info.ID, err))
		return Response{}, false
	}
	return resp, true
}

func (e *Engine) notifyHit(r *http.Request) {
	if e.onHit == nil {
		return
	}
	path := ""
	rawQuery := ""
	if r.URL != nil {
		path = r.URL.Path
		rawQuery = r.URL.RawQuery
	}
	hit := Hit{
		Time:       time.Now(),
		Emulator:   e.info,
		Method:     r.Method,
		Path:       path,
		RawQuery:   rawQuery,
		RemoteAddr: r.RemoteAddr,
		ClientIP:   clientIP(r.RemoteAddr),
		UserAgent:  r.UserAgent(),
		Referer:    r.Referer(),
		Canary:     e.canary,
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			e.reportError(fmt.Errorf("decoyhttp: OnHit callback panicked: %v", recovered))
		}
	}()
	e.onHit(hit)
}

func clientIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err == nil {
		return host
	}
	return strings.Trim(remoteAddr, "[]")
}

func (e *Engine) reportError(err error) {
	if e.onError == nil {
		return
	}
	defer func() {
		_ = recover()
	}()
	e.onError(err)
}

func readInfo(emulator Emulator) (info Info, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("decoyhttp: emulator Info panicked: %v", recovered)
		}
	}()
	return emulator.Info(), nil
}

func readCanary(emulator Emulator) (canary string, err error) {
	provider, ok := emulator.(CanaryEmulator)
	if !ok {
		return "", nil
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("decoyhttp: emulator CanaryToken panicked: %v", recovered)
		}
	}()
	return provider.CanaryToken(), nil
}
