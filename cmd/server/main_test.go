package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// TestNewServerBounds (SH-1): the newServer constructor must set the four
// HTTP server limits: ReadHeaderTimeout 5s (slowloris, G114; kept),
// WriteTimeout 30s (covers the 2x10s Caddy admin chain), IdleTimeout 60s
// (margin over the 30s healthcheck) and MaxHeaderBytes 1 MiB. It must also
// propagate as-is the listening address and the assembled handler (it does
// not assemble muxes: that stays in main()).
func TestNewServerBounds(t *testing.T) {
	addr := "127.0.0.1:18099"
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	srv := newServer(addr, handler)

	if srv.Addr != addr {
		t.Errorf("Addr: expected %q, got %q", addr, srv.Addr)
	}
	if srv.Handler == nil {
		t.Error("Handler: it cannot be nil, it must propagate the received handler")
	}
	if srv.ReadHeaderTimeout != 5*time.Second {
		t.Errorf("ReadHeaderTimeout: expected 5s, got %v", srv.ReadHeaderTimeout)
	}
	if srv.WriteTimeout != 30*time.Second {
		t.Errorf("WriteTimeout: expected 30s, got %v", srv.WriteTimeout)
	}
	if srv.IdleTimeout != 60*time.Second {
		t.Errorf("IdleTimeout: expected 60s, got %v", srv.IdleTimeout)
	}
	if srv.MaxHeaderBytes != 1<<20 {
		t.Errorf("MaxHeaderBytes: expected 1 MiB (%d), got %d", 1<<20, srv.MaxHeaderBytes)
	}
}

func TestBuildHandler(t *testing.T) {
	h := buildHandler()
	if h == nil {
		t.Fatal("buildHandler() returned nil")
	}

	tests := []struct {
		name       string
		method     string
		target     string
		wantStatus int
	}{
		{
			name:       "health endpoint",
			method:     http.MethodGet,
			target:     "/health",
			wantStatus: http.StatusOK,
		},
		{
			name:       "login page",
			method:     http.MethodGet,
			target:     "/login",
			wantStatus: http.StatusOK,
		},
		{
			name:       "static css asset",
			method:     http.MethodGet,
			target:     "/static/app.css",
			wantStatus: http.StatusOK,
		},
		{
			name:       "unauthenticated api access",
			method:     http.MethodGet,
			target:     "/api/overview",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "unauthenticated root redirect to login",
			method:     http.MethodGet,
			target:     "/",
			wantStatus: http.StatusFound,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.target, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Errorf("%s %s: expected status %d, got %d", tt.method, tt.target, tt.wantStatus, rec.Code)
			}
			// Verify security headers wrapped by ui.SecurityHeaders
			if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Errorf("expected X-Content-Type-Options: nosniff, got %q", rec.Header().Get("X-Content-Type-Options"))
			}
		})
	}
}

func TestRun(t *testing.T) {
	called := false
	err := run(func(srv *http.Server) error {
		called = true
		if srv == nil {
			t.Fatal("expected non-nil server")
		}
		if srv.Handler == nil {
			t.Fatal("expected non-nil server handler")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("run failed: %v", err)
	}
	if !called {
		t.Error("expected serve callback to be invoked")
	}
}

// TestMainExitsOnServeError covers main(): a server that cannot listen must
// log the failure and exit with status 1.
func TestMainExitsOnServeError(t *testing.T) {
	t.Setenv("CADDY_UI_BIND", "invalid")
	code := -1
	prev := exit
	exit = func(c int) { code = c }
	t.Cleanup(func() { exit = prev })

	main()

	if code != 1 {
		t.Errorf("expected exit code 1, got %d", code)
	}
}

// TestRunLogsVersion pins that the startup log carries the build version.
func TestRunLogsVersion(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	prevOut, prevVer := os.Stdout, version
	os.Stdout, version = w, "9.9.9-test"
	t.Cleanup(func() { os.Stdout, version = prevOut, prevVer })

	if err := run(func(*http.Server) error { return nil }); err != nil {
		t.Fatalf("run failed: %v", err)
	}
	_ = w.Close()
	out, _ := io.ReadAll(r)

	if !strings.Contains(string(out), `"version":"9.9.9-test"`) {
		t.Errorf("startup log must include the version, got %s", out)
	}
}
