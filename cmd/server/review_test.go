package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Page routes accept a Bearer token too, so guessing there is limited as well.
func TestBearerGuessingOnPagesIsRateLimited(t *testing.T) {
	t.Setenv("CADDY_UI_TOKEN", "secret")
	handler := buildHandler()
	for range 200 {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "192.0.2.77:1000"
		req.Header.Set("Authorization", "Bearer guess")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			return
		}
	}
	t.Error("200 guesses and never 429")
}

// The image healthcheck must probe the address the UI is bound to.
func TestHealthcheckFollowsTheBindAddress(t *testing.T) {
	dockerfile, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	match := regexp.MustCompile(`(?m)^\s*CMD (\["sh".*\])$`).FindSubmatch(dockerfile)
	var command []string
	if match == nil || json.Unmarshal(match[1], &command) != nil {
		t.Fatal("no exec-form shell healthcheck")
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "wget"), []byte("#!/bin/sh\necho \"$2\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for bind, want := range map[string]string{
		"":                "http://127.0.0.1:8080/health",
		"0.0.0.0:9000":    "http://127.0.0.1:9000/health",
		":9000":           "http://127.0.0.1:9000/health",
		"[::]:9000":       "http://127.0.0.1:9000/health",
		"100.64.0.7:8080": "http://100.64.0.7:8080/health",
		"[::1]:8080":      "http://[::1]:8080/health",
	} {
		cmd := exec.CommandContext(t.Context(), "sh", command[1:]...) //nolint:gosec // the script under test, from this repo
		cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "CADDY_UI_BIND=" + bind}
		out, err := cmd.Output()
		if err != nil || strings.TrimSpace(string(out)) != want {
			t.Errorf("bind %q probes %q (%v), want %q", bind, out, err, want)
		}
	}
}
