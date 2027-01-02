package caddy_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/developmi/caddy-waf-ui/internal/caddy"
)

// adaptStub answers POST /adapt like Caddy: 400 with the adapter message when
// the Caddyfile contains reject. It records the last body it received.
func adaptStub(t *testing.T, reject string) *string {
	t.Helper()
	body := new(string)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		*body = string(raw)
		if r.Method != http.MethodPost || r.URL.Path != "/adapt" || r.Header.Get("Content-Type") != "text/caddyfile" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		if reject != "" && strings.Contains(*body, reject) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"unrecognized directive: ` + reject + `"}`))
			return
		}
		_, _ = w.Write([]byte(`{"result":{}}`))
	}))
	t.Cleanup(server.Close)
	t.Setenv("CADDY_ADMIN_URL", server.URL)
	return body
}

func TestPreflightInlinesTheCandidateWhereItIsImported(t *testing.T) {
	dir := t.TempDir()
	candidate := filepath.Join(dir, "ip-rules-example_com.conf")
	if err := os.WriteFile(candidate, []byte("bogus_directive\n"), 0600); err != nil {
		t.Fatal(err)
	}
	caddyfile := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(caddyfile, []byte("example.com {\n\timport /etc/caddy/ui-managed/ip-rules-example_com.conf\n\timport /etc/caddy/ui-managed/waf-example_com.conf\n}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CADDY_UI_CADDYFILE", caddyfile)

	sent := adaptStub(t, "bogus_directive")
	err := caddy.Preflight(candidate)
	if err == nil || !strings.Contains(err.Error(), "unrecognized directive: bogus_directive") {
		t.Fatalf("expected the adapter message, got %v", err)
	}
	if strings.Contains(*sent, "ip-rules-example_com.conf") || !strings.Contains(*sent, "waf-example_com.conf") {
		t.Errorf("only the candidate import must be inlined:\n%s", *sent)
	}

	adaptStub(t, "")
	if err := caddy.Preflight(candidate); err != nil {
		t.Errorf("valid candidate: %v", err)
	}
}

func TestPreflightSkipsFilesTheCaddyfileDoesNotImport(t *testing.T) {
	dir := t.TempDir()
	caddyfile := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(caddyfile, []byte("example.com {\n}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CADDY_UI_CADDYFILE", caddyfile)
	t.Setenv("CADDY_ADMIN_URL", "http://127.0.0.1:1")

	if err := caddy.Preflight(filepath.Join(dir, "exclusions-example_com.conf")); err != nil {
		t.Errorf("nothing to check, got %v", err)
	}
}

func TestEngineStatus(t *testing.T) {
	adaptStub(t, "")
	if got := caddy.EngineStatus(); got != caddy.EngineReady {
		t.Errorf("got %q", got)
	}
	adaptStub(t, "coraza_waf")
	if got := caddy.EngineStatus(); got != caddy.EngineMissing {
		t.Errorf("got %q", got)
	}
	t.Setenv("CADDY_ADMIN_URL", "http://127.0.0.1:1")
	if got := caddy.EngineStatus(); got != caddy.EngineUnreachable {
		t.Errorf("got %q", got)
	}
}
