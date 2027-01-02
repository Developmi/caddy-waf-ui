package ui

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/developmi/caddy-waf-ui/internal/auth"
)

// hardeningEnv prepares a managed site served by a stub Admin API.
func hardeningEnv(t *testing.T) {
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/config/apps/http/servers" {
			_, _ = w.Write([]byte(`{"srv0":{"routes":[{"match":[{"host":["example.com"]}]}]}}`))
		}
	}))
	t.Cleanup(admin.Close)
	dir := t.TempDir()
	caddyfile := filepath.Join(dir, "Caddyfile")
	content := "example.com {\n\timport /x/ip-rules-example_com.conf\n\timport /x/waf-example_com.conf\n}\n"
	if err := os.WriteFile(caddyfile, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CADDY_UI_TOKEN", "secret")
	t.Setenv("CADDY_ADMIN_URL", admin.URL)
	t.Setenv("CADDY_UI_CADDYFILE", caddyfile)
	t.Setenv("CADDY_UI_MANAGED_DIR", dir)
	t.Setenv("CADDY_UI_BACKUP_DIR", filepath.Join(dir, "backups"))
}

func TestConcurrentRuleAdditionsKeepEveryRule(t *testing.T) {
	hardeningEnv(t)
	includeExclusions(t)
	mux := NewPagesMux()
	var group sync.WaitGroup
	for i := range 8 {
		group.Go(func() {
			for path, form := range map[string]url.Values{
				"iprules":    {"cidr": {"203.0.113." + strconv.Itoa(i)}, "action": {"DENY"}},
				"exclusions": {"ruleId": {"94210" + strconv.Itoa(i)}},
			} {
				req := httptest.NewRequest(http.MethodPost, "/sites/example.com/"+path, strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				mux.ServeHTTP(httptest.NewRecorder(), req)
			}
		})
	}
	group.Wait()

	rules, err := readIPRules("example.com")
	if err != nil || len(rules.Denylist) != 8 {
		t.Errorf("denylist: %d entries (%v), want 8", len(rules.Denylist), err)
	}
	exclusions, err := readExclusions("example.com")
	if err != nil || len(exclusions) != 8 {
		t.Errorf("exclusions: %d entries (%v), want 8", len(exclusions), err)
	}
}

func TestAPIFirstAllowlistNeedsConfirmation(t *testing.T) {
	hardeningEnv(t)
	put := func(body string) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPut, "/api/sites/example.com/iprules", strings.NewReader(body))
		NewRouter().ServeHTTP(rec, req)
		return rec.Code
	}
	if code := put(`{"allowlist":["198.51.100.1"]}`); code != http.StatusBadRequest {
		t.Errorf("unconfirmed first allowlist: %d, want 400", code)
	}
	if code := put(`{"allowlist":["198.51.100.1"],"confirm_allowlist":true}`); code != http.StatusOK {
		t.Errorf("confirmed allowlist: %d, want 200", code)
	}
	if code := put(`{"allowlist":["198.51.100.2"]}`); code != http.StatusOK {
		t.Errorf("changing an existing allowlist: %d, want 200", code)
	}
}

func TestAPIRefusesASiteCaddyDoesNotImport(t *testing.T) {
	hardeningEnv(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/api/sites/other.example.com/mode", strings.NewReader(`{"mode":"On"}`))
	NewRouter().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "waf-other_example_com.conf") {
		t.Errorf("got %d %q, want 409 naming the missing import", rec.Code, rec.Body)
	}
}

func TestLogoutRevokesACapturedCookie(t *testing.T) {
	hardeningEnv(t)
	issued := httptest.NewRecorder()
	auth.SetSessionCookie(issued)
	captured := issued.Result().Cookies()[0]

	HandleLogout(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/logout", nil))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(captured)
	if auth.HasValidSession(req) {
		t.Error("the cookie still opens a session after logout")
	}
}

func TestCSRFTokenIsNotAcceptedInTheURL(t *testing.T) {
	hardeningEnv(t)
	token, err := auth.CSRFValue()
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	auth.CSRF(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).
		ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/logout?csrf="+token, nil))
	if rec.Code != http.StatusForbidden {
		t.Errorf("got %d, want 403", rec.Code)
	}
}
