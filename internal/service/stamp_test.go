package service_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/developmi/caddy-waf-ui/internal/domain"
	"github.com/developmi/caddy-waf-ui/internal/service"
	"github.com/developmi/caddy-waf-ui/internal/waf"
)

// Caddy reuses a WAF whose directives did not change, and the exclusions are
// only an Include there: the WAF overlay must differ whenever they do.
func TestExclusionsChangeTheWAFDirectives(t *testing.T) {
	status := http.StatusOK
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/load" {
			w.WriteHeader(status)
		}
		if r.URL.Path == "/config/apps/http/servers" {
			_, _ = w.Write([]byte(`{"srv0":{"routes":[{"match":[{"host":["example.com"]}]}]}}`))
		}
	}))
	defer admin.Close()
	dir := t.TempDir()
	caddyfile := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(caddyfile, []byte("example.com {\n\timport /etc/caddy/ui-managed/ip-rules-example_com.conf\n\timport /etc/caddy/ui-managed/waf-example_com.conf\n\timport /etc/caddy/ui-managed/ip-rules-api_example_com.conf\n\timport /etc/caddy/ui-managed/waf-api_example_com.conf\n\timport /etc/caddy/ui-managed/ip-rules-test_com.conf\n\timport /etc/caddy/ui-managed/waf-test_com.conf\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CADDY_ADMIN_URL", admin.URL)
	t.Setenv("CADDY_UI_CADDYFILE", caddyfile)
	t.Setenv("CADDY_UI_MANAGED_DIR", dir)
	t.Setenv("CADDY_UI_BACKUP_DIR", filepath.Join(dir, "backups"))

	overlay := func() string {
		content, err := os.ReadFile(filepath.Join(dir, "waf-example_com.conf"))
		if err != nil {
			t.Fatal(err)
		}
		return string(content)
	}
	exclude := func(rules ...waf.Exclusion) string {
		if err := service.UpdateExclusions("example.com", rules, "test"); err != nil {
			t.Fatal(err)
		}
		return overlay()
	}
	if err := service.UpdateWAFMode("example.com", domain.ModeOn, "test"); err != nil {
		t.Fatal(err)
	}

	one := waf.Exclusion{Type: waf.ExcludeByID, Value: "942100"}
	without := overlay()
	with := exclude(one)
	if with == without {
		t.Error("adding an exclusion left the WAF overlay unchanged")
	}
	if again := exclude(one); again != with {
		t.Errorf("the same exclusions changed the overlay:\n%s\n%s", with, again)
	}
	if cleared := exclude(); cleared == with {
		t.Error("removing the exclusion left the WAF overlay unchanged")
	}

	before := overlay()
	status = http.StatusInternalServerError
	if err := service.UpdateExclusions("example.com", []waf.Exclusion{one}, "test"); err == nil {
		t.Fatal("expected the reload failure")
	}
	if overlay() != before {
		t.Error("a failed reload did not restore the WAF overlay")
	}
}
