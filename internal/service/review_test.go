package service_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/developmi/caddy-waf-ui/internal/domain"
	"github.com/developmi/caddy-waf-ui/internal/files"
	"github.com/developmi/caddy-waf-ui/internal/iprules"
	"github.com/developmi/caddy-waf-ui/internal/service"
	"github.com/developmi/caddy-waf-ui/internal/waf"
)

// reviewEnv serves example.com from a stub Admin API with the given Caddyfile.
func reviewEnv(t *testing.T, caddyfile string) string {
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/config/apps/http/servers" {
			_, _ = w.Write([]byte(`{"srv0":{"routes":[{"match":[{"host":["example.com"]}]}]}}`))
		}
	}))
	t.Cleanup(admin.Close)
	dir := t.TempDir()
	path := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(path, []byte(caddyfile), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CADDY_ADMIN_URL", admin.URL)
	t.Setenv("CADDY_UI_CADDYFILE", path)
	t.Setenv("CADDY_UI_MANAGED_DIR", dir)
	t.Setenv("CADDY_UI_BACKUP_DIR", filepath.Join(dir, "backups"))
	return dir
}

const imported = "example.com {\n\timport /etc/caddy/ui-managed/ip-rules-example_com.conf\n\timport /etc/caddy/ui-managed/waf-example_com.conf # managed\n}\n"

func TestACommentedImportIsNotAnImport(t *testing.T) {
	reviewEnv(t, "example.com {\n\t# import /etc/caddy/ui-managed/ip-rules-example_com.conf\n}\n")
	err := service.UpdateIPRules("example.com", iprules.IPRules{Denylist: []string{"192.0.2.1"}}, "test")
	if !errors.Is(err, service.ErrNotImported) {
		t.Errorf("got %v, want ErrNotImported", err)
	}
}

func TestExclusionsNeedAWAFOverlayThatIncludesThem(t *testing.T) {
	dir := reviewEnv(t, imported)
	placeholder := []byte("# Caddy WAF UI managed - do not edit manually\n")
	if err := os.WriteFile(filepath.Join(dir, "waf-example_com.conf"), placeholder, 0o600); err != nil {
		t.Fatal(err)
	}
	err := service.UpdateExclusions("example.com", []waf.Exclusion{{Type: waf.ExcludeByID, Value: "942100"}}, "test")
	if err == nil || !strings.Contains(err.Error(), "WAF mode") {
		t.Errorf("got %v, want a request to apply a WAF mode first", err)
	}
}

// With the retention full, taking the pre-rollback snapshot prunes the oldest
// one, which can be the very snapshot being restored.
func TestRollbackToTheOldestSnapshot(t *testing.T) {
	dir := reviewEnv(t, imported)
	t.Setenv("CADDY_UI_BACKUP_KEEP", "2")
	for _, mode := range []domain.WAFMode{domain.ModeOff, domain.ModeDetectionOnly, domain.ModeOn} {
		if err := service.UpdateWAFMode("example.com", mode, "test"); err != nil {
			t.Fatal(err)
		}
	}
	snapshots, err := files.ListBackups("example.com")
	if err != nil {
		t.Fatal(err)
	}
	var oldest string
	for _, s := range snapshots {
		if s.FileType == files.FileTypeWAF {
			oldest = s.Timestamp + ".waf.conf"
		}
	}
	if err := service.Rollback("example.com", oldest, "test"); err != nil {
		t.Fatalf("rollback to %s: %v", oldest, err)
	}
	overlay, err := os.ReadFile(filepath.Join(dir, "waf-example_com.conf"))
	if err != nil || !strings.Contains(string(overlay), "SecRuleEngine Off") {
		t.Errorf("not restored (%v):\n%s", err, overlay)
	}
}

func TestRollbackUpgradesLegacyExclusions(t *testing.T) {
	dir := reviewEnv(t, imported)
	if err := service.UpdateWAFMode("example.com", domain.ModeOn, "test"); err != nil {
		t.Fatal(err)
	}
	legacy := `SecRule ARGS:q "@unconditionalMatch" "id:9000001,phase:2,pass,nolog,ctl:ruleRemoveById=942100"` + "\n" +
		`SecRule ARGS:h "@unconditionalMatch" "id:9000002,phase:2,pass,nolog,ctl:ruleRemoveByTag=attack-xss"` + "\n"
	backups := files.BackupDirPath(filepath.Join(dir, "backups"), "example.com")
	if err := os.MkdirAll(backups, 0o750); err != nil {
		t.Fatal(err)
	}
	const id = "2026-01-01T00-00-00Z.exclusions.conf"
	if err := os.WriteFile(filepath.Join(backups, id), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := service.Rollback("example.com", id, "test"); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "exclusions-example_com.conf"))
	want := "SecRuleUpdateTargetById 942100 \"!ARGS:q\"\nSecRuleUpdateTargetByTag \"attack-xss\" \"!ARGS:h\"\n"
	if err != nil || string(got) != want {
		t.Errorf("got %q (%v), want %q", got, err, want)
	}
}
