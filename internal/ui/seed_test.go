package ui

import (
	"os"
	"path/filepath"
	"testing"
)

// includeExclusions gives example.com a WAF overlay that loads its
// exclusions, as applying a mode does.
func includeExclusions(t *testing.T) {
	path := filepath.Join(os.Getenv("CADDY_UI_MANAGED_DIR"), "waf-example_com.conf")
	content := "# domain: example.com\n    Include /etc/caddy/ui-managed/exclusions-example_com.conf\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
