package files_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/developmi/caddy-waf-ui/internal/files"
)

// Two changes within a second must not overwrite each other's snapshot.
func TestBackupKeepsBothSnapshotsOfTheSameSecond(t *testing.T) {
	managed := t.TempDir()
	t.Setenv("CADDY_UI_MANAGED_DIR", managed)
	t.Setenv("CADDY_UI_BACKUP_DIR", t.TempDir())
	overlay := filepath.Join(managed, "waf-example_com.conf")
	for _, content := range []string{"first", "second"} {
		if err := os.WriteFile(overlay, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := files.Backup("example.com", files.FileTypeWAF); err != nil {
			t.Fatal(err)
		}
	}
	snapshots, err := files.ListBackups("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshots) != 2 {
		t.Errorf("expected 2 snapshots, got %v", snapshots)
	}
}
