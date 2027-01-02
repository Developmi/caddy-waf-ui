package files_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/developmi/caddy-waf-ui/internal/files"
)

// More changes per second than the retention keeps must still keep the newest.
func TestRetentionKeepsTheNewestWithinASecond(t *testing.T) {
	managed, backups := t.TempDir(), t.TempDir()
	t.Setenv("CADDY_UI_MANAGED_DIR", managed)
	t.Setenv("CADDY_UI_BACKUP_DIR", backups)
	t.Setenv("CADDY_UI_BACKUP_KEEP", "2")
	overlay := filepath.Join(managed, "waf-example_com.conf")
	for _, content := range []string{"1", "2", "3", "4"} {
		if err := os.WriteFile(overlay, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := files.Backup("example.com", files.FileTypeWAF); err != nil {
			t.Fatal(err)
		}
	}
	snapshots, err := files.ListBackups("example.com")
	if err != nil || len(snapshots) != 2 {
		t.Fatalf("snapshots %v (%v)", snapshots, err)
	}
	for i, want := range []string{"4", "3"} {
		got, err := os.ReadFile(filepath.Join(files.BackupDirPath(backups, "example.com"), snapshots[i].Timestamp+".waf.conf"))
		if err != nil || string(got) != want {
			t.Errorf("snapshot %d holds %q (%v), want %q", i, got, err, want)
		}
	}
}
