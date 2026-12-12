package sweetcookie

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestChromiumSnapshot_WarnsWhenWALCopyFails(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "Cookies")
	db := openTestSQLite(t, dbPath)
	if _, err := db.Exec(`CREATE TABLE cookies(host_key TEXT, name TEXT, path TEXT, value TEXT, encrypted_value BLOB, expires_utc INTEGER, is_secure INTEGER, is_httponly INTEGER, samesite INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO cookies VALUES('.example.com','sid','/','kept',NULL,0,0,0,0)`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dbPath+"-wal", 0o755); err != nil {
		t.Fatal(err)
	}

	_, cleanup, warnings, err := chromiumOpenSnapshotReadOnly(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if !warningContains(warnings, "WAL") {
		t.Fatalf("warnings: %v", warnings)
	}
}

func TestChromiumSnapshot_MissingWALIsQuiet(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "Cookies")
	if err := os.WriteFile(dbPath, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, cleanup, warnings, err := chromiumOpenSnapshotReadOnly(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if warningContains(warnings, "WAL") || warningContains(warnings, "SHM") {
		t.Fatalf("missing sidecar warned: %v", warnings)
	}
}

func warningContains(warnings []string, part string) bool {
	for _, w := range warnings {
		if strings.Contains(w, part) {
			return true
		}
	}
	return false
}
