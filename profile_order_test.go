package sweetcookie

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestGet_ChromiumDefaultProfileWinsStableDedupe(t *testing.T) {
	t.Setenv("GOOKIE_CHROME_SAFE_STORAGE_PASSWORD", "pw")
	home := t.TempDir()
	t.Setenv("HOME", home)
	var userData string
	switch runtime.GOOS {
	case "windows":
		local := filepath.Join(home, "LocalAppData")
		t.Setenv("LOCALAPPDATA", local)
		userData = filepath.Join(local, "Google", "Chrome", "User Data")
	case "darwin":
		userData = filepath.Join(home, "Library", "Application Support", "Google", "Chrome")
	default:
		config := filepath.Join(home, "config")
		t.Setenv("XDG_CONFIG_HOME", config)
		userData = filepath.Join(config, "google-chrome")
	}
	writeProfile := func(dir, value string) {
		t.Helper()
		dbPath := filepath.Join(userData, dir, "Network", "Cookies")
		db := openTestSQLite(t, dbPath)
		if _, err := db.Exec(`CREATE TABLE cookies(host_key TEXT, name TEXT, path TEXT, value TEXT, encrypted_value BLOB, expires_utc INTEGER, is_secure INTEGER, is_httponly INTEGER, samesite INTEGER)`); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO cookies VALUES('.example.com','sid','/',?,NULL,0,0,0,0)`, value); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}
	writeProfile("Profile 1", "other")
	writeProfile("Default", "primary")
	state := `{"profile":{"info_cache":{"Profile 1":{"name":"Work"},"Default":{"name":"Person 1","is_using_default_name":true}}}}`
	if err := os.WriteFile(filepath.Join(userData, "Local State"), []byte(state), 0o644); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 5; i++ {
		res, err := Get(context.Background(), Options{
			URL:      "https://example.com/",
			Browsers: []Browser{BrowserChrome},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Cookies) != 1 || res.Cookies[0].Value != "primary" || res.Cookies[0].Source.Profile != "Person 1" {
			t.Fatalf("call %d: %#v warnings=%v", i, res.Cookies, res.Warnings)
		}
	}
}
