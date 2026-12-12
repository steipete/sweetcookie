package sweetcookie

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestGet_V20CookieAddsWarning(t *testing.T) {
	t.Setenv("GOOKIE_CHROME_SAFE_STORAGE_PASSWORD", "pw")
	dbPath := filepath.Join(t.TempDir(), "Cookies")
	db := openTestSQLite(t, dbPath)
	if _, err := db.Exec(`CREATE TABLE cookies(host_key TEXT, name TEXT, path TEXT, value TEXT, encrypted_value BLOB, expires_utc INTEGER, is_secure INTEGER, is_httponly INTEGER, samesite INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO cookies VALUES('.example.com','plain','/','visible',NULL,0,0,0,0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO cookies VALUES('.example.com','bound','/','',?,0,0,0,0)`, []byte("v20secret")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO cookies VALUES('.example.com','bound2','/','',?,0,0,0,0)`, []byte("v20other")); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	res, err := Get(context.Background(), Options{
		URL:      "https://example.com/",
		Browsers: []Browser{BrowserChrome},
		Profiles: map[Browser]string{BrowserChrome: dbPath},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Cookies) != 1 || res.Cookies[0].Name != "plain" {
		t.Fatalf("cookies: %#v", res.Cookies)
	}
	n := 0
	for _, w := range res.Warnings {
		if strings.Contains(w, "v20") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("want one v20 warning, got %v", res.Warnings)
	}
}
