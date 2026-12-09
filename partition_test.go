package sweetcookie

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestDedupeCookies_PrefersUnpartitionedOverLaterPartition(t *testing.T) {
	later := time.Now().Add(48 * time.Hour)
	sooner := time.Now().Add(24 * time.Hour)
	partitioned := Cookie{
		Name: "sid", Domain: "example.com", Path: "/", Value: "partitioned",
		Expires: &later, partitionKey: "https://other.example",
	}
	plain := Cookie{
		Name: "sid", Domain: "example.com", Path: "/", Value: "plain",
		Expires: &sooner,
	}

	out := dedupeCookies([]Cookie{partitioned, plain})
	if len(out) != 1 || out[0].Value != "plain" {
		t.Fatalf("want plain cookie, got %#v", out)
	}

	only := dedupeCookies([]Cookie{partitioned})
	if len(only) != 1 || only[0].Value != "partitioned" {
		t.Fatalf("only partitioned row must be kept, got %#v", only)
	}

	chrome := partitioned
	chrome.Value = "chrome"
	chrome.Source = Source{Browser: "chrome", Profile: "Default"}
	firefox := plain
	firefox.Value = "firefox"
	firefox.Source = Source{Browser: "firefox", Profile: "default"}
	across := dedupeCookies([]Cookie{chrome, firefox})
	if len(across) != 1 || across[0].Value != "chrome" {
		t.Fatalf("a later browser must not replace an earlier source, got %#v", across)
	}
}

func TestGet_PrefersUnpartitionedCookie(t *testing.T) {
	t.Run("firefox", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "cookies.sqlite")
		db := openTestSQLite(t, dbPath)
		if _, err := db.Exec(`CREATE TABLE moz_cookies(host TEXT, name TEXT, value TEXT, path TEXT, expiry INTEGER, isSecure INTEGER, isHttpOnly INTEGER, sameSite INTEGER, originAttributes TEXT)`); err != nil {
			t.Fatal(err)
		}
		plainExpiry := time.Now().Add(24 * time.Hour).Unix()
		partitionExpiry := time.Now().Add(48 * time.Hour).Unix()
		insert := `INSERT INTO moz_cookies(host,name,value,path,expiry,isSecure,isHttpOnly,sameSite,originAttributes) VALUES(?,?,?,?,?,?,?,?,?)`
		if _, err := db.Exec(insert, ".example.com", "sid", "partitioned", "/", partitionExpiry, 1, 1, 2, "^partitionKey=%28https%2Cother.example%29"); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(insert, ".example.com", "sid", "plain", "/", plainExpiry, 1, 1, 2, ""); err != nil {
			t.Fatal(err)
		}

		res, err := Get(context.Background(), Options{
			URL:      "https://app.example.com/",
			Browsers: []Browser{BrowserFirefox},
			Profiles: map[Browser]string{BrowserFirefox: dbPath},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Cookies) != 1 || res.Cookies[0].Value != "plain" {
			t.Fatalf("want unpartitioned value plain, got %#v warnings=%v", res.Cookies, res.Warnings)
		}
	})

	t.Run("firefox only partitioned", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "cookies.sqlite")
		db := openTestSQLite(t, dbPath)
		if _, err := db.Exec(`CREATE TABLE moz_cookies(host TEXT, name TEXT, value TEXT, path TEXT, expiry INTEGER, isSecure INTEGER, isHttpOnly INTEGER, sameSite INTEGER, originAttributes TEXT)`); err != nil {
			t.Fatal(err)
		}
		expiry := time.Now().Add(24 * time.Hour).Unix()
		if _, err := db.Exec(
			`INSERT INTO moz_cookies(host,name,value,path,expiry,isSecure,isHttpOnly,sameSite,originAttributes) VALUES(?,?,?,?,?,?,?,?,?)`,
			".example.com", "sid", "partitioned", "/", expiry, 1, 1, 2, "^partitionKey=%28https%2Cother.example%29",
		); err != nil {
			t.Fatal(err)
		}

		res, err := Get(context.Background(), Options{
			URL:      "https://app.example.com/",
			Browsers: []Browser{BrowserFirefox},
			Profiles: map[Browser]string{BrowserFirefox: dbPath},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Cookies) != 1 || res.Cookies[0].Value != "partitioned" {
			t.Fatalf("want the only partitioned row, got %#v warnings=%v", res.Cookies, res.Warnings)
		}
	})

	t.Run("chromium", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "Cookies")
		db := openTestSQLite(t, dbPath)
		if _, err := db.Exec(`CREATE TABLE cookies(host_key TEXT, name TEXT, path TEXT, value TEXT, encrypted_value BLOB, expires_utc INTEGER, is_secure INTEGER, is_httponly INTEGER, samesite INTEGER, top_frame_site_key TEXT)`); err != nil {
			t.Fatal(err)
		}
		later := timeToChromiumExpiresUTC(time.Now().Add(48 * time.Hour))
		sooner := timeToChromiumExpiresUTC(time.Now().Add(24 * time.Hour))
		insert := `INSERT INTO cookies(host_key,name,path,value,encrypted_value,expires_utc,is_secure,is_httponly,samesite,top_frame_site_key) VALUES(?,?,?,?,?,?,?,?,?,?)`
		if _, err := db.Exec(insert, ".example.com", "sid", "/", "partitioned", []byte(nil), later, 1, 1, 1, "https://other.example"); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(insert, ".example.com", "sid", "/", "plain", []byte(nil), sooner, 1, 1, 1, ""); err != nil {
			t.Fatal(err)
		}

		res, err := Get(context.Background(), Options{
			URL:      "https://app.example.com/",
			Browsers: []Browser{BrowserChrome},
			Profiles: map[Browser]string{BrowserChrome: dbPath},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Cookies) != 1 || res.Cookies[0].Value != "plain" {
			t.Fatalf("want unpartitioned value plain, got %#v warnings=%v", res.Cookies, res.Warnings)
		}
	})
}
