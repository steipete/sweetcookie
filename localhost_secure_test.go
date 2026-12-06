package sweetcookie

import (
	"context"
	"testing"
)

func TestCookieMatchesOrigin_SecureHTTPLocalhost(t *testing.T) {
	chrome := Cookie{Name: "sid", Value: "x", Domain: "localhost", Path: "/", Secure: true, Source: Source{Browser: BrowserChrome}}
	httpLocal := requestOrigin{scheme: "http", host: "localhost", path: "/"}
	if !cookieMatchesOrigin(chrome, httpLocal) {
		t.Fatal("chrome secure cookie was dropped for http://localhost")
	}
	ip := requestOrigin{scheme: "http", host: "127.0.0.1", path: "/"}
	chrome.Domain = "127.0.0.1"
	if !cookieMatchesOrigin(chrome, ip) {
		t.Fatal("chrome secure cookie was dropped for http://127.0.0.1")
	}
	v6 := requestOrigin{scheme: "http", host: "::1", path: "/"}
	chrome.Domain = "::1"
	if !cookieMatchesOrigin(chrome, v6) {
		t.Fatal("chrome secure cookie was dropped for http://[::1]")
	}
	remote := requestOrigin{scheme: "http", host: "example.com", path: "/"}
	chrome.Domain = "example.com"
	if cookieMatchesOrigin(chrome, remote) {
		t.Fatal("secure cookie matched plain http example.com")
	}
	ws := requestOrigin{scheme: "ws", host: "localhost", path: "/"}
	chrome.Domain = "localhost"
	if !cookieMatchesOrigin(chrome, ws) {
		t.Fatal("chrome secure cookie was dropped for ws://localhost")
	}
	ftp := requestOrigin{scheme: "ftp", host: "localhost", path: "/"}
	if cookieMatchesOrigin(chrome, ftp) {
		t.Fatal("secure cookie matched ftp://localhost")
	}

	safari := chrome
	safari.Domain = "localhost"
	safari.Source.Browser = BrowserSafari
	if cookieMatchesOrigin(safari, httpLocal) {
		t.Fatal("safari secure cookie matched http://localhost")
	}
}

func TestGet_InlineSecureCookieOnHTTPLocalhost(t *testing.T) {
	res, err := Get(context.Background(), Options{
		URL:      "http://localhost/app",
		Browsers: []Browser{BrowserInline},
		Inline: InlineCookies{JSON: []byte(
			`[{"name":"sid","value":"local","domain":"localhost","path":"/","secure":true}]`,
		)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Cookies) != 1 || res.Cookies[0].Value != "local" {
		t.Fatalf("inline localhost cookies: %#v warnings=%v", res.Cookies, res.Warnings)
	}

	blocked, err := Get(context.Background(), Options{
		URL:      "http://example.com/",
		Browsers: []Browser{BrowserInline},
		Inline: InlineCookies{JSON: []byte(
			`[{"name":"sid","value":"remote","domain":"example.com","path":"/","secure":true}]`,
		)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(blocked.Cookies) != 0 {
		t.Fatalf("plain http kept a secure cookie: %#v", blocked.Cookies)
	}
}
