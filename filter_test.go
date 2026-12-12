package sweetcookie

import (
	"testing"
	"time"
)

func TestCookieMatchesOrigin_DomainAndPathAndSecure(t *testing.T) {
	o := requestOrigin{scheme: "https", host: "app.example.com", path: "/a/b"}
	c := Cookie{Name: "sid", Value: "x", Domain: "example.com", Path: "/a", Secure: true}

	if !cookieMatchesOrigin(c, o) {
		t.Fatalf("expected match")
	}
	c.Secure = true
	o.scheme = "http"
	if cookieMatchesOrigin(c, o) {
		t.Fatalf("expected no match for secure over http")
	}
}

func TestCookieMatchesOrigin_HostOnlyAndIP(t *testing.T) {
	sub := requestOrigin{scheme: "https", host: "app.example.com", path: "/"}
	hostOnly := Cookie{Name: "sid", Value: "x", Domain: "example.com", Path: "/", hostOnly: true}
	if cookieMatchesOrigin(hostOnly, sub) {
		t.Fatal("host-only cookie matched a subdomain")
	}
	exact := requestOrigin{scheme: "https", host: "example.com", path: "/"}
	if !cookieMatchesOrigin(hostOnly, exact) {
		t.Fatal("host-only cookie missed its own host")
	}

	ip := requestOrigin{scheme: "https", host: "127.0.0.1", path: "/"}
	dotted := Cookie{Name: "sid", Value: "x", Domain: "0.0.1", Path: "/"}
	if cookieMatchesOrigin(dotted, ip) {
		t.Fatal("IP host matched a dotted suffix")
	}
}

func TestFirefoxStoredHostOnlyDoesNotMatchSubdomain(t *testing.T) {
	c, ok := firefoxRowToCookie(firefoxDB{}, firefoxRow{
		host: "example.com", name: "sid", value: "x", path: "/",
	})
	if !ok || !c.hostOnly {
		t.Fatalf("cookie %#v ok %v", c, ok)
	}
	if cookieMatchesOrigin(c, requestOrigin{scheme: "https", host: "app.example.com", path: "/"}) {
		t.Fatal("firefox host-only cookie matched a subdomain")
	}
	domainCookie, ok := firefoxRowToCookie(firefoxDB{}, firefoxRow{
		host: ".example.com", name: "sid", value: "x", path: "/",
	})
	if !ok || domainCookie.hostOnly {
		t.Fatalf("domain cookie %#v ok %v", domainCookie, ok)
	}
	if !cookieMatchesOrigin(domainCookie, requestOrigin{scheme: "https", host: "app.example.com", path: "/"}) {
		t.Fatal("firefox domain cookie missed a subdomain")
	}
}

func TestFilterCookies_AllowlistAndExpiry(t *testing.T) {
	expired := time.Now().Add(-time.Hour)
	cookies := []Cookie{
		{Name: "a", Value: "1", Domain: "example.com", Path: "/", Expires: &expired},
		{Name: "b", Value: "2", Domain: "example.com", Path: "/"},
	}

	origins, err := normalizeOrigins("https://example.com/", nil, false)
	if err != nil {
		t.Fatal(err)
	}

	allow := map[string]struct{}{"b": {}}
	filtered := filterCookies(origins, allow, false, cookies)
	if len(filtered) != 1 || filtered[0].Name != "b" {
		t.Fatalf("unexpected filtered: %#v", filtered)
	}
}

func TestDedupeCookies_HostOnlyIsDistinct(t *testing.T) {
	cookies := []Cookie{
		{Name: "sid", Domain: "example.com", Path: "/", Value: "host", hostOnly: true},
		{Name: "sid", Domain: "example.com", Path: "/", Value: "domain"},
	}
	out := dedupeCookies(cookies)
	if len(out) != 2 {
		t.Fatalf("want host-only and domain cookies kept separate, got %d", len(out))
	}
}

func TestDedupeCookies(t *testing.T) {
	cookies := []Cookie{
		{Name: "a", Domain: "example.com", Path: "/", Value: "1"},
		{Name: "a", Domain: "example.com", Path: "/", Value: "2"},
	}
	out := dedupeCookies(cookies)
	if len(out) != 1 {
		t.Fatalf("want 1 got %d", len(out))
	}
	if out[0].Value != "1" {
		t.Fatalf("keeps first")
	}
}

func TestDedupeCookies_FirefoxContainerIDsAreProfileScoped(t *testing.T) {
	cookies := []Cookie{
		{Name: "sid", Domain: "example.com", Path: "/", Value: "personal", Container: Container{ID: 1}, Source: Source{Browser: BrowserFirefox, Profile: "personal", StorePath: "/profiles/personal/cookies.sqlite"}},
		{Name: "sid", Domain: "example.com", Path: "/", Value: "work", Container: Container{ID: 1}, Source: Source{Browser: BrowserFirefox, Profile: "work", StorePath: "/profiles/work/cookies.sqlite"}},
		{Name: "sid", Domain: "example.com", Path: "/", Value: "duplicate", Container: Container{ID: 1}, Source: Source{Browser: BrowserFirefox, Profile: "personal", StorePath: "/profiles/personal/cookies.sqlite"}},
	}

	out := dedupeCookies(cookies)
	if len(out) != 2 {
		t.Fatalf("want one cookie per profile-scoped container, got %d", len(out))
	}
	if out[0].Value != "personal" || out[1].Value != "work" {
		t.Fatalf("unexpected cookies: %#v", out)
	}
}
