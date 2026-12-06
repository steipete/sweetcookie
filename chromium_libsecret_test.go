package sweetcookie

import (
	"reflect"
	"testing"
)

func TestLinuxLibsecretLookupArgs(t *testing.T) {
	chrome, ok := linuxLibsecretLookupArgs(BrowserChrome)
	if !ok {
		t.Fatal("chrome")
	}
	if got, want := chrome, []string{"lookup", "application", "chrome"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("chrome args = %q, want %q", got, want)
	}

	chromium, ok := linuxLibsecretLookupArgs(BrowserChromium)
	if !ok {
		t.Fatal("chromium")
	}
	if got, want := chromium, []string{"lookup", "application", "chromium"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("chromium args = %q, want %q", got, want)
	}

	if _, ok := linuxLibsecretLookupArgs(BrowserFirefox); ok {
		t.Fatal("firefox has no upstream libsecret application id")
	}
	if _, ok := linuxLibsecretLookupArgs(BrowserEdge); ok {
		t.Fatal("edge keeps the Safe Storage fallback")
	}
}
