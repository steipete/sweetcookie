package sweetcookie

import (
	"context"
	"testing"
)

func TestGet_BrowsersSliceKeepsCallerTail(t *testing.T) {
	browsers := []Browser{BrowserInline, BrowserInline, BrowserFirefox}
	want := []Browser{BrowserInline, BrowserInline, BrowserFirefox}
	_, err := Get(context.Background(), Options{
		URL:      "https://example.com/",
		Mode:     ModeFirst,
		Browsers: browsers,
		Inline:   InlineCookies{JSON: []byte(`[{"name":"sid","value":"x","domain":"example.com","path":"/"}]`)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(browsers) != len(want) {
		t.Fatalf("len %d", len(browsers))
	}
	for i := range want {
		if browsers[i] != want[i] {
			t.Fatalf("caller slice changed to %#v", browsers)
		}
	}
}
