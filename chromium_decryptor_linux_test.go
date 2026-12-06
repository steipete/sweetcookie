//go:build linux && !android

package sweetcookie

import (
	"context"
	"os/exec"
	"reflect"
	"testing"
	"time"
)

func TestGnomeSafeStorageUsesLibsecretApplication(t *testing.T) {
	t.Setenv("GOOKIE_LINUX_KEYRING", "gnome")
	t.Setenv("GOOKIE_CHROME_SAFE_STORAGE_PASSWORD", "")

	orig := execCommandContext
	t.Cleanup(func() { execCommandContext = orig })

	var recorded [][]string
	execCommandContext = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		recorded = append(recorded, append([]string{name}, args...))
		return exec.CommandContext(ctx, "sh", "-c", "printf '%s\n' 'from-libsecret'")
	}

	args, ok := linuxLibsecretLookupArgs(BrowserChrome)
	if !ok {
		t.Fatal("chrome")
	}
	password, warnings := linuxChromiumSafeStoragePassword(chromiumVendorForBrowser(BrowserChrome), time.Second, args)
	if password != "from-libsecret" || len(warnings) != 0 {
		t.Fatalf("password %q warnings %v", password, warnings)
	}
	if len(recorded) != 1 {
		t.Fatalf("commands = %#v", recorded)
	}
	want := []string{"secret-tool", "lookup", "application", "chrome"}
	if !reflect.DeepEqual(recorded[0], want) {
		t.Fatalf("command = %#v", recorded[0])
	}
}
