package sweetcookie

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestGnomeKeyringPassword_BlockedLookupFallsThrough(t *testing.T) {
	release := make(chan struct{})
	started := time.Now()
	secretCalls := 0
	pw, err := gnomeKeyringPassword(40*time.Millisecond,
		func() (string, error) {
			<-release
			return "late", nil
		},
		func() (string, error) {
			secretCalls++
			return "from-secret-tool", nil
		},
	)
	close(release)
	if err != nil {
		t.Fatal(err)
	}
	if pw != "from-secret-tool" || secretCalls != 1 {
		t.Fatalf("pw=%q secretCalls=%d", pw, secretCalls)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("lookup blocked for %s", elapsed)
	}
	t.Logf("blocked keyring returned %s via secret-tool in %s", pw, time.Since(started).Round(time.Millisecond))
}

func TestGnomeKeyringPassword_UsesKeyringWhenItReturns(t *testing.T) {
	pw, err := gnomeKeyringPassword(time.Second,
		func() (string, error) { return "from-keyring", nil },
		func() (string, error) { t.Fatal("secret-tool called"); return "", nil },
	)
	if err != nil {
		t.Fatal(err)
	}
	if pw != "from-keyring" {
		t.Fatal(pw)
	}
}

func TestValueWithin_RejectsBadInput(t *testing.T) {
	if _, err := valueWithin(time.Second, nil); err == nil {
		t.Fatal("nil lookup")
	}
	if _, err := valueWithin(0, func() (string, error) { return "x", nil }); err == nil {
		t.Fatal("zero timeout")
	}
	if _, err := gnomeKeyringPassword(time.Millisecond, func() (string, error) {
		return "", fmt.Errorf("locked")
	}, nil); err == nil {
		t.Fatal("missing secret lookup")
	}
}

func TestValueWithin_TimesOut(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	_, err := valueWithin(20*time.Millisecond, func() (string, error) {
		<-release
		return "late", nil
	})
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("err=%v", err)
	}
}
