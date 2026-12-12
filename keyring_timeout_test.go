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
	waitForKeyringLookup(t)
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
	defer func() { close(release); waitForKeyringLookup(t) }()
	_, err := valueWithin(20*time.Millisecond, func() (string, error) {
		<-release
		return "late", nil
	})
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("err=%v", err)
	}
}

func TestValueWithin_BoundsOutstandingLookup(t *testing.T) {
	release := make(chan struct{})
	done := make(chan struct{})
	calls := 0
	lookup := func() (string, error) {
		calls++
		<-release
		close(done)
		return "late", nil
	}
	for range 3 {
		if _, err := valueWithin(10*time.Millisecond, lookup); err == nil {
			t.Fatal("blocked lookup unexpectedly completed")
		}
	}
	close(release)
	waitForKeyringLookup(t)
	<-done
	if calls != 1 {
		t.Fatalf("started %d uncancellable lookups, want one", calls)
	}
}

func waitForKeyringLookup(t *testing.T) {
	t.Helper()
	keyringLookups.Lock()
	active := keyringLookups.active
	keyringLookups.Unlock()
	if active == nil {
		return
	}
	select {
	case <-active.done:
	case <-time.After(time.Second):
		t.Fatal("keyring test did not finish")
	}
}

func TestGnomeKeyringPassword_StuckUsesFallbackImmediately(t *testing.T) {
	release := make(chan struct{})
	defer func() { close(release); waitForKeyringLookup(t) }()
	_, _ = valueWithin(10*time.Millisecond, func() (string, error) { <-release; return "late", nil })
	result := make(chan string, 1)
	go func() {
		pw, _ := gnomeKeyringPassword(time.Minute, func() (string, error) { return "keyring", nil }, func() (string, error) { return "fallback", nil })
		result <- pw
	}()
	select {
	case pw := <-result:
		if pw != "fallback" {
			t.Fatalf("got %q", pw)
		}
	case <-time.After(time.Second):
		t.Fatal("stuck keyring delayed fallback")
	}
}

func TestGnomeKeyringPassword_HealthyConcurrentLookupWaits(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	first := make(chan struct{})
	go func() {
		_, _ = valueWithin(time.Second, func() (string, error) { close(started); <-release; return "first", nil })
		close(first)
	}()
	<-started
	go func() { time.Sleep(20 * time.Millisecond); close(release) }()
	pw, err := gnomeKeyringPassword(time.Second, func() (string, error) { return "second", nil }, func() (string, error) { return "fallback", nil })
	<-first
	if err != nil || pw != "second" {
		t.Fatalf("pw=%q err=%v", pw, err)
	}
}

func TestValueWithin_QueuedLookupKeepsOwnTimeout(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	first := make(chan struct{})
	go func() {
		_, _ = valueWithin(time.Second, func() (string, error) { close(started); <-release; return "first", nil })
		close(first)
	}()
	<-started
	defer func() { close(release); <-first }()
	called := false
	_, err := valueWithin(10*time.Millisecond, func() (string, error) { called = true; return "second", nil })
	if err == nil || called {
		t.Fatalf("queued lookup err=%v called=%v", err, called)
	}
}
