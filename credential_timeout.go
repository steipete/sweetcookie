package sweetcookie

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

type credentialLookup struct {
	done     chan struct{}
	timedOut bool
}

// Keep at most one uncancellable request, without retaining its credentials.
var keyringLookups struct {
	sync.Mutex
	active *credentialLookup
}

func valueWithin(timeout time.Duration, fn func() (string, error)) (string, error) {
	if fn == nil {
		return "", fmt.Errorf("sweetcookie: credential lookup is nil")
	}
	if timeout <= 0 {
		return "", fmt.Errorf("sweetcookie: credential lookup timeout must be positive")
	}
	deadline := time.Now().Add(timeout)
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		if !time.Now().Before(deadline) {
			return "", fmt.Errorf("sweetcookie: credential lookup timed out after %s", timeout)
		}
		keyringLookups.Lock()
		active := keyringLookups.active
		if active != nil {
			stuck := active.timedOut
			keyringLookups.Unlock()
			if stuck {
				return "", fmt.Errorf("sweetcookie: credential lookup is still pending")
			}
			select {
			case <-active.done:
				continue
			case <-timer.C:
				return "", fmt.Errorf("sweetcookie: credential lookup timed out after %s", timeout)
			}
		}
		active = &credentialLookup{done: make(chan struct{})}
		keyringLookups.active = active
		keyringLookups.Unlock()
		type result struct {
			value string
			err   error
		}
		ch := make(chan result, 1)
		go func() {
			value, err := fn()
			keyringLookups.Lock()
			keyringLookups.active = nil
			close(active.done)
			keyringLookups.Unlock()
			ch <- result{value, err}
		}()
		select {
		case got := <-ch:
			return got.value, got.err
		case <-timer.C:
			keyringLookups.Lock()
			if keyringLookups.active == active {
				active.timedOut = true
			}
			keyringLookups.Unlock()
			return "", fmt.Errorf("sweetcookie: credential lookup timed out after %s", timeout)
		}
	}
}

func gnomeKeyringPassword(timeout time.Duration, keyringGet func() (string, error), secretGet func() (string, error)) (string, error) {
	pw, err := valueWithin(timeout, keyringGet)
	if err == nil && strings.TrimSpace(pw) != "" {
		return strings.TrimSpace(pw), nil
	}
	if secretGet == nil {
		if err != nil {
			return "", err
		}
		return "", fmt.Errorf("sweetcookie: keyring returned an empty password")
	}
	return secretGet()
}
