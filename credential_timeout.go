package sweetcookie

import (
	"fmt"
	"strings"
	"time"
)

func valueWithin(timeout time.Duration, fn func() (string, error)) (string, error) {
	if fn == nil {
		return "", fmt.Errorf("sweetcookie: credential lookup is nil")
	}
	if timeout <= 0 {
		return "", fmt.Errorf("sweetcookie: credential lookup timeout must be positive")
	}

	type result struct {
		value string
		err   error
	}
	ch := make(chan result, 1)
	// zalando/go-keyring Unlock waits on a prompt with no cancel. After the
	// deadline, this goroutine still runs until that call returns.
	go func() {
		value, err := fn()
		ch <- result{value, err}
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case got := <-ch:
		return got.value, got.err
	case <-timer.C:
		return "", fmt.Errorf("sweetcookie: credential lookup timed out after %s", timeout)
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
