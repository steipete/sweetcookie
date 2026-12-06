package sweetcookie

// linuxLibsecretLookupArgs is the secret-tool argv for the GNOME Safe
// Storage password. Chrome and Chromium are the only products whose
// libsecret application id is fixed by upstream Chromium.
func linuxLibsecretLookupArgs(b Browser) ([]string, bool) {
	//nolint:exhaustive // Other browsers keep the Safe Storage service and account lookup.
	switch b {
	case BrowserChrome:
		return []string{"lookup", "application", "chrome"}, true
	case BrowserChromium:
		return []string{"lookup", "application", "chromium"}, true
	default:
		return nil, false
	}
}
