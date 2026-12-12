//go:build linux && !android

package sweetcookie

import (
	"os"
	"path/filepath"
)

func chromiumUserDataDirs(b Browser) []string {
	base := xdgConfigHome()
	if base == "" {
		return nil
	}

	switch b {
	case BrowserInline, BrowserArc, BrowserHelium, BrowserDia, BrowserComet, BrowserAtlas,
		BrowserFirefox, BrowserZen, BrowserFloorp, BrowserWaterfox, BrowserLibreWolf, BrowserSafari:
		return nil
	case BrowserChrome:
		dirs := []string{
			filepath.Join(base, "google-chrome"),
			filepath.Join(base, "google-chrome-beta"),
			filepath.Join(base, "google-chrome-unstable"),
		}
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			dirs = append(dirs, filepath.Join(home, ".var", "app", "com.google.Chrome", "config", "google-chrome"))
		}
		return dirs
	case BrowserChromium:
		dirs := []string{filepath.Join(base, "chromium")}
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			dirs = append(dirs,
				filepath.Join(home, "snap", "chromium", "common", "chromium"),
				filepath.Join(home, ".var", "app", "org.chromium.Chromium", "config", "chromium"),
			)
		}
		return dirs
	case BrowserEdge:
		return []string{
			filepath.Join(base, "microsoft-edge"),
			filepath.Join(base, "microsoft-edge-beta"),
			filepath.Join(base, "microsoft-edge-dev"),
		}
	case BrowserBrave:
		return []string{
			filepath.Join(base, "BraveSoftware", "Brave-Browser"),
			filepath.Join(base, "brave-browser"),
		}
	case BrowserVivaldi:
		return []string{filepath.Join(base, "vivaldi")}
	case BrowserOpera:
		return []string{filepath.Join(base, "opera")}
	case BrowserWhale:
		return []string{filepath.Join(base, "naver-whale")}
	}
	return nil
}

func xdgConfigHome() string {
	if v := os.Getenv("XDG_CONFIG_HOME"); v != "" {
		return v
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config")
}
