// Package posture reads what the computer reports about itself in a
// heartbeat. It only reads a file or calls the operating system through the
// standard library: it runs no command and changes nothing. A value it
// cannot read that way is nil ("unknown"), never a guess.
//
// This version reads the operating system version only. Disk encryption,
// screen lock and firewall are always nil.
package posture

import (
	"io"
	"os"
	"strings"
	"unicode"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/client"
)

const maxVersionLength = 128

// Read returns the posture now.
func Read() client.Posture {
	return client.Posture{OSVersion: clean(osVersion())}
}

// clean returns nil for an empty value, and drops control characters.
func clean(v string) *string {
	v = strings.TrimSpace(strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, v))
	if r := []rune(v); len(r) > maxVersionLength {
		v = string(r[:maxVersionLength])
	}
	if v == "" {
		return nil
	}
	return &v
}

// readSmall reads the first 64 KiB of a file.
func readSmall(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return ""
	}
	return string(raw)
}

// osRelease returns PRETTY_NAME of an os-release file (Linux).
func osRelease(text string) string {
	for line := range strings.Lines(text) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "PRETTY_NAME="); ok {
			return strings.Trim(v, `"'`)
		}
	}
	return ""
}
