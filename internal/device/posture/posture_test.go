package posture

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestUnknownValuesAreNull(t *testing.T) {
	p := Read()
	if p.DiskEncrypted != nil || p.ScreenLock != nil || p.Firewall != nil {
		t.Fatalf("a value was reported that nothing read: %+v", p)
	}
	p.OSVersion = nil
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `{"disk_encrypted":null,"screen_lock":null,"firewall":null,"os_version":null}` {
		t.Fatalf("%s", raw)
	}
}

func TestOSVersionParsing(t *testing.T) {
	if got := osRelease("NAME=\"X\"\nPRETTY_NAME=\"Example Linux 12 (test)\"\n"); got != "Example Linux 12 (test)" {
		t.Fatalf("%q", got)
	}
	if osRelease("NAME=x") != "" || clean("") != nil || clean(" \x1b\n ") != nil {
		t.Fatal("an unreadable version is not null")
	}
	if got := clean("a\x1b[31mb"); got == nil || *got != "a[31mb" {
		t.Fatalf("%v", got)
	}
	if got := clean(strings.Repeat("é", 500)); len([]rune(*got)) != maxVersionLength {
		t.Fatalf("%d", len(*got))
	}
}
