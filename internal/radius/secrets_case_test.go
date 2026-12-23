package radius

import (
	"errors"
	"os"
	"testing"
)

// On a file system that ignores case, two device ids that differ only in case
// share one file. The second device must be told that, not that it already
// has a secret.
func TestAddNamesADeviceIDThatDiffersOnlyInCase(t *testing.T) {
	s := OpenSecrets(t.TempDir())
	if _, err := s.Add("vpn-a", false); err != nil {
		t.Fatal(err)
	}
	// What a case-insensitive file system does: the other id's path is the same file.
	if err := os.Rename(s.Path("vpn-a"), s.Path("VPN-A")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add("VPN-A", false); !errors.Is(err, errOtherDevice) {
		t.Fatalf("got %v, want errOtherDevice", err)
	}
	if _, err := s.Add("VPN-A", true); !errors.Is(err, errOtherDevice) {
		t.Fatalf("rotate: got %v, want errOtherDevice", err)
	}
}
