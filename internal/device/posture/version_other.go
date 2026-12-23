//go:build !windows

package posture

import "runtime"

func osVersion() string {
	if runtime.GOOS == "linux" {
		return osRelease(readSmall("/etc/os-release"))
	}
	return ""
}
