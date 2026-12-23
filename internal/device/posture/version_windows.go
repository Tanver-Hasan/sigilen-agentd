//go:build windows

package posture

import (
	"fmt"
	"syscall"
	"unsafe"
)

var procRtlGetVersion = syscall.NewLazyDLL("ntdll.dll").NewProc("RtlGetVersion")

// osVersion is "Windows major.minor.build" from RtlGetVersion, which the
// compatibility shim does not change.
func osVersion() string {
	// RTL_OSVERSIONINFOW: size, major, minor, build, platform, 128 WCHARs.
	var info struct {
		size, major, minor, build, platform uint32
		csd                                 [128]uint16
	}
	info.size = uint32(unsafe.Sizeof(info))
	if procRtlGetVersion.Find() != nil {
		return ""
	}
	if r, _, _ := procRtlGetVersion.Call(uintptr(unsafe.Pointer(&info))); r != 0 {
		return ""
	}
	return fmt.Sprintf("Windows %d.%d.%d", info.major, info.minor, info.build)
}
