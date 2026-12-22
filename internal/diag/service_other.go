//go:build !linux

package diag

import (
	"context"
	"runtime"
)

// collectService is not implemented here: on Windows the agent runs as a
// service or from a Scheduled Task, and reading the latter would need an
// external command or a new dependency.
func collectService(context.Context) Service {
	if runtime.GOOS == "windows" {
		return Service{Manager: "windows", Note: "not collected; check the service named " + serviceName + " (Get-Service), or the Scheduled Task of that name"}
	}
	return Service{Manager: runtime.GOOS, Note: "not collected on this platform"}
}
