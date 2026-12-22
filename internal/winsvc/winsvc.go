// Package winsvc runs the agent as a native Windows service: the service
// control dispatcher, the control handler and status reporting, through
// advapi32 lazy procs from the standard syscall package.
//
// State machine reported to the service manager: START_PENDING, RUNNING
// (stop and shutdown accepted), STOP_PENDING from the moment a stop arrives,
// and STOPPED once the service function has returned. A service function
// that returns an error stops with ERROR_SERVICE_SPECIFIC_ERROR and code 1,
// so the recovery actions of a service with the failure flag set apply; a
// crash never reports STOPPED, which triggers them as well.
//
// Nothing here installs or configures a service; that is
// packaging/windows/install-service.ps1.
package winsvc

import "errors"

// ErrNotService is returned by Run when the process was not started by the
// Windows service manager.
var ErrNotService = errors.New("not started by the Windows service manager")
