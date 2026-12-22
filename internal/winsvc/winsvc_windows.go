//go:build windows

package winsvc

import (
	"context"
	"errors"
	"sync"
	"syscall"
	"unsafe"
)

var (
	advapi32                          = syscall.NewLazyDLL("advapi32.dll")
	procStartServiceCtrlDispatcherW   = advapi32.NewProc("StartServiceCtrlDispatcherW")
	procRegisterServiceCtrlHandlerExW = advapi32.NewProc("RegisterServiceCtrlHandlerExW")
	procSetServiceStatus              = advapi32.NewProc("SetServiceStatus")
)

// Values from winsvc.h and winerror.h.
const (
	serviceWin32OwnProcess = 0x10

	stateStopped      = 1
	stateStartPending = 2
	stateStopPending  = 3
	stateRunning      = 4

	acceptStop     = 0x1
	acceptShutdown = 0x4

	controlStop        = 1
	controlInterrogate = 4
	controlShutdown    = 5

	noError                                    = 0
	errorCallNotImplemented                    = 120
	errorServiceSpecificError                  = 1066
	errorFailedServiceControllerConnect        = syscall.Errno(1063)
	exitServiceFailed                          = 1
	startWaitHintMS, stopWaitHintMS     uint32 = 10_000, 30_000
)

// serviceTableEntry is SERVICE_TABLE_ENTRYW.
type serviceTableEntry struct {
	name *uint16
	proc uintptr
}

// serviceStatus is SERVICE_STATUS.
type serviceStatus struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
}

// service is the one service of this process (SERVICE_WIN32_OWN_PROCESS).
type service struct {
	name   *uint16
	run    func(context.Context) error
	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex // orders status changes between the handler and serviceMain
	handle  uintptr    // SERVICE_STATUS_HANDLE; never closed
	current uint32
	err     error
}

// current is the running service: the callbacks are plain functions that
// the service manager calls on its own threads.
var current *service

var (
	callbacksOnce       sync.Once
	serviceMainCallback uintptr
	handlerCallback     uintptr
)

// Run connects to the service manager and runs fn as the service name. The
// context given to fn is cancelled when the service manager asks for a stop
// or the system shuts down. Run returns after fn has returned and STOPPED
// was reported, with fn's error; ErrNotService when the process was started
// any other way. Call it once per process.
func Run(name string, fn func(context.Context) error) error {
	n, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	current = &service{name: n, run: fn, ctx: ctx, cancel: cancel}
	callbacksOnce.Do(func() {
		serviceMainCallback = syscall.NewCallback(serviceMain)
		handlerCallback = syscall.NewCallback(handleControl)
	})
	table := [2]serviceTableEntry{{n, serviceMainCallback}} // the second, zero entry ends the table
	// Blocks until the service has reported STOPPED.
	r, _, err := procStartServiceCtrlDispatcherW.Call(uintptr(unsafe.Pointer(&table[0])))
	if r == 0 {
		if errors.Is(err, errorFailedServiceControllerConnect) {
			return ErrNotService
		}
		return err
	}
	current.mu.Lock()
	defer current.mu.Unlock()
	return current.err
}

// serviceMain is LPSERVICE_MAIN_FUNCTIONW. The service manager starts it on
// a thread of its own.
func serviceMain(uint32, **uint16) uintptr {
	s := current
	h, _, err := procRegisterServiceCtrlHandlerExW.Call(uintptr(unsafe.Pointer(s.name)), handlerCallback, 0)
	if h == 0 {
		// Without a handle no status can be reported; the service manager
		// marks the start as failed.
		s.mu.Lock()
		s.err = err
		s.mu.Unlock()
		return 0
	}
	s.mu.Lock()
	s.handle = h
	s.report(stateStartPending, nil)
	s.report(stateRunning, nil)
	s.mu.Unlock()

	runErr := s.run(s.ctx)

	s.mu.Lock()
	s.err = runErr
	s.report(stateStopped, runErr)
	s.mu.Unlock()
	return 0
}

// handleControl is LPHANDLER_FUNCTION_EX. It must return quickly.
func handleControl(control, _ uint32, _, _ uintptr) uintptr {
	s := current
	switch control {
	case controlStop, controlShutdown:
		s.mu.Lock()
		if s.current == stateRunning {
			s.report(stateStopPending, nil)
		}
		s.mu.Unlock()
		s.cancel()
		return noError
	case controlInterrogate:
		return noError
	}
	return errorCallNotImplemented
}

// report sends state to the service manager. The caller holds s.mu.
func (s *service) report(state uint32, runErr error) {
	st := statusFor(state, runErr)
	s.current = state
	// A failure cannot be reported anywhere the service manager would see.
	_, _, _ = procSetServiceStatus.Call(s.handle, uintptr(unsafe.Pointer(&st)))
}

// statusFor is the SERVICE_STATUS for state.
func statusFor(state uint32, runErr error) serviceStatus {
	st := serviceStatus{ServiceType: serviceWin32OwnProcess, CurrentState: state}
	switch state {
	case stateStartPending:
		st.CheckPoint, st.WaitHint = 1, startWaitHintMS
	case stateRunning:
		st.ControlsAccepted = acceptStop | acceptShutdown
	case stateStopPending:
		st.CheckPoint, st.WaitHint = 1, stopWaitHintMS
	case stateStopped:
		if runErr != nil {
			st.Win32ExitCode, st.ServiceSpecificExitCode = errorServiceSpecificError, exitServiceFailed
		}
	}
	return st
}
