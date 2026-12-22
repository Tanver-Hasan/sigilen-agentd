//go:build windows

package winsvc

import (
	"context"
	"errors"
	"testing"
	"unsafe"
)

// The structures must match winsvc.h exactly.
func TestServiceStructLayout(t *testing.T) {
	var st serviceStatus
	if got := unsafe.Sizeof(st); got != 28 {
		t.Errorf("SERVICE_STATUS is %d bytes, want 28", got)
	}
	if got := unsafe.Offsetof(st.WaitHint); got != 24 {
		t.Errorf("dwWaitHint at %d, want 24", got)
	}
	ptr := unsafe.Sizeof(uintptr(0))
	var e serviceTableEntry
	if unsafe.Sizeof(e) != 2*ptr || unsafe.Offsetof(e.proc) != ptr {
		t.Errorf("SERVICE_TABLE_ENTRYW layout: size %d, proc at %d", unsafe.Sizeof(e), unsafe.Offsetof(e.proc))
	}
}

func TestStatusFor(t *testing.T) {
	if st := statusFor(stateRunning, nil); st.ControlsAccepted != acceptStop|acceptShutdown || st.WaitHint != 0 {
		t.Errorf("running: %+v", st)
	}
	if st := statusFor(stateStopPending, nil); st.ControlsAccepted != 0 || st.WaitHint == 0 {
		t.Errorf("stop pending: %+v", st)
	}
	if st := statusFor(stateStopped, nil); st.Win32ExitCode != 0 {
		t.Errorf("requested stop: %+v", st)
	}
	if st := statusFor(stateStopped, errors.New("x")); st.Win32ExitCode != errorServiceSpecificError || st.ServiceSpecificExitCode == 0 {
		t.Errorf("failure: %+v", st)
	}
}

// The control handler cancels the service's context on a stop, and refuses
// controls it does not know.
func TestHandleControl(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	current = &service{ctx: ctx, cancel: cancel, current: stateRunning}
	t.Cleanup(func() { current = nil })
	if r := handleControl(controlInterrogate, 0, 0, 0); r != noError || ctx.Err() != nil {
		t.Fatalf("interrogate: %d, %v", r, ctx.Err())
	}
	if r := handleControl(200, 0, 0, 0); r != errorCallNotImplemented || ctx.Err() != nil {
		t.Fatalf("unknown control: %d, %v", r, ctx.Err())
	}
	if r := handleControl(controlStop, 0, 0, 0); r != noError || ctx.Err() == nil {
		t.Fatalf("stop: %d, %v", r, ctx.Err())
	}
	if current.current != stateStopPending {
		t.Fatalf("state after stop = %d", current.current)
	}
}

func TestRunOutsideTheServiceManager(t *testing.T) {
	err := Run("sigilen-agentd-test", func(context.Context) error {
		t.Error("the service function ran")
		return nil
	})
	if !errors.Is(err, ErrNotService) {
		t.Fatalf("err = %v", err)
	}
}
