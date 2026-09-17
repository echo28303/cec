package main

import (
	"errors"
	"sync/atomic"
	"time"
)

var errSyncExecCanceled = errors.New("native sync exec canceled by termination")

// A signal watcher must latch SIGINT/SIGTERM while lifecycle shutdown is in
// progress, not merely select between a signal and ticket once. This latch is
// monotonic. Its guarantee covers termination already observed at lifecycle
// checkpoints; it does not claim to eliminate the OS signal/exec boundary.
type syncTerminationLatch struct{ observed atomic.Bool }

func (latch *syncTerminationLatch) observe()        { latch.observed.Store(true) }
func (latch *syncTerminationLatch) requested() bool { return latch.observed.Load() }

// The native adapter implements these with the already-owned node,
// ProxyApp, control server and guard. No callback or executable is supplied by
// a control request.
type syncLifecycleSteps interface {
	quiesceControl() error
	stopNode() error
	waitNode() error
	stopProxyApp() error
	waitProxyApp() error
	waitControl() error
	closeGuard() error
	execSameImage() error
}

type syncLifecycleResult struct {
	// Empty Failure + Terminated means ordinary shutdown completed and exec
	// was suppressed. A successful exec does not return. Every other return
	// is a fatal launcher result, never permission to resume the stopped node.
	Failure    string
	Terminated bool
}

// Run only after a private ticket was claimed against fresh native state, with
// no consensus-state/control mutex held. A separate process-exit watchdog must
// cover ticket claim and this entire function until ticket.expires. These time
// checks prevent a late exec; they cannot cancel a blocked upstream Stop/Wait.
func finishSyncLifecycle(steps syncLifecycleSteps, latch *syncTerminationLatch, deadline time.Time, now func() time.Time) syncLifecycleResult {
	canceled := latch.requested()
	phases := []struct {
		name string
		run  func() error
	}{
		{"CONTROL_QUIESCE", steps.quiesceControl},
		{"NODE_STOP", steps.stopNode},
		{"NODE_WAIT", steps.waitNode},
		{"PROXY_APP_STOP", steps.stopProxyApp},
		{"PROXY_APP_WAIT", steps.waitProxyApp},
		{"CONTROL_WAIT", steps.waitControl},
		{"GUARD_CLOSE", steps.closeGuard},
	}
	for _, phase := range phases {
		canceled = canceled || latch.requested()
		if !now().Before(deadline) {
			return syncLifecycleResult{Failure: "LIFECYCLE_DEADLINE"}
		}
		if phase.run() != nil {
			return syncLifecycleResult{Failure: phase.name + "_FAILED"}
		}
	}
	// This is the final check immediately before the same-image exec. A
	// latched signal never gets cleared, converted into restart, or ignored
	// because shutdown started before the signal arrived.
	if canceled || latch.requested() {
		return syncLifecycleResult{Terminated: true}
	}
	if !now().Before(deadline) {
		return syncLifecycleResult{Failure: "LIFECYCLE_DEADLINE"}
	}
	if errors.Is(steps.execSameImage(), errSyncExecCanceled) {
		return syncLifecycleResult{Terminated: true}
	}
	// exec returning nil is also failure: successful syscall.Exec does not
	// return. Do not expose underlying native/system errors or request bytes.
	return syncLifecycleResult{Failure: "SAME_IMAGE_EXEC_RETURNED"}
}
