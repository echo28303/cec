package main

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

type syncTestLifecycle struct {
	called []string
	after  func(string)
	fail   string
}

func (test *syncTestLifecycle) step(name string) error {
	test.called = append(test.called, name)
	if test.after != nil {
		test.after(name)
	}
	if test.fail == name {
		return errors.New("private synthetic failure text must not escape")
	}
	return nil
}
func (test *syncTestLifecycle) quiesceControl() error { return test.step("control-quiesce") }
func (test *syncTestLifecycle) stopNode() error       { return test.step("node-stop") }
func (test *syncTestLifecycle) waitNode() error       { return test.step("node-wait") }
func (test *syncTestLifecycle) stopProxyApp() error   { return test.step("proxy-stop") }
func (test *syncTestLifecycle) waitProxyApp() error   { return test.step("proxy-wait") }
func (test *syncTestLifecycle) waitControl() error    { return test.step("control-wait") }
func (test *syncTestLifecycle) closeGuard() error     { return test.step("guard-close") }
func (test *syncTestLifecycle) execSameImage() error  { return test.step("exec") }

func TestSyncLifecycleOrderAndExecReturnFailure(t *testing.T) {
	now := time.Unix(100, 0)
	test := &syncTestLifecycle{}
	result := finishSyncLifecycle(test, &syncTerminationLatch{}, now.Add(time.Second), func() time.Time { return now })
	want := []string{"control-quiesce", "node-stop", "node-wait", "proxy-stop", "proxy-wait", "control-wait", "guard-close", "exec"}
	if result.Failure != "SAME_IMAGE_EXEC_RETURNED" || result.Terminated || !reflect.DeepEqual(test.called, want) {
		t.Fatal("lifecycle order or returned-exec handling changed")
	}
}

func TestSyncTerminationOverridesEveryPendingRestartPhase(t *testing.T) {
	want := []string{"control-quiesce", "node-stop", "node-wait", "proxy-stop", "proxy-wait", "control-wait", "guard-close"}
	for _, observedAt := range append([]string{"before"}, want...) {
		t.Run(observedAt, func(t *testing.T) {
			latch := &syncTerminationLatch{}
			if observedAt == "before" {
				latch.observe()
			}
			test := &syncTestLifecycle{after: func(phase string) {
				if phase == observedAt {
					latch.observe()
				}
			}}
			now := time.Unix(100, 0)
			result := finishSyncLifecycle(test, latch, now.Add(time.Second), func() time.Time { return now })
			if !result.Terminated || result.Failure != "" || !reflect.DeepEqual(test.called, want) {
				t.Fatal("observed termination restarted or skipped ordered cleanup")
			}
		})
	}
}

func TestSyncLifecycleFailureAndDeadlineNeverExec(t *testing.T) {
	for _, phase := range []string{"control-quiesce", "node-stop", "node-wait", "proxy-stop", "proxy-wait", "control-wait", "guard-close"} {
		now := time.Unix(100, 0)
		test := &syncTestLifecycle{fail: phase}
		result := finishSyncLifecycle(test, &syncTerminationLatch{}, now.Add(time.Second), func() time.Time { return now })
		if result.Failure == "" || result.Terminated || test.called[len(test.called)-1] != phase {
			t.Fatal("failed lifecycle phase continued toward exec")
		}
	}
	now := time.Unix(100, 0)
	deadline := now.Add(time.Second)
	test := &syncTestLifecycle{after: func(string) { now = deadline }}
	result := finishSyncLifecycle(test, &syncTerminationLatch{}, deadline, func() time.Time { return now })
	if result.Failure != "LIFECYCLE_DEADLINE" || !reflect.DeepEqual(test.called, []string{"control-quiesce"}) {
		t.Fatal("expired lifecycle continued")
	}
}
