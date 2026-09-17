//go:build linux

package main

// These adapter tests never call runGuardedNativeWithControl, start a daemon,
// send an OS termination signal, invoke syscall.Exec, or use a live history.
// Signal values are injected into the private test watcher's bounded channel.

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cometbft/cometbft/libs/log"
)

func syncNativeArgumentFixture(t *testing.T) (launchOptions, []string) {
	t.Helper()
	options := launchOptions{Home: "/private/test/native", GuardDirectory: "/private/test/guard", RunID: strings.Repeat("11", 16), CECConfigHash: strings.Repeat("22", 32), GenesisSHA256: strings.Repeat("33", 32)}
	args := []string{"/ignored/argv0", "start", "--home", options.Home, "--guard-dir", options.GuardDirectory, "--run-id", options.RunID, "--cec-config-hash", options.CECConfigHash, "--genesis-sha256", options.GenesisSHA256}
	return options, args
}

func TestSyncNativeArgumentsCannotSelectAnotherActionOrContext(t *testing.T) {
	options, args := syncNativeArgumentFixture(t)
	if !validSyncNativeArguments(options, args) {
		t.Fatal("original exact start invocation refused")
	}
	for _, mutate := range []func([]string) []string{
		func(args []string) []string { args[1] = "provision"; return args },
		func(args []string) []string { args[1] = "bind"; return args },
		func(args []string) []string { args[3] = "/another/home"; return args },
		func(args []string) []string { args[5] = "/another/guard"; return args },
		func(args []string) []string { args[7] = strings.Repeat("44", 16); return args },
		func(args []string) []string { args[9] = strings.Repeat("44", 32); return args },
		func(args []string) []string { args[11] = strings.Repeat("44", 32); return args },
		func(args []string) []string { return append(args, "--reset") },
		func(args []string) []string { return append(args, "positional") },
		func(args []string) []string { args[0] = strings.Repeat("x", 8193); return args },
	} {
		copy := mutate(append([]string(nil), args...))
		if validSyncNativeArguments(options, copy) {
			t.Fatal("changed start action/context or unbounded argument accepted")
		}
	}
}

func TestSyncNativeCapturesCurrentInodeWithoutExecuting(t *testing.T) {
	options, args := syncNativeArgumentFixture(t)
	original := os.Args
	os.Args = append([]string(nil), args...)
	defer func() { os.Args = original }()
	image, err := captureSyncNativeImage(options)
	if err != nil {
		t.Fatal("current test image capture failed")
	}
	defer image.close()
	current, err := os.Stat("/proc/self/exe")
	if err != nil || !os.SameFile(image.identity, current) || !reflect.DeepEqual(image.arguments, args) {
		t.Fatal("captured image or invocation identity changed")
	}
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, image.file.Fd(), syscall.F_GETFD, 0)
	if errno != 0 || flags&syscall.FD_CLOEXEC == 0 {
		t.Fatal("captured inode descriptor would leak across exec")
	}
	os.Args[0] = "/different/argv0"
	if image.arguments[0] != args[0] {
		t.Fatal("captured invocation aliases mutable os.Args")
	}
	// Environment contents are deliberately not inspected, logged or hashed.
	// The actual exec remains forbidden in this component test.
}

type syncLogEntry struct {
	level, message string
	fields         []interface{}
}
type syncRecordingLogger struct {
	entries *[]syncLogEntry
	prefix  []interface{}
}

func (logger syncRecordingLogger) record(level, message string, fields []interface{}) {
	all := append(append([]interface{}(nil), logger.prefix...), fields...)
	*logger.entries = append(*logger.entries, syncLogEntry{level: level, message: message, fields: all})
}
func (logger syncRecordingLogger) Debug(message string, fields ...interface{}) {
	logger.record("debug", message, fields)
}
func (logger syncRecordingLogger) Info(message string, fields ...interface{}) {
	logger.record("info", message, fields)
}
func (logger syncRecordingLogger) Error(message string, fields ...interface{}) {
	logger.record("error", message, fields)
}
func (logger syncRecordingLogger) With(fields ...interface{}) log.Logger {
	return syncRecordingLogger{entries: logger.entries, prefix: append(append([]interface{}(nil), logger.prefix...), fields...)}
}

func TestSyncNativeCloseErrorRecorderPreservesLogCalls(t *testing.T) {
	var entries []syncLogEntry
	observation := &syncNativeCloseErrors{}
	logger := syncNativeLogger{inner: syncRecordingLogger{entries: &entries}, close: observation}
	logger.Error("before shutdown", "code", 1)
	if observation.failed.Load() {
		t.Fatal("pre-shutdown error contaminated close observation")
	}
	observation.armed.Store(true)
	logger.Info("closing", "code", 2)
	logger.With("module", "database").Error("close failed", "code", 3)
	if !observation.failed.Load() {
		t.Fatal("native child close error was lost")
	}
	want := []syncLogEntry{{"error", "before shutdown", []interface{}{"code", 1}}, {"info", "closing", []interface{}{"code", 2}}, {"error", "close failed", []interface{}{"module", "database", "code", 3}}}
	if !reflect.DeepEqual(entries, want) {
		t.Fatal("native log contents or levels changed")
	}
}

func TestSyncNativeAcceptedTraceContainsOnlyPublicFixedFields(t *testing.T) {
	var entries []syncLogEntry
	logger := syncRecordingLogger{entries: &entries}
	options, _ := syncNativeArgumentFixture(t)
	ticket := &syncRestartTicket{requestID: strings.Repeat("77", 16)}
	ticket.state.LastBlockHeight = 7
	recordSyncNativeAccepted(logger, options, ticket)
	want := []syncLogEntry{{"info", "CEC_NATIVE_SYNC_ACCEPTED", []interface{}{
		"run_id", options.RunID, "request_id", ticket.requestID, "native_height", "7",
	}}}
	if !reflect.DeepEqual(entries, want) {
		t.Fatal("accepted lifecycle trace leaked a body/path/error or lost public binding")
	}
}

func TestSyncNativeStopWatchdogSurvivesTicketCancellation(t *testing.T) {
	expired := make(chan struct{}, 1)
	var count atomic.Int32
	watchdog := &syncNativeWatchdog{expire: func() { count.Add(1); expired <- struct{}{} }}
	defer watchdog.close()
	watchdog.armRestart(time.Now().Add(2 * time.Second))
	stop := time.Now().Add(40 * time.Millisecond)
	watchdog.armStop(stop)
	watchdog.armStop(time.Now().Add(time.Hour))
	watchdog.clearRestart()
	watchdog.mu.Lock()
	retained := watchdog.stop
	watchdog.mu.Unlock()
	if !retained.Equal(stop) {
		t.Fatal("later stop or ticket cancellation extended termination deadline")
	}
	if !watchdog.deadline().Equal(stop) {
		t.Fatal("phase deadline differs from retained stop watchdog")
	}
	select {
	case <-expired:
	case <-time.After(time.Second):
		t.Fatal("stop watchdog was canceled with restart ticket")
	}
	if count.Load() != 1 {
		t.Fatal("watchdog expiry ran more than once")
	}
}

func TestSyncNativeClearedRestartWatchdogCannotFireLater(t *testing.T) {
	expired := make(chan struct{}, 1)
	watchdog := &syncNativeWatchdog{expire: func() { expired <- struct{}{} }}
	defer watchdog.close()
	watchdog.armRestart(time.Now().Add(2 * time.Second))
	watchdog.clearRestart()
	select {
	case <-expired:
		t.Fatal("cleared restart watchdog fired")
	case <-time.After(30 * time.Millisecond):
	}
	watchdog.armRestart(time.Now().Add(10 * time.Millisecond))
	select {
	case <-expired:
	case <-time.After(time.Second):
		t.Fatal("new restart watchdog did not fire")
	}
}

func TestSyncNativeSignalLatchDrainsPendingAndIgnoresRepeatStorm(t *testing.T) {
	watchdog := &syncNativeWatchdog{expire: func() { t.Error("unexpected synthetic watchdog expiry") }}
	defer watchdog.close()
	watch := &syncNativeSignals{watchdog: watchdog, signals: make(chan os.Signal, 2), stop: make(chan struct{})}
	watch.signals <- syscall.SIGTERM
	if !watch.pending() || !watch.latch.requested() {
		t.Fatal("pending termination was not latched")
	}
	select {
	case <-watch.stop:
	default:
		t.Fatal("termination event was not published")
	}
	watchdog.mu.Lock()
	first := watchdog.stop
	watchdog.mu.Unlock()
	for i := 0; i < 16; i++ {
		select {
		case watch.signals <- syscall.SIGINT:
		default:
		}
		if !watch.pending() {
			t.Fatal("repeated termination cleared latch")
		}
	}
	watchdog.mu.Lock()
	last := watchdog.stop
	watchdog.mu.Unlock()
	if !first.Equal(last) {
		t.Fatal("repeated termination extended the watchdog")
	}
}

func TestSyncNativeSignalWatcherObservesWithoutLifecyclePolling(t *testing.T) {
	watchdog := &syncNativeWatchdog{expire: func() { t.Error("unexpected synthetic watchdog expiry") }}
	watch := startSyncNativeSignals(watchdog)
	defer watchdog.close()
	defer watch.close()
	watch.signals <- syscall.SIGINT // channel injection only, no OS signal
	select {
	case <-watch.stop:
	case <-time.After(time.Second):
		t.Fatal("independent termination watcher did not latch")
	}
	if !watch.latch.requested() {
		t.Fatal("watcher did not publish monotonic latch")
	}
}

type syncCanceledAtExec struct{ *syncTestLifecycle }

func (steps syncCanceledAtExec) execSameImage() error {
	steps.called = append(steps.called, "exec-canceled")
	return errSyncExecCanceled
}

func TestSyncNativeFinalExecCheckpointHonorsTermination(t *testing.T) {
	now := time.Now()
	steps := syncCanceledAtExec{&syncTestLifecycle{}}
	result := finishSyncLifecycle(steps, &syncTerminationLatch{}, now.Add(time.Second), func() time.Time { return now })
	if !result.Terminated || result.Failure != "" || steps.called[len(steps.called)-1] != "exec-canceled" {
		t.Fatal("last exec checkpoint converted termination into failure or restart")
	}
}

func TestSyncNativeKnownPartialHistoryAndWrongImageRefuse(t *testing.T) {
	watchdog := &syncNativeWatchdog{expire: func() { t.Error("unexpected synthetic watchdog expiry") }}
	defer watchdog.close()
	watch := &syncNativeSignals{watchdog: watchdog, signals: make(chan os.Signal, 2), stop: make(chan struct{})}
	for _, g := range []*guard{{pending: &intent{}}, {halted: true}, {closed: true}} {
		steps := &syncNativeSteps{guard: g, signals: watch, errors: &syncNativeCloseErrors{}, deadline: time.Now().Add(time.Second)}
		if steps.closeGuard() == nil {
			t.Fatal("known unavailable private history was closed as complete")
		}
	}
	path := filepath.Join(t.TempDir(), "different-image")
	if os.WriteFile(path, []byte("synthetic, never executed"), 0600) != nil {
		t.Fatal("synthetic image fixture failed")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal("synthetic image metadata failed")
	}
	steps := &syncNativeSteps{image: &syncNativeImage{identity: info}, signals: watch, errors: &syncNativeCloseErrors{}, deadline: time.Now().Add(time.Second)}
	if steps.execSameImage() == nil {
		t.Fatal("different executable inode accepted")
	}
	watch.latch.observe()
	steps.image = nil // cancellation must precede even an image lookup
	if !errors.Is(steps.execSameImage(), errSyncExecCanceled) {
		t.Fatal("pending termination did not prevent exec")
	}
}
