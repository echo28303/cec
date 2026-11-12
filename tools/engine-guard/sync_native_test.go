//go:build linux

package main

// These adapter tests never call runGuardedNativeWithControl, start a daemon,
// send an OS termination signal, invoke syscall.Exec, or use a live history.
// Signal values are injected into the private test watcher's bounded channel.

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cometbft/cometbft/consensus"
	"github.com/cometbft/cometbft/libs/log"
	"github.com/cometbft/cometbft/libs/service"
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

func syncClosedTCP(operation string) error {
	return &net.OpError{Op: operation, Net: "tcp", Addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}, Err: net.ErrClosed}
}

// These are the exact upstream Error sites observed in failed native run01.
// Typed network closure covers both read and write callbacks; a lookalike
// string, another module/site or a real storage failure is not an exception.
func TestSyncNativeExpectedShutdownEventsPreserveOriginalLogs(t *testing.T) {
	cases := []struct {
		name, module, message string
		fields                []interface{}
	}{
		{"pool", "blocksync", "Error stopping pool", []interface{}{"err", service.ErrAlreadyStopped}},
		{"peer-stop", "p2p", "error while stopping peer", []interface{}{"error", service.ErrAlreadyStopped}},
		{"rpc-listener", "", "Error serving server", []interface{}{"err", syncClosedTCP("accept")}},
		{"peer-read", "p2p", "Stopping peer for error", []interface{}{"peer", "opaque-test-peer", "err", syncClosedTCP("read")}},
		{"peer-write", "p2p", "Stopping peer for error", []interface{}{"peer", "opaque-test-peer", "err", syncClosedTCP("write")}},
		{"peer-eof", "p2p", "Stopping peer for error", []interface{}{"peer", "opaque-test-peer", "err", io.EOF}},
		{"transport", "p2p", "Stopped accept routine, as transport is closed", []interface{}{"numPeers", 0}},
		{"switch", "p2p", "Won't start a peer - switch is not running", []interface{}{"peer", "opaque-test-peer"}},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			for _, started := range []bool{false, true} {
				var entries []syncLogEntry
				observation := &syncNativeCloseErrors{}
				observation.armed.Store(true)
				observation.nodeStopping.Store(started)
				var logger log.Logger = syncNativeLogger{inner: syncRecordingLogger{entries: &entries}, close: observation}
				wantFields := append([]interface{}(nil), item.fields...)
				if item.module != "" {
					logger = logger.With("module", item.module)
					wantFields = append([]interface{}{"module", item.module}, wantFields...)
				}
				logger.Error(item.message, item.fields...)
				if observation.failed.Load() == started {
					t.Fatal("shutdown event was exempted before Node.Stop or refused after it")
				}
				if !reflect.DeepEqual(entries, []syncLogEntry{{"error", item.message, wantFields}}) {
					t.Fatal("expected shutdown log was modified or suppressed")
				}
			}
		})
	}
}

func TestSyncNativeShutdownLookalikesAndCloseFailuresRemainFatal(t *testing.T) {
	cases := []struct {
		name, module, message string
		fields                []interface{}
	}{
		{"error-string", "blocksync", "Error stopping pool", []interface{}{"err", "already stopped"}},
		{"error-lookalike", "blocksync", "Error stopping pool", []interface{}{"err", errors.New("already stopped")}},
		{"not-started", "blocksync", "Error stopping pool", []interface{}{"err", service.ErrNotStarted}},
		{"nil-error", "blocksync", "Error stopping pool", []interface{}{"err", nil}},
		{"wrong-module", "consensus", "Error stopping pool", []interface{}{"err", service.ErrAlreadyStopped}},
		{"wrong-message", "blocksync", "Error stopping another pool", []interface{}{"err", service.ErrAlreadyStopped}},
		{"wrong-key", "blocksync", "Error stopping pool", []interface{}{"error", service.ErrAlreadyStopped}},
		{"duplicate-error", "blocksync", "Error stopping pool", []interface{}{"err", service.ErrAlreadyStopped, "err", service.ErrAlreadyStopped}},
		{"extra-field", "blocksync", "Error stopping pool", []interface{}{"err", service.ErrAlreadyStopped, "extra", true}},
		{"truncated-field", "blocksync", "Error stopping pool", []interface{}{"err"}},
		{"wrong-rpc-module", "rpc", "Error serving server", []interface{}{"err", syncClosedTCP("accept")}},
		{"rpc-listener-lookalike", "", "Error serving server", []interface{}{"err", &net.OpError{Op: "accept", Net: "tcp", Addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}, Err: errors.New("use of closed network connection")}}},
		{"rpc-direct-sentinel", "", "Error serving server", []interface{}{"err", net.ErrClosed}},
		{"rpc-typed-nil-error", "", "Error serving server", []interface{}{"err", (*net.OpError)(nil)}},
		{"rpc-wrong-operation", "", "Error serving server", []interface{}{"err", syncClosedTCP("read")}},
		{"peer-eof-lookalike", "p2p", "Stopping peer for error", []interface{}{"peer", "opaque-test-peer", "err", errors.New("EOF")}},
		{"peer-unexpected-eof", "p2p", "Stopping peer for error", []interface{}{"peer", "opaque-test-peer", "err", io.ErrUnexpectedEOF}},
		{"peer-not-started", "p2p", "error while stopping peer", []interface{}{"error", service.ErrNotStarted}},
		{"peer-count-type", "p2p", "Stopped accept routine, as transport is closed", []interface{}{"numPeers", "0"}},
		{"peer-count-negative", "p2p", "Stopped accept routine, as transport is closed", []interface{}{"numPeers", -1}},
		{"transport-unexpected-error", "p2p", "Stopped accept routine, as transport is closed", []interface{}{"numPeers", 0, "err", net.ErrClosed}},
		{"switch-extra-error", "p2p", "Won't start a peer - switch is not running", []interface{}{"peer", "opaque-test-peer", "err", service.ErrAlreadyStopped}},
		{"unknown", "", "unknown shutdown error", []interface{}{"err", service.ErrAlreadyStopped}},
	}
	for _, message := range []string{
		"Error closing eventBus", "Error closing indexerService", "Error closing switch", "Error closing transport",
		"Error closing listener", "Error closing private validator", "Prometheus HTTP server Shutdown", "Pprof HTTP server Shutdown",
		"problem closing blockstore", "problem closing statestore", "problem closing evidencestore",
		"error while stopped reactor", "client error during proxyAppConn.CommitSync",
	} {
		cases = append(cases, struct {
			name, module, message string
			fields                []interface{}
		}{"native-close-" + message, "", message, []interface{}{"err", service.ErrAlreadyStopped}})
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			var entries []syncLogEntry
			observation := &syncNativeCloseErrors{}
			observation.armed.Store(true)
			observation.nodeStopping.Store(true)
			var logger log.Logger = syncNativeLogger{inner: syncRecordingLogger{entries: &entries}, close: observation}
			if item.module != "" {
				logger = logger.With("module", item.module)
			}
			logger.Error(item.message, item.fields...)
			if !observation.failed.Load() || len(entries) != 1 || entries[0].level != "error" || entries[0].message != item.message {
				t.Fatal("unexpected native error lost fatal status or original log")
			}
		})
	}
}

func TestSyncNativeShutdownContextAndNetworkIdentityAreExact(t *testing.T) {
	for _, prefix := range [][]interface{}{
		{"module", "p2p", "module", "p2p"}, {"module", 1}, {"module"},
		{1, "p2p"}, {"module", "p2p", "err", io.EOF}, {"module", "p2p", "peer", "opaque-test-peer"},
	} {
		var entries []syncLogEntry
		observation := &syncNativeCloseErrors{}
		observation.armed.Store(true)
		observation.nodeStopping.Store(true)
		logger := syncNativeLogger{inner: syncRecordingLogger{entries: &entries}, close: observation}
		logger.With(prefix...).Error("Stopping peer for error", "peer", "opaque-test-peer", "err", io.EOF)
		if !observation.failed.Load() || len(entries) != 1 {
			t.Fatal("ambiguous logger context became a shutdown exception")
		}
	}
	for _, mutate := range []func(*net.OpError){
		func(e *net.OpError) { e.Op = "dial" },
		func(e *net.OpError) { e.Net = "udp" },
		func(e *net.OpError) { e.Addr = nil },
		func(e *net.OpError) { e.Addr = (*net.TCPAddr)(nil) },
		func(e *net.OpError) { e.Addr = &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 12345} },
		func(e *net.OpError) { e.Addr = &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0} },
		func(e *net.OpError) { e.Source = &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 12345} },
		func(e *net.OpError) { e.Source = (*net.TCPAddr)(nil) },
	} {
		err := syncClosedTCP("accept").(*net.OpError)
		mutate(err)
		if expectedNativeClosedTCP(err, "accept") {
			t.Fatal("another operation/network/address became a listener-close exception")
		}
	}
}

func TestSyncNativeLateExpectedClosureDoesNotClearFatalState(t *testing.T) {
	var entries []syncLogEntry
	observation := &syncNativeCloseErrors{}
	observation.armed.Store(true)
	observation.nodeStopping.Store(true)
	logger := syncNativeLogger{inner: syncRecordingLogger{entries: &entries}, close: observation}
	// A late RPC Serve completion is still expected after Node.Stop returned.
	logger.Error("Error serving server", "err", syncClosedTCP("accept"))
	if observation.failed.Load() {
		t.Fatal("late native listener closure poisoned a later close phase")
	}
	logger.Error("problem closing statestore", "err", errors.New("test close error"))
	logger.Error("Error serving server", "err", syncClosedTCP("accept"))
	if !observation.failed.Load() || len(entries) != 3 {
		t.Fatal("later benign shutdown event erased a real close failure")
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

// No native daemon or consensus service starts: real BaseService.Stop on an
// unstarted State emits the exact upstream diagnostic, then the reactor reports
// its typed error. Ownership and WaitSync are bound independently of the log.
func unstartedConsensusStopFixture(waitSync bool) (*syncNativeCloseErrors, log.Logger, *consensus.State, *[]syncLogEntry) {
	entries := []syncLogEntry{}
	observation := &syncNativeCloseErrors{}
	observation.armed.Store(true)
	observation.nodeStopping.Store(true)
	root := syncNativeLogger{inner: syncRecordingLogger{entries: &entries}, close: observation}
	logger := root.With("module", "consensus")
	state := &consensus.State{}
	state.BaseService = *service.NewBaseService(logger, "State", state)
	observation.consensusState = state
	observation.consensusReactor = consensus.NewReactor(state, waitSync)
	return observation, logger, state, &entries
}
func TestSyncNativeUnstartedConsensusStopMatchesOwnedPair(t *testing.T) {
	observation, logger, state, entries := unstartedConsensusStopFixture(true)
	err := state.Stop()
	if err != service.ErrNotStarted {
		t.Fatal("pinned unstarted State stop changed")
	}
	logger.Error("Error stopping consensus state", "err", err)
	if observation.failed.Load() || observation.unstartedDiagnostic.Load() || len(*entries) != 2 {
		t.Fatal("owned wait-sync State stop pair was not accounted exactly")
	}
	if (*entries)[0].message != "Not stopping State service -- has not been started yet" || (*entries)[1].message != "Error stopping consensus state" || (*entries)[0].level != "error" || (*entries)[1].level != "error" {
		t.Fatal("native diagnostics were suppressed or rewritten")
	}
	logger.Error("Error stopping consensus state", "err", err)
	if !observation.failed.Load() {
		t.Fatal("a matched pair exempted a later unmatched failure")
	}
}
func TestSyncNativeUnstartedConsensusStopRefusalsRemainFatal(t *testing.T) {
	for _, which := range []string{"not-waiting", "unpaired", "different-state", "string-impl", "typed-lookalike", "extra-field", "wrong-module", "before-stop"} {
		t.Run(which, func(t *testing.T) {
			observation, logger, state, _ := unstartedConsensusStopFixture(which != "not-waiting")
			switch which {
			case "unpaired":
				logger.Error("Error stopping consensus state", "err", service.ErrNotStarted)
			case "different-state":
				logger.Error("Not stopping State service -- has not been started yet", "impl", &consensus.State{})
			case "string-impl":
				logger.Error("Not stopping State service -- has not been started yet", "impl", "ConsensusState")
			case "extra-field":
				logger.Error("Not stopping State service -- has not been started yet", "impl", state, "extra", true)
			case "wrong-module":
				logger.With("module", "other").Error("Not stopping State service -- has not been started yet", "impl", state)
			case "before-stop":
				observation.nodeStopping.Store(false)
				state.Stop()
			case "typed-lookalike":
				state.Stop()
				logger.Error("Error stopping consensus state", "err", errors.New("not started"))
			default:
				err := state.Stop()
				logger.Error("Error stopping consensus state", "err", err)
			}
			if !observation.failed.Load() {
				t.Fatal("unproven consensus stop error was ignored")
			}
		})
	}
}
