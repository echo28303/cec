//go:build linux

package main

// Actual native adapter. The start case returns this function directly.
// It owns one provider/node/guard lifetime; a fatal return must end the process,
// never resume that object or close its guard while native work may still run.

import (
	"errors"
	"flag"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	cfg "github.com/cometbft/cometbft/config"
	"github.com/cometbft/cometbft/consensus"
	cmtflags "github.com/cometbft/cometbft/libs/cli/flags"
	"github.com/cometbft/cometbft/libs/log"
	"github.com/cometbft/cometbft/libs/service"
	"github.com/cometbft/cometbft/node"
)

// Node.OnStop reports several child/database failures only through Logger.
// Observe those unchanged Error calls while shutdown is armed. A small set of
// exact native transport/already-stopped events is expected after Node.Stop is
// initiated. Every other Error remains fatal, including all store/child-close
// failures. The logger's original calls, contents and levels are unchanged.
type syncNativeCloseErrors struct {
	armed        atomic.Bool
	nodeStopping atomic.Bool
	failed       atomic.Bool
	// Bound once from the owned node before native.Start; never from a request
	// or a log field. The native State can remain unstarted during block sync.
	consensusState      *consensus.State
	consensusReactor    *consensus.Reactor
	unstartedDiagnostic atomic.Bool
}

type syncNativeLogger struct {
	inner          log.Logger
	close          *syncNativeCloseErrors
	module         string
	moduleSet      bool
	invalidContext bool
}

// Keep the close-error observer outside the configured output filter: even a
// suppressed native Error must still fail shutdown when it is unexpected.
func newSyncNativeLogger(level string, output io.Writer, closeErrors *syncNativeCloseErrors) (syncNativeLogger, error) {
	inner := log.NewTMJSONLogger(log.NewSyncWriter(output))
	filtered, err := cmtflags.ParseLogLevel(level, inner, cfg.DefaultLogLevel)
	if err != nil {
		// The upstream parser error includes configuration text. Expose only a
		// fixed class, before the provider can establish native signing state.
		return syncNativeLogger{}, errors.New("native sync startup log level refused")
	}
	return syncNativeLogger{inner: filtered, close: closeErrors}, nil
}

func (logger syncNativeLogger) Debug(message string, fields ...interface{}) {
	logger.inner.Debug(message, fields...)
}
func (logger syncNativeLogger) Info(message string, fields ...interface{}) {
	logger.inner.Info(message, fields...)
}
func (logger syncNativeLogger) Error(message string, fields ...interface{}) {
	if logger.close.armed.Load() && !logger.expectedShutdown(message, fields) {
		logger.close.failed.Store(true)
	}
	logger.inner.Error(message, fields...)
}
func (logger syncNativeLogger) With(fields ...interface{}) log.Logger {
	logger.inner = logger.inner.With(fields...)
	if len(fields)%2 != 0 {
		logger.invalidContext = true
	}
	for index := 0; index+1 < len(fields); index += 2 {
		key, ok := fields[index].(string)
		if !ok {
			logger.invalidContext = true
			continue
		}
		if key == "module" {
			module, ok := fields[index+1].(string)
			if !ok || logger.moduleSet {
				logger.invalidContext = true
			}
			logger.module, logger.moduleSet = module, true
		} else {
			// The reviewed exceptions use the root logger or its single
			// module prefix, never additional/shadowing contextual fields.
			logger.invalidContext = true
		}
	}
	return logger
}

// Match the pinned upstream call sites and native typed sentinels, never error
// text. The nodeStopping latch intentionally remains set after Stop returns:
// RPC Serve and peer goroutines can report normal closure in a later phase.
func (logger syncNativeLogger) expectedShutdown(message string, fields []interface{}) bool {
	if !logger.close.nodeStopping.Load() || logger.invalidContext {
		return false
	}
	shape := func(keys ...string) bool {
		if len(fields) != 2*len(keys) {
			return false
		}
		for index, key := range keys {
			if actual, ok := fields[2*index].(string); !ok || actual != key {
				return false
			}
		}
		return true
	}
	errorAt := func(index int) error {
		value, _ := fields[index].(error)
		return value
	}
	switch {
	case logger.module == "consensus" && message == "Not stopping State service -- has not been started yet" && shape("impl"):
		state, ok := fields[1].(*consensus.State)
		if ok && state != nil && state == logger.close.consensusState && logger.close.unstartedConsensus() {
			return logger.close.unstartedDiagnostic.CompareAndSwap(false, true)
		}
		return false
	case logger.module == "consensus" && message == "Error stopping consensus state" && shape("err"):
		return errorAt(1) == service.ErrNotStarted && logger.close.unstartedConsensus() && logger.close.unstartedDiagnostic.CompareAndSwap(true, false)
	case logger.module == "blocksync" && message == "Error stopping pool" && shape("err"):
		return errorAt(1) == service.ErrAlreadyStopped
	case logger.module == "p2p" && message == "error while stopping peer" && shape("error"):
		return errorAt(1) == service.ErrAlreadyStopped
	case !logger.moduleSet && message == "Error serving server" && shape("err"):
		return expectedNativeClosedTCP(errorAt(1), "accept")
	case logger.module == "p2p" && message == "Stopping peer for error" && shape("peer", "err"):
		err := errorAt(3)
		return err == io.EOF || expectedNativeClosedTCP(err, "read") || expectedNativeClosedTCP(err, "write")
	case logger.module == "p2p" && message == "Stopped accept routine, as transport is closed" && shape("numPeers"):
		count, ok := fields[1].(int)
		return ok && count >= 0
	case logger.module == "p2p" && message == "Won't start a peer - switch is not running" && shape("peer"):
		return true
	default:
		return false
	}
}

// The pinned Reactor starts State only after WaitSync becomes false. Require
// both that real owned lifecycle fact and the still-unstarted State, then match
// the exact BaseService diagnostic with its immediately following typed error.
// A failed/previously-started consensus state or an unmatched log stays fatal.
func (observation *syncNativeCloseErrors) unstartedConsensus() bool {
	return observation.consensusState != nil && observation.consensusReactor != nil &&
		observation.consensusReactor.WaitSync() && !observation.consensusState.IsRunning()
}
func bindSyncConsensusOwner(native *node.Node, observation *syncNativeCloseErrors) error {
	environment, err := native.ConfigureRPC()
	if err != nil || environment == nil {
		return errors.New("native sync consensus owner unavailable")
	}
	state, ok := environment.ConsensusState.(*consensus.State)
	if !ok || state == nil || native.ConsensusReactor() == nil {
		return errors.New("native sync consensus owner unavailable")
	}
	observation.consensusState, observation.consensusReactor = state, native.ConsensusReactor()
	return nil
}

func expectedNativeClosedTCP(err error, operation string) bool {
	op, ok := err.(*net.OpError)
	if !ok || op == nil || op.Op != operation || op.Net != "tcp" || !errors.Is(op.Err, net.ErrClosed) {
		return false
	}
	loopback := func(address net.Addr) bool {
		tcp, ok := address.(*net.TCPAddr)
		return ok && tcp != nil && tcp.IP.IsLoopback() && tcp.Port > 0 && tcp.Port <= 65535
	}
	return loopback(op.Addr) && (op.Source == nil || loopback(op.Source))
}

// The stop deadline is independent of the restart deadline. Clearing a stale
// ticket cannot cancel a concurrently observed termination watchdog.
type syncNativeWatchdog struct {
	mu      sync.Mutex
	stop    time.Time
	restart time.Time
	timer   *time.Timer
	epoch   uint64
	closed  bool
	expire  func()
}

func (watchdog *syncNativeWatchdog) deadlineLocked() time.Time {
	deadline := watchdog.stop
	if deadline.IsZero() || (!watchdog.restart.IsZero() && watchdog.restart.Before(deadline)) {
		deadline = watchdog.restart
	}
	return deadline
}

func (watchdog *syncNativeWatchdog) deadline() time.Time {
	watchdog.mu.Lock()
	defer watchdog.mu.Unlock()
	return watchdog.deadlineLocked()
}

func (watchdog *syncNativeWatchdog) rescheduleLocked() {
	watchdog.epoch++
	epoch := watchdog.epoch
	if watchdog.timer != nil {
		watchdog.timer.Stop()
	}
	deadline := watchdog.deadlineLocked()
	if watchdog.closed || deadline.IsZero() {
		return
	}
	watchdog.timer = time.AfterFunc(time.Until(deadline), func() {
		watchdog.mu.Lock()
		if watchdog.closed || watchdog.epoch != epoch {
			watchdog.mu.Unlock()
			return
		}
		watchdog.closed = true
		watchdog.mu.Unlock()
		// Production expiry is os.Exit only: no potentially blocking log,
		// deferred guard close, history repair, or second process launch.
		watchdog.expire()
	})
}

func (watchdog *syncNativeWatchdog) armStop(deadline time.Time) {
	watchdog.mu.Lock()
	defer watchdog.mu.Unlock()
	if !watchdog.closed && (watchdog.stop.IsZero() || deadline.Before(watchdog.stop)) {
		watchdog.stop = deadline
		watchdog.rescheduleLocked()
	}
}
func (watchdog *syncNativeWatchdog) armRestart(deadline time.Time) {
	watchdog.mu.Lock()
	defer watchdog.mu.Unlock()
	if !watchdog.closed {
		watchdog.restart = deadline
		watchdog.rescheduleLocked()
	}
}
func (watchdog *syncNativeWatchdog) clearRestart() {
	watchdog.mu.Lock()
	defer watchdog.mu.Unlock()
	watchdog.restart = time.Time{}
	watchdog.rescheduleLocked()
}
func (watchdog *syncNativeWatchdog) close() {
	watchdog.mu.Lock()
	defer watchdog.mu.Unlock()
	watchdog.closed = true
	watchdog.rescheduleLocked()
}

type syncNativeSignals struct {
	latch    syncTerminationLatch
	watchdog *syncNativeWatchdog
	signals  chan os.Signal
	stop     chan struct{}
	done     chan struct{}
	finished chan struct{}
	once     sync.Once
}

func startSyncNativeSignals(watchdog *syncNativeWatchdog) *syncNativeSignals {
	watch := &syncNativeSignals{watchdog: watchdog, signals: make(chan os.Signal, 2), stop: make(chan struct{}), done: make(chan struct{}), finished: make(chan struct{})}
	signal.Notify(watch.signals, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		defer close(watch.finished)
		for {
			select {
			case incoming := <-watch.signals:
				watch.observe(incoming)
				if watch.latch.requested() {
					// One observed termination is sufficient. Repeated signals
					// cannot interrupt cleanup or spin this watcher indefinitely.
					<-watch.done
					return
				}
			case <-watch.done:
				return
			}
		}
	}()
	return watch
}

func (watch *syncNativeSignals) observe(incoming os.Signal) {
	if incoming != syscall.SIGINT && incoming != syscall.SIGTERM {
		return
	}
	watch.latch.observe()
	watch.watchdog.armStop(time.Now().Add(syncLifecycleTimeout))
	watch.once.Do(func() { close(watch.stop) })
}

// Drain pending Go signal notifications at each lifecycle checkpoint in
// addition to the independent watcher. Already observed/pending termination
// suppresses exec. This makes no impossible zero-race OS signal/exec claim.
func (watch *syncNativeSignals) pending() bool {
	if watch.latch.requested() {
		return true
	}
	for remaining := cap(watch.signals); remaining > 0; remaining-- {
		select {
		case incoming := <-watch.signals:
			watch.observe(incoming)
			if watch.latch.requested() {
				return true
			}
		default:
			return watch.latch.requested()
		}
	}
	return watch.latch.requested()
}
func (watch *syncNativeSignals) close() {
	signal.Stop(watch.signals)
	close(watch.done)
	<-watch.finished
}

type syncNativeImage struct {
	file        *os.File
	identity    os.FileInfo
	arguments   []string
	environment []string // private memory only: never logged, hashed or exported
}

func validSyncNativeArguments(expected launchOptions, args []string) bool {
	if len(args) < 2 || len(args) > 32 || args[1] != "start" {
		return false
	}
	total := 0
	for _, arg := range args {
		if len(arg) > 8192 {
			return false
		}
		total += len(arg)
	}
	if total > 65536 {
		return false
	}
	var parsed launchOptions
	flags := flag.NewFlagSet("start", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&parsed.Home, "home", "", "")
	flags.StringVar(&parsed.GuardDirectory, "guard-dir", "", "")
	flags.StringVar(&parsed.RunID, "run-id", "", "")
	flags.StringVar(&parsed.CECConfigHash, "cec-config-hash", "", "")
	flags.StringVar(&parsed.GenesisSHA256, "genesis-sha256", "", "")
	flags.StringVar(&parsed.SuccessorHome, "successor-home", "", "")
	flags.StringVar(&parsed.SuccessorGuardDirectory, "successor-guard-dir", "", "")
	flags.StringVar(&parsed.Floor, "floor", "", "")
	flags.StringVar(&parsed.A7AuthorizationSHA256, "a7-authorization-sha256", "", "")
	flags.StringVar(&parsed.A7SourceCommit, "a7-source-commit", "", "")
	flags.StringVar(&parsed.A8AuthorizationSHA256, "a8-authorization-sha256", "", "")
	flags.StringVar(&parsed.A8SourceCommit, "a8-source-commit", "", "")
	return flags.Parse(args[2:]) == nil && flags.NArg() == 0 && parsed == expected
}

func captureSyncNativeImage(options launchOptions) (*syncNativeImage, error) {
	if !validSyncNativeArguments(options, os.Args) {
		return nil, errors.New("native sync original invocation refused")
	}
	// /proc/self/exe is the kernel's currently executing inode. The path in
	// argv[0] is never used to choose or reopen an executable at restart.
	file, err := os.Open("/proc/self/exe")
	if err != nil {
		return nil, errors.New("native sync executing image unavailable")
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, errors.New("native sync executing image stat failed")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm()&0100 == 0 || info.Mode().Perm()&0022 != 0 || stat.Uid != uint32(os.Geteuid()) {
		file.Close()
		return nil, errors.New("native sync executing image identity refused")
	}
	return &syncNativeImage{file: file, identity: info, arguments: append([]string(nil), os.Args...), environment: os.Environ()}, nil
}

func (image *syncNativeImage) close() {
	_ = image.file.Close()
	clear(image.environment)
}

type syncNativeSteps struct {
	node     *node.Node
	guard    *guard
	server   *nativeSyncServer
	image    *syncNativeImage
	signals  *syncNativeSignals
	errors   *syncNativeCloseErrors
	deadline time.Time
}

func (steps *syncNativeSteps) phase(action func() error) error {
	steps.signals.pending()
	if !time.Now().Before(steps.deadline) || steps.errors.failed.Load() {
		return errors.New("native sync close phase refused")
	}
	err := action()
	steps.signals.pending()
	if err != nil || steps.errors.failed.Load() {
		return errors.New("native sync close phase failed")
	}
	return nil
}
func (steps *syncNativeSteps) quiesceControl() error {
	steps.errors.armed.Store(true)
	return steps.phase(func() error {
		if steps.server == nil {
			return nil
		}
		return steps.server.Quiesce()
	})
}
func (steps *syncNativeSteps) stopNode() error {
	return steps.phase(func() error {
		if steps.node.IsRunning() {
			steps.errors.nodeStopping.Store(true)
			err := steps.node.Stop()
			if steps.errors.unstartedDiagnostic.Load() {
				return errors.New("native sync unpaired consensus stop diagnostic")
			}
			return err
		}
		return nil
	})
}
func (steps *syncNativeSteps) waitNode() error {
	return steps.phase(func() error { steps.node.Wait(); return nil })
}
func (steps *syncNativeSteps) stopProxyApp() error {
	return steps.phase(func() error {
		proxy := steps.node.ProxyApp()
		if proxy == nil {
			return errors.New("native sync proxy unavailable")
		}
		if proxy.IsRunning() {
			return proxy.Stop()
		}
		return nil
	})
}
func (steps *syncNativeSteps) waitProxyApp() error {
	return steps.phase(func() error {
		proxy := steps.node.ProxyApp()
		if proxy == nil {
			return errors.New("native sync proxy unavailable")
		}
		// AppConns exposes service.Service.Quit, not BaseService.Wait.
		// Native Stop closes this channel only after OnStop has returned;
		// waiting on it is exactly the upstream BaseService.Wait behavior.
		<-proxy.Quit()
		return nil
	})
}
func (steps *syncNativeSteps) waitControl() error {
	return steps.phase(func() error {
		if steps.server != nil {
			steps.server.Wait()
		}
		return nil
	})
}
func (steps *syncNativeSteps) closeGuard() error {
	return steps.phase(func() error {
		// Native and control workers have terminated. A known incomplete
		// intent/halt cannot be hidden by Close's normal idempotence.
		steps.guard.mu.Lock()
		bad := steps.guard.closed || steps.guard.halted || steps.guard.pending != nil
		steps.guard.mu.Unlock()
		if bad {
			return errors.New("native sync retained history not complete")
		}
		return steps.guard.Close()
	})
}
func (steps *syncNativeSteps) execSameImage() error {
	if steps.signals.pending() {
		return errSyncExecCanceled
	}
	current, err := os.Stat("/proc/self/exe")
	if err != nil || !os.SameFile(steps.image.identity, current) || steps.errors.failed.Load() || !time.Now().Before(steps.deadline) {
		return errors.New("native sync same image exec refused")
	}
	// Last checkpoint immediately before exec: no path lookup, logging or
	// mutable invocation parsing comes between this test and the syscall.
	if steps.signals.pending() {
		return errSyncExecCanceled
	}
	return syscall.Exec("/proc/self/exe", steps.image.arguments, steps.image.environment)
}

// Operational trace after the private native ticket was actually claimed.
// It contains only fixed labels and public request/context identities, never
// a payment, header body, signing bytes, key, guard record or arbitrary error.
// The independent lifecycle watchdog is already armed if log output blocks.
func recordSyncNativeAccepted(logger log.Logger, options launchOptions, ticket *syncRestartTicket) {
	logger.Info("CEC_NATIVE_SYNC_ACCEPTED", "run_id", options.RunID, "request_id", ticket.requestID,
		"native_height", strconv.FormatInt(ticket.state.LastBlockHeight, 10))
}

// Main wiring is one direct return from the start case. There is no
// alternate provider, same-key provisioning, reset, block/state import or live
// consensus toggle. The captured ticket state is never a restart state: fresh
// strict native startup always reads the complete current private histories.
func runGuardedNativeWithControl(options launchOptions) (result error) {
	watchdog := &syncNativeWatchdog{expire: func() { os.Exit(2) }}
	signals := startSyncNativeSignals(watchdog)
	defer func() {
		signals.close()
		if result == nil {
			watchdog.close()
		} else {
			// A fatal return must flow directly to main's process exit. Keep
			// the watchdog armed even if reporting that error blocks. Never
			// defer guard.Close while native shutdown is uncertain.
			watchdog.armStop(time.Now().Add(syncLifecycleTimeout))
		}
	}()
	image, err := captureSyncNativeImage(options)
	if err != nil {
		return err
	}
	defer image.close()
	configuration, err := loadConfiguration(options.Home)
	if err != nil {
		return errors.New("native sync startup configuration refused")
	}
	if signals.pending() {
		return nil
	}
	closeErrors := &syncNativeCloseErrors{}
	logger, err := newSyncNativeLogger(configuration.LogLevel, os.Stdout, closeErrors)
	if err != nil {
		return err
	}
	provider := &guardedProvider{options: options}
	native, err := provider.provide(configuration, logger)
	if err != nil {
		return nativeProviderFailure(err)
	}
	// Before Start there is no native consensus signer loop. A pending stop
	// exits the process without trying to reset or Stop an unstarted service.
	// The original guard stays owned until process exit, preserving history.
	if signals.pending() {
		return nil
	}
	if err = bindSyncConsensusOwner(native, closeErrors); err != nil {
		return err
	}
	if err = native.Start(); err != nil {
		// A partially started native object is never reused. Do not defer a
		// guard Close while an uncertain native signing loop may still run.
		return errors.New("guarded native node start failed")
	}
	var server *nativeSyncServer
	steps := &syncNativeSteps{node: native, guard: provider.signer, image: image, signals: signals, errors: closeErrors}
	shutdown := func(reason string) error {
		signals.latch.observe() // orderly termination; never a restart fallback
		watchdog.armStop(time.Now().Add(syncLifecycleTimeout))
		// Phase checks and the independent timer share the earliest existing
		// signal/ticket deadline. Entering cleanup cannot restart its budget.
		steps.deadline = watchdog.deadline()
		result := finishSyncLifecycle(steps, &signals.latch, steps.deadline, time.Now)
		if result.Failure != "" || !result.Terminated {
			// Failure is a closed lifecycle phase label, never native error text.
			return errors.New("native sync shutdown failed: " + result.Failure)
		}
		if reason != "" {
			return errors.New(reason)
		}
		return nil
	}
	if signals.pending() {
		return shutdown("")
	}
	control, err := newNativeSyncControl(options, native, provider.signer)
	if err != nil {
		return shutdown("native sync control startup failed")
	}
	server, err = startNativeSyncServer(control, provider.signer, provider.storage)
	if err != nil {
		return shutdown("native sync listener startup failed")
	}
	steps.server = server
	for {
		if signals.pending() {
			return shutdown("")
		}
		select {
		case <-signals.stop:
			return shutdown("")
		case <-server.acceptDone:
			return shutdown("native sync listener stopped unexpectedly")
		case <-native.Quit():
			return shutdown("native node stopped unexpectedly")
		case ticket := <-control.tickets:
			if signals.pending() {
				return shutdown("")
			}
			watchdog.armRestart(ticket.expires)
			outcome := ticket.claim() // releases all state/control locks
			if signals.pending() {
				return shutdown("")
			}
			switch outcome {
			case "ALREADY_ADVANCED", "ALREADY_SYNCING":
				watchdog.clearRestart()
				continue
			case "ACCEPTED":
				recordSyncNativeAccepted(logger, options, ticket)
				steps.deadline = ticket.expires
				result := finishSyncLifecycle(steps, &signals.latch, ticket.expires, time.Now)
				if result.Terminated && result.Failure == "" {
					return nil
				}
				return errors.New("native sync restart failed")
			default:
				return shutdown("native sync lifecycle ticket refused")
			}
		}
	}
}

var _ log.Logger = syncNativeLogger{}
var _ syncLifecycleSteps = (*syncNativeSteps)(nil)
