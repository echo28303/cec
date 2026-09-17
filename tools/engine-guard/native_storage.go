package main

// Read-only GoLevelDB accounting. The default native DB provider still owns all
// creation, options, writes and closes; this registry retains only Stats readers.
// Never call DB.Stats() (the cometbft-db string map), Print or an iterator here.

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	dbm "github.com/cometbft/cometbft-db"
	cfg "github.com/cometbft/cometbft/config"
	"github.com/syndtr/goleveldb/leveldb"
)

const (
	nativeStorageSchema     = "cec-native-storage-snapshot-v1"
	nativeStorageLevelLimit = 32
	nativeStorageScope      = "Native GoLevelDB DB-open accounting. Global compaction counts are native uint32 counters. Per-level bytes are completed SSTable compaction/flush file-size accounting for the returned level census; durations are native accumulated timers. Sequential samples are not atomic, physical-device I/O, or CEC measured-phase clocks."
	nativeStorageClock      = "Nanoseconds since this guard process-image storage observer was constructed; compare only within the same process identity and image epoch."
)

var nativeStorageRoles = [...]string{"blockstore", "state", "evidence", "tx_index"}

type nativeStorageProcess struct {
	PID        string `json:"pid"`
	StartTicks string `json:"start_ticks"`
	BootID     string `json:"boot_id"`
	ImageEpoch string `json:"image_epoch"`
}

// These counts are posted by the native engine after completed nonempty memory
// flushes or nontrivial table compactions. Trivial table moves are not counted.
// Do not treat an observed decrease as a new valid interval after uint32 wrap.
type nativeStorageCounts struct {
	MemoryCompactions    string `json:"memory_compactions"`
	Level0Compactions    string `json:"level0_compactions"`
	NonLevel0Compactions string `json:"non_level0_compactions"`
	SeekCompactions      string `json:"seek_compactions"`
}

// Native Stats only returns current version levels. Missing levels are absent,
// never inferred zero. Interval consumers must retain/check the level census;
// these rows must not be relabeled as an unconditional process-global I/O sum.
type nativeStorageLevel struct {
	Level      string `json:"level"`
	ReadBytes  string `json:"compaction_read_bytes"`
	WriteBytes string `json:"compaction_write_bytes"`
	DurationNS string `json:"compaction_duration_ns"`
}

type nativeStorageDBSnapshot struct {
	Role              string               `json:"role"`
	Enabled           bool                 `json:"enabled"`
	OpenEpoch         *string              `json:"open_epoch"`
	OpenStartedNS     *string              `json:"open_started_ns"`
	OpenFinishedNS    *string              `json:"open_finished_ns"`
	SampleStartedNS   *string              `json:"sample_started_ns"`
	SampleFinishedNS  *string              `json:"sample_finished_ns"`
	Status            string               `json:"status"`
	UnavailableReason *string              `json:"unavailable_reason"`
	Counts            *nativeStorageCounts `json:"compaction_counts"`
	Levels            []nativeStorageLevel `json:"levels"`
}

type nativeStorageSnapshot struct {
	Schema           string                    `json:"schema"`
	Process          nativeStorageProcess      `json:"process"`
	Clock            string                    `json:"clock"`
	Scope            string                    `json:"scope"`
	SampleStartedNS  string                    `json:"sample_started_ns"`
	SampleFinishedNS string                    `json:"sample_finished_ns"`
	Databases        []nativeStorageDBSnapshot `json:"databases"`
}

type nativeStorageReader interface {
	Stats(*leveldb.DBStats) error
}

type nativeStorageDB struct {
	reader       nativeStorageReader
	openEpoch    *string
	openStarted  *string
	openFinished *string
	reason       string
	seen         bool
}

type nativeStorageRegistry struct {
	mu            sync.Mutex
	context       syncContext
	configuration *cfg.Config
	process       nativeStorageProcess
	origin        time.Time
	now           func() time.Time
	indexEnabled  bool
	closed        bool
	reason        string
	databases     [len(nativeStorageRoles)]nativeStorageDB
}

func nativeStorageString(value string) *string { return &value }

func nativeStorageEpoch() (string, error) {
	var value [32]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", errors.New("native storage epoch unavailable")
	}
	return hex.EncodeToString(value[:]), nil
}

func nativeStorageReadText(path string, limit int64) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", errors.New("native storage process identity unavailable")
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return "", errors.New("native storage process identity unavailable")
	}
	return strings.TrimSpace(string(raw)), nil
}

func nativeStorageProcessIdentity() (nativeStorageProcess, error) {
	var result nativeStorageProcess
	stat, err := nativeStorageReadText("/proc/self/stat", 16384)
	if err != nil {
		return result, err
	}
	close := strings.LastIndexByte(stat, ')')
	open := strings.IndexByte(stat, '(')
	if open <= 0 || close <= open || strings.TrimSpace(stat[:open]) != strconv.Itoa(os.Getpid()) {
		return result, errors.New("native storage process identity unavailable")
	}
	fields := strings.Fields(stat[close+1:])
	if len(fields) < 20 {
		return result, errors.New("native storage process identity unavailable")
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || ticks == 0 || strconv.FormatUint(ticks, 10) != fields[19] {
		return result, errors.New("native storage process identity unavailable")
	}
	boot, err := nativeStorageReadText("/proc/sys/kernel/random/boot_id", 128)
	if err != nil || len(boot) != 36 || boot[8] != '-' || boot[13] != '-' || boot[18] != '-' || boot[23] != '-' || !syncHex(strings.ReplaceAll(boot, "-", ""), 16) {
		return result, errors.New("native storage process identity unavailable")
	}
	epoch, err := nativeStorageEpoch()
	if err != nil {
		return result, err
	}
	return nativeStorageProcess{PID: strconv.Itoa(os.Getpid()), StartTicks: fields[19], BootID: boot, ImageEpoch: epoch}, nil
}

func newNativeStorageRegistry(context syncContext, configuration *cfg.Config) *nativeStorageRegistry {
	registry := &nativeStorageRegistry{context: context, configuration: configuration, origin: time.Now(), now: time.Now}
	if !context.valid() || configuration == nil {
		registry.reason = "OBSERVER_CONTEXT_UNAVAILABLE"
		return registry
	}
	registry.indexEnabled = configuration.TxIndex.Indexer == "kv"
	process, err := nativeStorageProcessIdentity()
	if err != nil {
		registry.reason = "PROCESS_IDENTITY_UNAVAILABLE"
		return registry
	}
	registry.process = process
	return registry
}

func (registry *nativeStorageRegistry) elapsed() (string, bool) {
	duration := registry.now().Sub(registry.origin)
	// time.Sub saturates beyond its signed duration range. Reject saturation,
	// negative clocks and unrepresentable intervals rather than wrap or clamp.
	if duration < 0 || duration == time.Duration(math.MaxInt64) {
		return "", false
	}
	return strconv.FormatInt(int64(duration), 10), true
}

func nativeStorageOrdered(started, finished string) bool {
	start, startErr := strconv.ParseUint(started, 10, 63)
	finish, finishErr := strconv.ParseUint(finished, 10, 63)
	return startErr == nil && finishErr == nil && start <= finish
}

func nativeStorageRole(role string) int {
	for index, known := range nativeStorageRoles {
		if role == known {
			return index
		}
	}
	return -1
}

// Invokes exactly the default provider, returns exactly its object/error and
// never wraps or alters any write/close operation. New or duplicate upstream
// DB roles make the observer unavailable; they do not change DB behavior.
func (registry *nativeStorageRegistry) provide(context *cfg.DBContext) (dbm.DB, error) {
	started, validStarted := registry.elapsed()
	database, err := cfg.DefaultDBProvider(context)
	finished, validFinished := registry.elapsed()
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if registry.closed || context.Config != registry.configuration || context.Config.DBBackend != "goleveldb" || context.Config.DBDir() != filepath.Join(registry.configuration.RootDir, "data") {
		registry.reason = "DATABASE_CONTEXT_UNAVAILABLE"
		return database, err
	}
	index := nativeStorageRole(context.ID)
	if index < 0 || (context.ID == "tx_index" && !registry.indexEnabled) {
		registry.reason = "DATABASE_ROLE_CENSUS"
		return database, err
	}
	entry := &registry.databases[index]
	if entry.seen {
		entry.reason = "DUPLICATE_DATABASE_ROLE"
		entry.reader = nil
		return database, err
	}
	entry.seen = true
	if !validStarted || !validFinished || !nativeStorageOrdered(started, finished) {
		entry.reason = "MONOTONIC_CLOCK_UNAVAILABLE"
		return database, err
	}
	entry.openStarted, entry.openFinished = nativeStorageString(started), nativeStorageString(finished)
	if err != nil || database == nil {
		entry.reason = "DATABASE_OPEN_UNAVAILABLE"
		return database, err
	}
	native, ok := database.(*dbm.GoLevelDB)
	if !ok || native.DB() == nil {
		entry.reason = "UNSUPPORTED_DATABASE_BACKEND"
		return database, err
	}
	epoch, epochErr := nativeStorageEpoch()
	if epochErr != nil {
		entry.reason = "DATABASE_EPOCH_UNAVAILABLE"
		return database, err
	}
	entry.reader, entry.openEpoch = native.DB(), nativeStorageString(epoch)
	return database, err
}

func nativeStorageProjection(raw *leveldb.DBStats) (*nativeStorageCounts, []nativeStorageLevel, string) {
	length := len(raw.LevelRead)
	if length > nativeStorageLevelLimit {
		return nil, nil, "NATIVE_LEVEL_BOUND"
	}
	if len(raw.LevelWrite) != length || len(raw.LevelDurations) != length || len(raw.LevelSizes) != length || len(raw.LevelTablesCounts) != length {
		return nil, nil, "NATIVE_LEVEL_CENSUS"
	}
	levels := make([]nativeStorageLevel, 0, length)
	for index := 0; index < length; index++ {
		if raw.LevelRead[index] < 0 || raw.LevelWrite[index] < 0 || raw.LevelDurations[index] < 0 {
			return nil, nil, "NATIVE_COUNTER_INVALID"
		}
		levels = append(levels, nativeStorageLevel{Level: strconv.Itoa(index), ReadBytes: strconv.FormatInt(raw.LevelRead[index], 10), WriteBytes: strconv.FormatInt(raw.LevelWrite[index], 10), DurationNS: strconv.FormatInt(int64(raw.LevelDurations[index]), 10)})
	}
	counts := &nativeStorageCounts{MemoryCompactions: strconv.FormatUint(uint64(raw.MemComp), 10), Level0Compactions: strconv.FormatUint(uint64(raw.Level0Comp), 10), NonLevel0Compactions: strconv.FormatUint(uint64(raw.NonLevel0Comp), 10), SeekCompactions: strconv.FormatUint(uint64(raw.SeekComp), 10)}
	return counts, levels, ""
}

func (registry *nativeStorageRegistry) sampleDB(index int) nativeStorageDBSnapshot {
	role, entry := nativeStorageRoles[index], &registry.databases[index]
	row := nativeStorageDBSnapshot{Role: role, Enabled: role != "tx_index" || registry.indexEnabled, OpenEpoch: entry.openEpoch, OpenStartedNS: entry.openStarted, OpenFinishedNS: entry.openFinished, Status: "UNAVAILABLE"}
	reason := entry.reason
	if !row.Enabled {
		reason = "INDEXER_DISABLED"
	} else if !entry.seen {
		reason = "DATABASE_NOT_OBSERVED"
	} else if entry.reader == nil && reason == "" {
		reason = "DATABASE_STATS_UNAVAILABLE"
	}
	if reason != "" {
		row.UnavailableReason = nativeStorageString(reason)
		return row
	}
	started, valid := registry.elapsed()
	if !valid {
		row.UnavailableReason = nativeStorageString("MONOTONIC_CLOCK_UNAVAILABLE")
		return row
	}
	row.SampleStartedNS = nativeStorageString(started)
	var raw leveldb.DBStats
	err := entry.reader.Stats(&raw)
	finished, valid := registry.elapsed()
	if !valid || !nativeStorageOrdered(started, finished) {
		row.UnavailableReason = nativeStorageString("MONOTONIC_CLOCK_UNAVAILABLE")
		return row
	}
	row.SampleFinishedNS = nativeStorageString(finished)
	if err != nil {
		reason = "DATABASE_STATS_UNAVAILABLE"
		if errors.Is(err, leveldb.ErrClosed) {
			reason = "DATABASE_CLOSED"
		}
		row.UnavailableReason = nativeStorageString(reason)
		return row
	}
	row.Counts, row.Levels, reason = nativeStorageProjection(&raw)
	if reason != "" {
		row.UnavailableReason = nativeStorageString(reason)
		return row
	}
	row.Status = "OBSERVED"
	return row
}

// Only the dedicated one-worker metric path calls snapshot. Holding this lock
// also ensures quiescence can finish all readers before native Node.Stop closes
// its databases. There is no asynchronous cancellation/replacement Stats call.
func (registry *nativeStorageRegistry) snapshot() (*nativeStorageSnapshot, string) {
	if registry == nil {
		return nil, "OBSERVER_UNAVAILABLE"
	}
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if registry.closed {
		return nil, "OBSERVER_STOPPING"
	}
	if registry.reason != "" {
		return nil, registry.reason
	}
	started, valid := registry.elapsed()
	if !valid {
		return nil, "MONOTONIC_CLOCK_UNAVAILABLE"
	}
	result := &nativeStorageSnapshot{Schema: nativeStorageSchema, Process: registry.process, Clock: nativeStorageClock, Scope: nativeStorageScope, SampleStartedNS: started, Databases: make([]nativeStorageDBSnapshot, 0, len(nativeStorageRoles))}
	for index := range nativeStorageRoles {
		result.Databases = append(result.Databases, registry.sampleDB(index))
	}
	finished, valid := registry.elapsed()
	if !valid || !nativeStorageOrdered(started, finished) {
		return nil, "MONOTONIC_CLOCK_UNAVAILABLE"
	}
	result.SampleFinishedNS = finished
	return result, ""
}

func (registry *nativeStorageRegistry) quiesce() {
	if registry == nil {
		return
	}
	registry.mu.Lock()
	registry.closed = true
	registry.mu.Unlock()
}

var _ cfg.DBProvider = (&nativeStorageRegistry{}).provide
