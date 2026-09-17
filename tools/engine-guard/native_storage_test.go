//go:build linux

package main

// Finite component tests, not engine/network or benchmark evidence. Diagnostic
// writes use fresh disposable GoLevelDB files and the unchanged default options.
// Manual Compact is called only here, never by the observation implementation.

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	dbm "github.com/cometbft/cometbft-db"
	cfg "github.com/cometbft/cometbft/config"
	blockindex "github.com/cometbft/cometbft/state/indexer/block"
	"github.com/syndtr/goleveldb/leveldb"
)

type nativeStorageTestReader func(*leveldb.DBStats) error

func (reader nativeStorageTestReader) Stats(value *leveldb.DBStats) error { return reader(value) }

func nativeStorageTestContext() syncContext {
	return syncContext{RunID: strings.Repeat("11", 16), CECConfigHash: strings.Repeat("22", 32), GenesisSHA256: strings.Repeat("33", 32), NodeID: strings.Repeat("44", 20)}
}

func nativeStorageTestRegistry(t *testing.T, index string) (*nativeStorageRegistry, *cfg.Config) {
	t.Helper()
	configuration := cfg.DefaultConfig().SetRoot(t.TempDir())
	configuration.DBBackend = "goleveldb"
	configuration.TxIndex.Indexer = index
	if os.MkdirAll(configuration.DBDir(), 0700) != nil {
		t.Fatal("storage fixture directory unavailable")
	}
	registry := newNativeStorageRegistry(nativeStorageTestContext(), configuration)
	if registry.reason != "" {
		t.Fatal("storage fixture observer unavailable")
	}
	return registry, configuration
}

func nativeStorageTestDB(t *testing.T, registry *nativeStorageRegistry, role string) dbm.DB {
	t.Helper()
	database, err := registry.provide(&cfg.DBContext{ID: role, Config: registry.configuration})
	if err != nil || database == nil {
		t.Fatal("storage fixture default database unavailable")
	}
	t.Cleanup(func() { registry.quiesce(); _ = database.Close() })
	return database
}

func nativeStorageTestSample(t *testing.T, registry *nativeStorageRegistry) *nativeStorageSnapshot {
	t.Helper()
	snapshot, reason := registry.snapshot()
	if reason != "" || snapshot == nil || len(snapshot.Databases) != len(nativeStorageRoles) {
		t.Fatal("storage fixture snapshot unavailable")
	}
	return snapshot
}

func nativeStorageTestStats() leveldb.DBStats {
	return leveldb.DBStats{MemComp: 2, Level0Comp: 3, NonLevel0Comp: 4, SeekComp: 5,
		LevelRead: leveldb.Sizes{7, 11}, LevelWrite: leveldb.Sizes{13, 17},
		LevelDurations: []time.Duration{19, 23}, LevelSizes: leveldb.Sizes{29, 31}, LevelTablesCounts: []int{1, 2}}
}

func TestNativeStorageTypedProjection(t *testing.T) {
	raw := nativeStorageTestStats()
	counts, levels, reason := nativeStorageProjection(&raw)
	if reason != "" || counts == nil || *counts != (nativeStorageCounts{"2", "3", "4", "5"}) || len(levels) != 2 || levels[0] != (nativeStorageLevel{"0", "7", "13", "19"}) || levels[1] != (nativeStorageLevel{"1", "11", "17", "23"}) {
		t.Fatal("typed native statistic projection changed units or values")
	}
	raw.MemComp = math.MaxUint32
	counts, _, reason = nativeStorageProjection(&raw)
	if reason != "" || counts.MemoryCompactions != "4294967295" {
		t.Fatal("native counter width was not retained")
	}
	raw = leveldb.DBStats{}
	counts, levels, reason = nativeStorageProjection(&raw)
	if reason != "" || counts == nil || counts.MemoryCompactions != "0" || levels == nil || len(levels) != 0 {
		t.Fatal("observed empty level census confused with unavailable data")
	}
}

func TestNativeStorageProjectionRejectsInvalidNativeValues(t *testing.T) {
	mutations := []func(*leveldb.DBStats){
		func(value *leveldb.DBStats) { value.LevelRead[0] = -1 },
		func(value *leveldb.DBStats) { value.LevelWrite[0] = -1 },
		func(value *leveldb.DBStats) { value.LevelDurations[0] = -1 },
		func(value *leveldb.DBStats) { value.LevelWrite = nil },
		func(value *leveldb.DBStats) { value.LevelDurations = nil },
		func(value *leveldb.DBStats) { value.LevelSizes = nil },
		func(value *leveldb.DBStats) { value.LevelTablesCounts = nil },
		func(value *leveldb.DBStats) { value.LevelRead = make(leveldb.Sizes, nativeStorageLevelLimit+1) },
	}
	for index, mutation := range mutations {
		t.Run(strconv.Itoa(index), func(t *testing.T) {
			raw := nativeStorageTestStats()
			mutation(&raw)
			counts, levels, reason := nativeStorageProjection(&raw)
			if counts != nil || levels != nil || reason == "" {
				t.Fatal("invalid native counters were presented as available")
			}
		})
	}
}

func TestNativeStorageDefaultProviderCompactionAndIsolation(t *testing.T) {
	registry, _ := nativeStorageTestRegistry(t, "kv")
	blockStore := nativeStorageTestDB(t, registry, "blockstore")
	state := nativeStorageTestDB(t, registry, "state")
	before := nativeStorageTestSample(t, registry)
	if before.Databases[0].Counts == nil || before.Databases[1].Counts == nil || before.Databases[0].Counts.MemoryCompactions != "0" || before.Databases[1].Counts.MemoryCompactions != "0" {
		t.Fatal("fresh independent native databases had unexpected activity")
	}
	batch := blockStore.NewBatch()
	defer batch.Close()
	// 512 * 2048 = 1 MiB, plus small synthetic keys. One genuine synchronous
	// batch; production defaults and native compression remain unchanged.
	value := bytes.Repeat([]byte{0x5a}, 2048)
	for index := 0; index < 512; index++ {
		if batch.Set([]byte(strconv.Itoa(index)), value) != nil {
			t.Fatal("native bounded diagnostic batch failed")
		}
	}
	if batch.WriteSync() != nil {
		t.Fatal("native synchronous diagnostic batch failed")
	}
	native, ok := blockStore.(*dbm.GoLevelDB)
	if !ok || native.Compact(nil, nil) != nil {
		t.Fatal("genuine native diagnostic compaction failed")
	}
	if got, err := blockStore.Get([]byte("17")); err != nil || !bytes.Equal(got, value) {
		t.Fatal("native durable data changed during observation diagnostic")
	}
	if got, err := state.Get([]byte("17")); err != nil || got != nil {
		t.Fatal("independent native databases were mixed")
	}
	after := nativeStorageTestSample(t, registry)
	active, idle := after.Databases[0], after.Databases[1]
	if active.Status != "OBSERVED" || active.Counts == nil || active.Counts.MemoryCompactions == "0" || idle.Status != "OBSERVED" || idle.Counts == nil || idle.Counts.MemoryCompactions != "0" || active.OpenEpoch == nil || *active.OpenEpoch != *before.Databases[0].OpenEpoch {
		t.Fatal("genuine activity or per-database scope was not retained")
	}
	positive := false
	for _, row := range active.Levels {
		if row.WriteBytes != "0" {
			positive = true
		}
	}
	if !positive {
		t.Fatal("genuine compaction produced no native output-byte observation")
	}
}

func TestNativeStorageActualBlockAndTransactionIndexShareOneDB(t *testing.T) {
	for _, indexer := range []string{"kv", "null"} {
		t.Run(indexer, func(t *testing.T) {
			registry, configuration := nativeStorageTestRegistry(t, indexer)
			var stores []dbm.DB
			var roles []string
			defer func() {
				registry.quiesce()
				for _, database := range stores {
					_ = database.Close()
				}
			}()
			provider := func(context *cfg.DBContext) (dbm.DB, error) {
				roles = append(roles, context.ID)
				database, err := registry.provide(context)
				if database != nil {
					stores = append(stores, database)
				}
				return database, err
			}
			tx, block, disabled, err := blockindex.IndexerFromConfigWithDisabledIndexers(configuration, provider, "storage-component")
			if err != nil || tx == nil || block == nil || disabled != (indexer == "null") {
				t.Fatal("actual native indexer construction changed")
			}
			row := nativeStorageTestSample(t, registry).Databases[3]
			if indexer == "kv" {
				if len(roles) != 1 || roles[0] != "tx_index" || row.Status != "OBSERVED" || row.OpenEpoch == nil {
					t.Fatal("shared block-event/transaction index counted more than once")
				}
			} else if len(roles) != 0 || row.Enabled || row.Status != "UNAVAILABLE" || row.Counts != nil || row.Levels != nil || row.UnavailableReason == nil || *row.UnavailableReason != "INDEXER_DISABLED" {
				t.Fatal("disabled native indexer fabricated zero activity")
			}
		})
	}
}

func TestNativeStorageReopenAndQuiescenceEpochs(t *testing.T) {
	first, configuration := nativeStorageTestRegistry(t, "null")
	database, err := first.provide(&cfg.DBContext{ID: "blockstore", Config: configuration})
	if err != nil {
		t.Fatal("first native database open failed")
	}
	before := nativeStorageTestSample(t, first)
	first.quiesce()
	if snapshot, reason := first.snapshot(); snapshot != nil || reason != "OBSERVER_STOPPING" {
		t.Fatal("quiesced observer read a database before native close")
	}
	if database.Close() != nil {
		t.Fatal("first native database close failed")
	}
	second := newNativeStorageRegistry(first.context, configuration)
	opened := nativeStorageTestDB(t, second, "blockstore")
	if opened == nil {
		t.Fatal("reopened native database missing")
	}
	after := nativeStorageTestSample(t, second)
	if before.Databases[0].OpenEpoch == nil || after.Databases[0].OpenEpoch == nil || *before.Databases[0].OpenEpoch == *after.Databases[0].OpenEpoch || before.Process.ImageEpoch == after.Process.ImageEpoch || before.Process.PID != after.Process.PID || before.Process.StartTicks != after.Process.StartTicks || before.Process.BootID != after.Process.BootID {
		t.Fatal("native reopen/image epoch or same-process identity incorrect")
	}
}

func TestNativeStorageMissingDuplicateAndUnknownRoles(t *testing.T) {
	registry, configuration := nativeStorageTestRegistry(t, "kv")
	before := nativeStorageTestSample(t, registry)
	for _, row := range before.Databases {
		if row.Status != "UNAVAILABLE" || row.Counts != nil || row.Levels != nil || row.OpenEpoch != nil || row.UnavailableReason == nil || *row.UnavailableReason != "DATABASE_NOT_OBSERVED" {
			t.Fatal("unobserved native database fabricated statistics")
		}
	}
	database := nativeStorageTestDB(t, registry, "blockstore")
	second, nativeErr := registry.provide(&cfg.DBContext{ID: "blockstore", Config: configuration})
	if second != nil {
		defer second.Close()
	}
	if nativeErr == nil || second != nil {
		t.Fatal("duplicate native database open did not preserve native refusal")
	}
	duplicate := nativeStorageTestSample(t, registry).Databases[0]
	if duplicate.Counts != nil || duplicate.UnavailableReason == nil || *duplicate.UnavailableReason != "DUPLICATE_DATABASE_ROLE" || database.SetSync([]byte("fixture"), []byte("still-owned")) != nil {
		t.Fatal("duplicate observer role altered native database behavior")
	}
	unknown, err := registry.provide(&cfg.DBContext{ID: "unrecognized_component_role", Config: configuration})
	if err != nil || unknown == nil {
		t.Fatal("default provider behavior was changed for unknown role")
	}
	defer unknown.Close()
	if snapshot, reason := registry.snapshot(); snapshot != nil || reason != "DATABASE_ROLE_CENSUS" {
		t.Fatal("unknown native role was hidden from observation completeness")
	}
}

func TestNativeStorageUnavailableDoesNotExportNativeErrorText(t *testing.T) {
	for _, failure := range []error{leveldb.ErrClosed, errors.New("PRIVATE_STORAGE_ERROR_CANARY_DO_NOT_EXPORT")} {
		registry, _ := nativeStorageTestRegistry(t, "null")
		registry.databases[0] = nativeStorageDB{seen: true, openEpoch: nativeStorageString(strings.Repeat("55", 32)), reader: nativeStorageTestReader(func(*leveldb.DBStats) error { return failure })}
		snapshot := nativeStorageTestSample(t, registry)
		row := snapshot.Databases[0]
		if row.Status != "UNAVAILABLE" || row.Counts != nil || row.Levels != nil || row.UnavailableReason == nil {
			t.Fatal("native error became available statistics")
		}
		encoded, err := json.Marshal(snapshot)
		if err != nil || bytes.Contains(encoded, []byte("PRIVATE_STORAGE_ERROR_CANARY")) {
			t.Fatal("native error text crossed the typed observation boundary")
		}
	}
}

func TestNativeStorageCheckedClockAndProcessUnavailable(t *testing.T) {
	registry, _ := nativeStorageTestRegistry(t, "null")
	registry.now = func() time.Time { return registry.origin.Add(-time.Nanosecond) }
	if value, reason := registry.snapshot(); value != nil || reason != "MONOTONIC_CLOCK_UNAVAILABLE" {
		t.Fatal("negative native clock was clamped to zero")
	}
	registry.now = func() time.Time { return registry.origin.Add(time.Duration(math.MaxInt64)) }
	if value, reason := registry.snapshot(); value != nil || reason != "MONOTONIC_CLOCK_UNAVAILABLE" {
		t.Fatal("saturated native clock became an observed duration")
	}
	registry.now = time.Now
	registry.reason = "PROCESS_IDENTITY_UNAVAILABLE"
	if value, reason := registry.snapshot(); value != nil || reason != "PROCESS_IDENTITY_UNAVAILABLE" {
		t.Fatal("missing process identity produced unbound statistics")
	}
	if nativeStorageOrdered("20", "10") {
		t.Fatal("decreasing native sample bracket accepted")
	}
}

func nativeStorageTestRequest(context syncContext) map[string]interface{} {
	return map[string]interface{}{"schema": nativeStorageRequestSchema, "command": "snapshot", "run_id": context.RunID, "cec_config_hash": context.CECConfigHash, "genesis_sha256": context.GenesisSHA256, "node_id": context.NodeID, "request_id": strings.Repeat("66", 16)}
}

func TestNativeStorageStrictRequestBoundary(t *testing.T) {
	context := nativeStorageTestContext()
	valid, err := json.Marshal(nativeStorageTestRequest(context))
	if err != nil {
		t.Fatal("synthetic request encoding failed")
	}
	request, err := decodeNativeStorageRequest(valid)
	if err != nil || request.Context != context {
		t.Fatal("valid storage request refused")
	}
	if _, err := decodeSyncRequest(valid); err == nil {
		t.Fatal("storage request became synchronization control authority")
	}
	mutations := []func(map[string]interface{}){
		func(value map[string]interface{}) { value["extra"] = "PRIVATE_REQUEST_CANARY" },
		func(value map[string]interface{}) { value["command"] = "catch_up_once" },
		func(value map[string]interface{}) { value["schema"] = syncControlSchema },
		func(value map[string]interface{}) { value["run_id"] = "bad" },
		func(value map[string]interface{}) { value["cec_config_hash"] = strings.Repeat("AB", 32) },
		func(value map[string]interface{}) { value["request_id"] = 7 },
		func(value map[string]interface{}) { value["node_id"] = strings.Repeat("ab", 32) },
		func(value map[string]interface{}) { delete(value, "genesis_sha256") },
	}
	for index, mutate := range mutations {
		t.Run(strconv.Itoa(index), func(t *testing.T) {
			value := nativeStorageTestRequest(context)
			mutate(value)
			raw, err := json.Marshal(value)
			if err != nil {
				t.Fatal("synthetic mutation encoding failed")
			}
			if _, err = decodeNativeStorageRequest(raw); err == nil {
				t.Fatal("invalid storage request accepted")
			}
		})
	}
	for _, raw := range [][]byte{append([]byte(`{"schema":"duplicate",`), valid[1:]...), append(valid, []byte("{}")...), bytes.Repeat([]byte{' '}, nativeStorageMaxRequestBytes+1), []byte{0xff}} {
		if _, err := decodeNativeStorageRequest(raw); err == nil {
			t.Fatal("ambiguous or oversized storage request accepted")
		}
	}
}

func nativeStorageTestExchange(t *testing.T, path string, request map[string]interface{}) nativeStorageResponse {
	t.Helper()
	connection, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		t.Fatal("private storage socket connect failed")
	}
	defer connection.Close()
	if connection.SetDeadline(time.Now().Add(3*time.Second)) != nil || writeSyncFrame(connection, syncEncodeTest(t, request), nativeStorageMaxRequestBytes) != nil {
		t.Fatal("private storage socket request failed")
	}
	raw, err := readSyncFrame(connection, nativeStorageMaxResponseBytes)
	var result nativeStorageResponse
	if err != nil || json.Unmarshal(raw, &result) != nil {
		t.Fatal("private storage socket response failed")
	}
	return result
}

func nativeStorageTestReadyExchange(t *testing.T, path string, request map[string]interface{}) nativeStorageResponse {
	t.Helper()
	for attempt := 0; attempt < 32; attempt++ {
		response := nativeStorageTestExchange(t, path, request)
		if response.Outcome != "BUSY" {
			return response
		}
		if response.Code != "STORAGE_OBSERVER_OCCUPIED" || response.Snapshot != nil {
			t.Fatal("invalid storage busy response")
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("bounded storage worker startup observation exhausted")
	return nativeStorageResponse{}
}

func TestNativeStoragePrivateSocketPreservesControlAuthority(t *testing.T) {
	fixture, guard := syncSocketFixture(t)
	registry, _ := nativeStorageTestRegistry(t, "null")
	registry.context = fixture.control.context
	nativeStorageTestDB(t, registry, "blockstore")
	server, err := startNativeSyncServer(fixture.control, guard, registry)
	if err != nil {
		t.Fatal("private storage/control listener failed")
	}
	defer func() { _ = server.Quiesce(); server.Wait() }()
	response := nativeStorageTestReadyExchange(t, server.path, nativeStorageTestRequest(fixture.control.context))
	if response.Outcome != "SNAPSHOT" || response.Code != "OK" || response.Snapshot == nil || response.syncContext != fixture.control.context || response.Snapshot.Process.PID != strconv.Itoa(os.Getpid()) || response.Snapshot.Databases[0].Counts == nil || fixture.control.epoch.Load() != 0 || len(fixture.control.tickets) != 0 || fixture.control.pending != nil {
		t.Fatal("storage observation altered control authority or lost identity")
	}
	wrong := nativeStorageTestRequest(fixture.control.context)
	wrong["node_id"] = strings.Repeat("88", 20)
	refused := nativeStorageTestExchange(t, server.path, wrong)
	if refused.Outcome != "REFUSED" || refused.Code != "IDENTITY_MISMATCH" || refused.Snapshot != nil || fixture.control.epoch.Load() != 0 {
		t.Fatal("wrong-context request read storage or changed status epoch")
	}
	status := syncSocketStatusUntil(t, server.path, syncTestRequest(t, "status"), fixture.control, "0", time.Now().Add(3*time.Second))
	if status.Outcome != "STATUS" || status.ControlEpoch != "1" {
		t.Fatal("native status path changed after metric request")
	}
}

func TestNativeStorageSingleWorkerAndQuiesceBeforeClose(t *testing.T) {
	fixture, guard := syncSocketFixture(t)
	registry, _ := nativeStorageTestRegistry(t, "null")
	registry.context = fixture.control.context
	entered, release := make(chan struct{}), make(chan struct{})
	var enteredOnce, releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	registry.databases[0] = nativeStorageDB{seen: true, openEpoch: nativeStorageString(strings.Repeat("77", 32)), reader: nativeStorageTestReader(func(value *leveldb.DBStats) error {
		enteredOnce.Do(func() { close(entered) })
		<-release
		*value = nativeStorageTestStats()
		return nil
	})}
	server, err := startNativeSyncServer(fixture.control, guard, registry)
	if err != nil {
		t.Fatal("private occupied-storage listener failed")
	}
	defer func() { unblock(); _ = server.Quiesce(); server.Wait() }()
	job := nativeStorageJob{request: nativeStorageRequest{Context: fixture.control.context, RequestID: strings.Repeat("66", 16)}, deadline: time.Now().Add(3 * time.Second), response: make(chan nativeStorageResponse, 1)}
	select {
	case server.storageJobs <- job:
	case <-time.After(time.Second):
		t.Fatal("bounded storage worker did not start")
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("native stats reader did not enter")
	}
	busy := nativeStorageTestExchange(t, server.path, nativeStorageTestRequest(fixture.control.context))
	if busy.Outcome != "BUSY" || busy.Code != "STORAGE_OBSERVER_OCCUPIED" || busy.Snapshot != nil {
		t.Fatal("occupied metric worker admitted queued/replacement work")
	}
	status := syncSocketStatusUntil(t, server.path, syncTestRequest(t, "status"), fixture.control, "0", time.Now().Add(time.Second))
	if status.Outcome != "STATUS" {
		t.Fatal("occupied metric reader blocked the distinct native status worker")
	}
	quiesced := make(chan error, 1)
	go func() { quiesced <- server.Quiesce() }()
	select {
	case <-quiesced:
		t.Fatal("quiescence returned while Stats could still race native close")
	case <-time.After(20 * time.Millisecond):
	}
	unblock()
	select {
	case err := <-quiesced:
		if err != nil {
			t.Fatal("storage/control quiescence failed")
		}
	case <-time.After(time.Second):
		t.Fatal("bounded quiescence did not complete")
	}
	server.Wait()
	if !registry.closed {
		t.Fatal("native DB close barrier did not close the observer")
	}
}

func TestNativeStorageMaximumTypedResponseBound(t *testing.T) {
	registry, _ := nativeStorageTestRegistry(t, "kv")
	for index := range nativeStorageRoles {
		registry.databases[index] = nativeStorageDB{seen: true, openEpoch: nativeStorageString(strings.Repeat("99", 32)), reader: nativeStorageTestReader(func(value *leveldb.DBStats) error {
			value.MemComp, value.Level0Comp, value.NonLevel0Comp, value.SeekComp = math.MaxUint32, math.MaxUint32, math.MaxUint32, math.MaxUint32
			for level := 0; level < nativeStorageLevelLimit; level++ {
				value.LevelRead = append(value.LevelRead, math.MaxInt64)
				value.LevelWrite = append(value.LevelWrite, math.MaxInt64)
				value.LevelDurations = append(value.LevelDurations, time.Duration(math.MaxInt64))
				value.LevelSizes = append(value.LevelSizes, 0)
				value.LevelTablesCounts = append(value.LevelTablesCounts, 0)
			}
			return nil
		})}
	}
	response := nativeStorageResponse{Schema: nativeStorageResponseSchema, syncContext: registry.context, RequestID: strings.Repeat("aa", 16), Outcome: "SNAPSHOT", Code: "OK", Snapshot: nativeStorageTestSample(t, registry)}
	encoded, err := json.Marshal(response)
	if err != nil || len(encoded) > nativeStorageMaxResponseBytes || bytes.Contains(encoded, []byte(filepath.Clean(registry.configuration.RootDir))) {
		t.Fatal("typed response exceeded its frame bound or exposed native path")
	}
}
