package main

// Fresh genesis DATA and optional two-height signed empty-prefix construction.
// Fresh native seeds enter only bounded stdin RAM and are cleared on return;
// no persisted seeds, validator initializer or network client. Rust independently
// verifies native signatures and genuine CEC replay before protected selection.
import (
	"bytes"
	stded25519 "crypto/ed25519"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	"github.com/cometbft/cometbft/types"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"
)

//go:embed llwr_backend_fairness_fixture_test.go
var llwrFairnessBuilderSource []byte

type llwrFairnessRequest struct {
	Schema          string            `json:"schema"`
	Output          string            `json:"output"`
	ChainID         string            `json:"chain_id"`
	AppHash         string            `json:"app_hash_hex"`
	AppState        json.RawMessage   `json:"app_state"`
	NativePublic    []string          `json:"native_public_keys_hex"`
	EmptyPrefixRows []llwrScheduleRow `json:"empty_prefix_rows,omitempty"`
}
type llwrFairnessApp struct {
	Schema     string `json:"schema_version"`
	Descriptor string `json:"network_descriptor_hex"`
	Profile    string `json:"crypto_profile_descriptor_hex"`
	Metadata   string `json:"genesis_metadata_hex"`
	Bundles    string `json:"genesis_bundles_hex"`
	Config     string `json:"config_hash_hex"`
}

func llwrFairnessRead(path string) ([]byte, error) {
	if llwrCanonical(path, false) != nil {
		return nil, errors.New("T12_WRAPPER_PATH")
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("T12_WRAPPER_OPEN")
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	before, err := f.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm()&0077 != 0 || before.Size() > 8*1024*1024 {
		return nil, errors.New("T12_WRAPPER_BOUND")
	}
	st, ok := before.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Getuid()) {
		return nil, errors.New("T12_WRAPPER_OWNER")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 8*1024*1024+1))
	if err != nil || len(raw) > 8*1024*1024 {
		return nil, errors.New("T12_WRAPPER_READ")
	}
	after, err := f.Stat()
	if err != nil {
		return nil, errors.New("T12_WRAPPER_METADATA")
	}
	end, ok := after.Sys().(*syscall.Stat_t)
	pathAfter, err := os.Lstat(path)
	if !ok || err != nil || !os.SameFile(after, pathAfter) || pathAfter.Mode()&os.ModeSymlink != 0 ||
		st.Dev != end.Dev || st.Ino != end.Ino || st.Size != end.Size || st.Mtim != end.Mtim || st.Ctim != end.Ctim {
		return nil, errors.New("T12_WRAPPER_CHANGED")
	}
	return raw, nil
}
func llwrFairnessWrap(raw []byte, requestPath string) ([]byte, string, error) {
	var r llwrFairnessRequest
	if llwrDecode(raw, &r) != nil || r.Schema != "cec-llwr-backend-fairness-wrapper-v1" ||
		r.Output != filepath.Join(filepath.Dir(requestPath), "engine-genesis.json") || llwrCanonical(r.Output, true) != nil ||
		len(r.NativePublic) != 4 || r.ChainID == "" || len(r.ChainID) > 50 {
		return nil, "", errors.New("T12_WRAPPER_REQUEST")
	}
	initial, err := llwrHash(r.AppHash)
	if err != nil {
		return nil, "", errors.New("T12_WRAPPER_APP_HASH")
	}
	var app llwrFairnessApp
	if llwrDecode(r.AppState, &app) != nil || app.Schema != "cec-engine-app-state-v0" ||
		app.Config == "" || r.ChainID != "cec0-"+app.Config[:min(len(app.Config), 40)] {
		return nil, "", errors.New("T12_WRAPPER_APP")
	}
	if _, err = llwrHash(app.Config); err != nil {
		return nil, "", errors.New("T12_WRAPPER_CONFIG")
	}
	descriptor, err := llwrHex(app.Descriptor, 1024*1024)
	if err != nil {
		return nil, "", errors.New("T12_WRAPPER_DESCRIPTOR")
	}
	var d struct {
		Schema        string          `json:"schema_version"`
		Contract      string          `json:"recovery_contract"`
		SwapContract  *string         `json:"swap_contract,omitempty"`
		SwapFeePolicy *string         `json:"swap_fee_policy_id_hex,omitempty"`
		Protocol      uint32          `json:"protocol_version"`
		Epoch         uint64          `json:"epoch"`
		Nonce         string          `json:"network_nonce_hex"`
		Mode          string          `json:"mode"`
		Profile       string          `json:"profile_id_hex"`
		Fee           string          `json:"fixed_fee_atomic"`
		Limits        json.RawMessage `json:"consensus_limits"`
		Roster        []struct {
			CEC   string `json:"cec_public_key_hex"`
			Comet string `json:"comet_public_key_hex"`
			Peer  string `json:"transport_peer_id"`
		} `json:"roster"`
	}
	if llwrDecode(descriptor, &d) != nil || d.Contract != "cec-recovery-convergence-v2" ||
		d.Protocol != 0 || d.Epoch != 0 || d.Mode != "cec" || d.Fee != "1" || len(d.Roster) != 4 {
		return nil, "", errors.New("T12_WRAPPER_ROSTER")
	}
	switch d.Schema {
	case "cec-network-descriptor-v2":
		if d.SwapContract != nil || d.SwapFeePolicy != nil {
			return nil, "", errors.New("T12_WRAPPER_DESCRIPTOR")
		}
	case "cec-network-descriptor-v3":
		// Fresh v3 genesis only. The historical v2 signed empty-prefix
		// schedule uses height-only hashes and cannot stand in for timed v3.
		if d.SwapContract == nil || (*d.SwapContract != "cec-frozen-native-swaps-v1" && *d.SwapContract != "cec-frozen-native-swaps-v1.1") || d.SwapFeePolicy == nil || len(r.EmptyPrefixRows) != 0 {
			return nil, "", errors.New("T12_WRAPPER_SWAP_DESCRIPTOR")
		}
		if _, err = llwrHash(*d.SwapFeePolicy); err != nil {
			return nil, "", errors.New("T12_WRAPPER_SWAP_FEE_POLICY")
		}
	default:
		return nil, "", errors.New("T12_WRAPPER_DESCRIPTOR")
	}
	if _, err = llwrHash(d.Nonce); err != nil {
		return nil, "", errors.New("T12_WRAPPER_NONCE")
	}
	if _, err = llwrHash(d.Profile); err != nil {
		return nil, "", errors.New("T12_WRAPPER_PROFILE")
	}
	validators := make([]types.GenesisValidator, 4)
	seen := make(map[string]bool, 4)
	for i, pub := range r.NativePublic {
		key, err := llwrHash(pub)
		if err != nil || seen[pub] || d.Roster[i].Comet != pub {
			return nil, "", errors.New("T12_WRAPPER_NATIVE_BINDING")
		}
		seen[pub] = true
		k := ed25519.PubKey(key)
		validators[i] = types.GenesisValidator{Address: k.Address(), PubKey: k, Power: 10}
	}
	params := types.DefaultConsensusParams()
	params.Block.MaxBytes = 32 * 1024 * 1024
	params.ABCI.VoteExtensionsEnableHeight = 0
	genesis := &types.GenesisDoc{GenesisTime: time.Unix(1700000000, 0).UTC(), ChainID: r.ChainID,
		InitialHeight: 1, ConsensusParams: params, Validators: validators, AppHash: initial, AppState: r.AppState}
	output, err := cmtjson.Marshal(genesis)
	if err != nil || len(output) > 8*1024*1024 {
		return nil, "", errors.New("T12_WRAPPER_ENCODING")
	}
	checked, roster, err := loadGenesis(output)
	if err != nil || len(roster.Validators) != 4 || checked.ChainID != r.ChainID || !bytes.Equal(checked.AppHash, initial) {
		return nil, "", errors.New("T12_WRAPPER_NATIVE_GENESIS")
	}
	return output, r.Output, nil
}

func llwrFairnessClearKeys(keys map[string]ed25519.PrivKey) {
	for address, key := range keys {
		for i := range key {
			key[i] = 0
		}
		delete(keys, address)
	}
}
func llwrFairnessNativeKeys(seeds []byte, public []string) (map[string]ed25519.PrivKey, error) {
	keys := make(map[string]ed25519.PrivKey, 4)
	ok := false
	defer func() {
		if !ok {
			llwrFairnessClearKeys(keys)
		}
	}()
	if len(seeds) != 128 || len(public) != 4 {
		return nil, errors.New("T12_RAM_SIGNER_BOUND")
	}
	for i, expected := range public {
		key := ed25519.PrivKey(stded25519.NewKeyFromSeed(seeds[i*32 : (i+1)*32]))
		address := string(key.PubKey().Address())
		if _, exists := keys[address]; exists {
			for j := range key {
				key[j] = 0
			}
			return nil, errors.New("T12_RAM_SIGNER_DUPLICATE")
		}
		keys[address] = key
		if hex.EncodeToString(key.PubKey().Bytes()) != expected {
			return nil, errors.New("T12_RAM_SIGNER_PUBLIC_BINDING")
		}
	}
	ok = true
	return keys, nil
}
func llwrFairnessAdvance(raw, genesisRaw []byte, requestPath string) error {
	var request llwrFairnessRequest
	if llwrDecode(raw, &request) != nil {
		return errors.New("T12_EMPTY_PREFIX_REQUEST")
	}
	if len(request.EmptyPrefixRows) == 0 {
		return nil
	}
	if len(request.EmptyPrefixRows) != 2 {
		return errors.New("T12_EMPTY_PREFIX_BOUND")
	}
	genesis, roster, err := loadGenesis(genesisRaw)
	if err != nil || len(roster.Validators) != 4 {
		return errors.New("T12_EMPTY_PREFIX_GENESIS")
	}
	previous := hex.EncodeToString(genesis.AppHash)
	for i, row := range request.EmptyPrefixRows {
		if row.Schema != "cec-llwr-signed-schedule-row-v1" || row.Height != int64(i+1) || len(row.EntriesHex) != 0 || row.HeaderAppHashHex != previous {
			return errors.New("T12_EMPTY_PREFIX_SHAPE")
		}
		if _, err := llwrHash(row.PostAppHashHex); err != nil {
			return errors.New("T12_EMPTY_PREFIX_HASH")
		}
		previous = row.PostAppHashHex
	}
	// Exact finite seed frame. Rust closes the private pipe immediately after128
	// bytes. Seeds and expanded keys are never persisted or sent to diagnostics.
	seeds, err := io.ReadAll(io.LimitReader(os.Stdin, 129))
	defer func() {
		for i := range seeds {
			seeds[i] = 0
		}
	}()
	if err != nil || len(seeds) != 128 {
		return errors.New("T12_RAM_SIGNER_BOUND")
	}
	keys, err := llwrFairnessNativeKeys(seeds, request.NativePublic)
	if err != nil {
		return err
	}
	defer llwrFairnessClearKeys(keys)
	directory := filepath.Join(filepath.Dir(requestPath), "blocks")
	if llwrCanonical(directory, false) != nil {
		return errors.New("T12_EMPTY_PREFIX_PATH")
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return errors.New("T12_EMPTY_PREFIX_DIRECTORY")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Getuid()) {
		return errors.New("T12_EMPTY_PREFIX_OWNER")
	}
	manifest, err := llwrBuildBlocks(genesis, roster, keys, request.EmptyPrefixRows, directory)
	if err != nil {
		return errors.New("T12_EMPTY_PREFIX_SIGNED_BUILD")
	}
	encoded, err := json.Marshal(manifest)
	if err != nil || llwrWrite(filepath.Join(filepath.Dir(requestPath), "empty-prefix-manifest.json"), encoded) != nil {
		return errors.New("T12_EMPTY_PREFIX_MANIFEST")
	}
	file, err := os.Open(directory)
	if err != nil {
		return errors.New("T12_EMPTY_PREFIX_DIRECTORY")
	}
	err = file.Sync()
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		return errors.New("T12_EMPTY_PREFIX_DIRECTORY_SYNC")
	}
	return nil
}

func TestLLWRBackendFairnessGenesisWrapper(t *testing.T) {
	path := os.Getenv("CEC_LLWR_BACKEND_FAIRNESS_WRAPPER_REQUEST")
	if path == "" {
		t.Skip("explicit private T12 wrapper request absent")
	}
	if digest(llwrFairnessBuilderSource) != os.Getenv("CEC_LLWR_BACKEND_FAIRNESS_WRAPPER_SOURCE_SHA256") {
		t.Fatal("T12_WRAPPER_SOURCE_PIN")
	}
	raw, err := llwrFairnessRead(path)
	if err != nil {
		t.Fatal("T12_WRAPPER_INPUT")
	}
	if digest(raw) != os.Getenv("CEC_LLWR_BACKEND_FAIRNESS_WRAPPER_REQUEST_SHA256") {
		t.Fatal("T12_WRAPPER_REQUEST_PIN")
	}
	output, target, err := llwrFairnessWrap(raw, path)
	if err != nil {
		t.Fatal("T12_WRAPPER_INVALID_DATA")
	}
	if llwrWrite(target, output) != nil {
		t.Fatal("T12_WRAPPER_PUBLICATION")
	}
	if llwrFairnessAdvance(raw, output, path) != nil {
		t.Fatal("T12_EMPTY_PREFIX_FAILED")
	}
	directory, err := os.Open(filepath.Dir(target))
	if err != nil {
		t.Fatal("T12_WRAPPER_DIRECTORY")
	}
	err = directory.Sync()
	closeErr := directory.Close()
	if err != nil || closeErr != nil {
		t.Fatal("T12_WRAPPER_DIRECTORY_SYNC")
	}
	again, err := llwrFairnessRead(path)
	if err != nil || !bytes.Equal(again, raw) {
		t.Fatal("T12_WRAPPER_INPUT_CHANGED")
	}
	actual, err := llwrFairnessRead(target)
	if err != nil || !bytes.Equal(actual, output) {
		t.Fatal("T12_WRAPPER_OUTPUT_CHANGED")
	}
}
func TestLLWRBackendFairnessWrapperRejectsWrongRoleAndExtraData(t *testing.T) {
	// DATA codec negative tests only; no monetary/native acceptance claim.
	for _, raw := range [][]byte{[]byte(`{}`), []byte(`{"schema":"wrong"}`),
		[]byte(`{"schema":"cec-llwr-backend-fairness-wrapper-v1","extra":1}`),
		[]byte(`{"schema":"cec-llwr-backend-fairness-wrapper-v1","schema":"wrong"}`)} {
		if _, _, err := llwrFairnessWrap(raw, "/owner-private/wrapper-request.json"); err == nil {
			t.Fatal("T12_WRAPPER_BAD_DATA_ACCEPTED")
		}
	}
	if _, err := llwrHash(hex.EncodeToString([]byte{1})); err == nil {
		t.Fatal("T12_WRAPPER_SHORT_HASH_ACCEPTED")
	}
}

func TestLLWRBackendFairnessRAMSignerBoundsAndPublicBinding(t *testing.T) {
	seeds := make([]byte, 128)
	defer func() {
		for i := range seeds {
			seeds[i] = 0
		}
	}()
	public := make([]string, 4)
	for i := 0; i < 4; i++ {
		for j := 0; j < 32; j++ {
			seeds[i*32+j] = byte(i + 1)
		}
		key := stded25519.NewKeyFromSeed(seeds[i*32 : (i+1)*32])
		public[i] = hex.EncodeToString(key[32:])
		for j := range key {
			key[j] = 0
		}
	}
	keys, err := llwrFairnessNativeKeys(seeds, public)
	if err != nil || len(keys) != 4 {
		t.Fatal("T12_RAM_SIGNER_POSITIVE")
	}
	llwrFairnessClearKeys(keys)
	if len(keys) != 0 {
		t.Fatal("T12_RAM_SIGNER_CLEAR")
	}
	for _, bad := range [][]byte{seeds[:127], append(append([]byte{}, seeds...), 0)} {
		if _, err := llwrFairnessNativeKeys(bad, public); err == nil {
			t.Fatal("T12_RAM_SIGNER_BAD_BOUND_ACCEPTED")
		}
	}
	wrong := append([]string{}, public...)
	wrong[0] = public[1]
	if _, err := llwrFairnessNativeKeys(seeds, wrong); err == nil {
		t.Fatal("T12_RAM_SIGNER_WRONG_PUBLIC_ACCEPTED")
	}
	if _, err := llwrFairnessNativeKeys(seeds, public[:3]); err == nil {
		t.Fatal("T12_RAM_SIGNER_SHORT_ROSTER_ACCEPTED")
	}
}

func TestLLWRBackendFairnessFreshV2V3GenesisRoles(t *testing.T) {
	// Genesis DATA/codec compatibility only; Rust independently verifies CEC.
	root := t.TempDir()
	validators, keys := llwrKeys()
	defer llwrFairnessClearKeys(keys)
	public := make([]string, 4)
	members := make([]map[string]interface{}, 4)
	for i, v := range validators {
		public[i] = hex.EncodeToString(v.PubKey.Bytes())
		members[i] = map[string]interface{}{"cec_public_key_hex": public[i], "comet_public_key_hex": public[i], "transport_peer_id": "fixture-only"}
	}
	config := hex.EncodeToString(bytes.Repeat([]byte{9}, 32))
	descriptor := map[string]interface{}{"schema_version": "cec-network-descriptor-v2", "recovery_contract": "cec-recovery-convergence-v2", "protocol_version": 0, "epoch": 0, "network_nonce_hex": hex.EncodeToString(bytes.Repeat([]byte{8}, 32)), "mode": "cec", "profile_id_hex": hex.EncodeToString(bytes.Repeat([]byte{7}, 32)), "fixed_fee_atomic": "1", "consensus_limits": map[string]interface{}{}, "roster": members}
	request := func(d map[string]interface{}, rows []llwrScheduleRow) []byte {
		encoded, _ := json.Marshal(d)
		app, _ := json.Marshal(llwrFairnessApp{Schema: "cec-engine-app-state-v0", Descriptor: hex.EncodeToString(encoded), Config: config, Profile: "00", Metadata: "00", Bundles: "00"})
		raw, _ := json.Marshal(llwrFairnessRequest{Schema: "cec-llwr-backend-fairness-wrapper-v1", Output: filepath.Join(root, "engine-genesis.json"), ChainID: "cec0-" + config[:40], AppHash: config, AppState: app, NativePublic: public, EmptyPrefixRows: rows})
		return raw
	}
	path := filepath.Join(root, "request.json")
	for _, selected := range []struct{ version, contract string }{
		{"cec-network-descriptor-v2", ""},
		{"cec-network-descriptor-v3", "cec-frozen-native-swaps-v1"},
		{"cec-network-descriptor-v3", "cec-frozen-native-swaps-v1.1"},
	} {
		version := selected.version
		descriptor["schema_version"] = version
		if version == "cec-network-descriptor-v3" {
			descriptor["swap_contract"] = selected.contract
			descriptor["swap_fee_policy_id_hex"] = config
		}
		raw := request(descriptor, nil)
		encoded, target, err := llwrFairnessWrap(raw, path)
		if err != nil || target != filepath.Join(root, "engine-genesis.json") {
			t.Fatal("fresh genesis descriptor rejected", version, err)
		}
		genesis, _, err := loadGenesis(encoded)
		if err != nil {
			t.Fatal(err)
		}
		var app llwrFairnessApp
		if llwrDecode(genesis.AppState, &app) != nil {
			t.Fatal("app state changed")
		}
		expected, _ := json.Marshal(descriptor)
		decoded, err := hex.DecodeString(app.Descriptor)
		if err != nil || !bytes.Equal(decoded, expected) {
			t.Fatal("descriptor version/bytes changed")
		}
		if !genesis.GenesisTime.Equal(time.Unix(1700000000, 0).UTC()) {
			t.Fatal("legacy genesis timestamp changed")
		}
	}
	for _, mutate := range []func(map[string]interface{}){func(d map[string]interface{}) { delete(d, "swap_contract") }, func(d map[string]interface{}) { delete(d, "swap_fee_policy_id_hex") }, func(d map[string]interface{}) { d["swap_contract"] = "wrong" }, func(d map[string]interface{}) { d["swap_contract"] = "cec-frozen-native-swaps-v1.2" }, func(d map[string]interface{}) { d["swap_fee_policy_id_hex"] = "00" }, func(d map[string]interface{}) { d["schema_version"] = "cec-network-descriptor-v2" }, func(d map[string]interface{}) { d["schema_version"] = "cec-network-descriptor-v4" }} {
		raw, _ := json.Marshal(descriptor)
		var bad map[string]interface{}
		json.Unmarshal(raw, &bad)
		mutate(bad)
		if _, _, err := llwrFairnessWrap(request(bad, nil), path); err == nil {
			t.Fatal("invalid descriptor accepted")
		}
	}
	rows := []llwrScheduleRow{{Schema: "cec-llwr-signed-schedule-row-v1", Height: 1, HeaderAppHashHex: config, PostAppHashHex: config, EntriesHex: []string{}}, {Schema: "cec-llwr-signed-schedule-row-v1", Height: 2, HeaderAppHashHex: config, PostAppHashHex: config, EntriesHex: []string{}}}
	if _, _, err := llwrFairnessWrap(request(descriptor, rows), path); err == nil {
		t.Fatal("legacy height-only prefix accepted for v3")
	}
	delete(descriptor, "swap_contract")
	delete(descriptor, "swap_fee_policy_id_hex")
	descriptor["schema_version"] = "cec-network-descriptor-v2"
	if _, _, err := llwrFairnessWrap(request(descriptor, rows), path); err != nil {
		t.Fatal("legacy v2 prefix changed", err)
	}
}

func TestS2BoundedSignedTimestampSchedules(t *testing.T) {
	// Native signatures/times and finite schedules only. No CEC monetary claim.
	validators, keys := llwrKeys()
	defer llwrFairnessClearKeys(keys)
	params := types.DefaultConsensusParams()
	params.Block.MaxBytes = 32 * 1024 * 1024
	params.ABCI.VoteExtensionsEnableHeight = 0
	initial := bytes.Repeat([]byte{1}, 32)
	genesis := &types.GenesisDoc{GenesisTime: time.Unix(1700000000, 0).UTC(), ChainID: "s2-timestamped-native-component", InitialHeight: 1, ConsensusParams: params, Validators: validators, AppHash: initial, AppState: json.RawMessage(`{}`)}
	encoded, err := cmtjson.Marshal(genesis)
	if err != nil {
		t.Fatal(err)
	}
	checked, roster, err := loadGenesis(encoded)
	if err != nil {
		t.Fatal(err)
	}
	times := []time.Time{genesis.GenesisTime, time.Unix(1700000000, 1).UTC(), time.Unix(1700000000, 999999999).UTC(), time.Unix(1700000001, 0).UTC(), time.Unix(1700000055, 500).UTC(), time.Unix(1700000060, 0).UTC()}
	rows := make([]llwrScheduleRow, 6)
	for i := range rows {
		rows[i] = llwrScheduleRow{Schema: "cec-llwr-signed-schedule-row-v1", Height: int64(i + 1), HeaderAppHashHex: hex.EncodeToString(initial), PostAppHashHex: hex.EncodeToString(initial), EntriesHex: []string{}}
	}
	prefix := func(raw []byte, height int64) nativePrefix {
		return llwrSuffixPrefix(t, raw, height)
	}
	for count := 1; count <= 6; count++ {
		root := t.TempDir()
		path := filepath.Join(root, "genesis.json")
		directory := filepath.Join(root, "blocks")
		if llwrWrite(path, encoded) != nil || os.Mkdir(directory, 0700) != nil {
			t.Fatal("schedule storage")
		}
		if _, err := llwrBuildBlocksWithTimes(checked, roster, keys, rows[:count], times[:count], directory); err != nil {
			t.Fatal(count, err)
		}
		var full bytes.Buffer
		if err := runFrom(path, digest(encoded), directory, int64(count), nil, &full); err != nil {
			t.Fatal(count, err)
		}
		tip := prefix(full.Bytes(), int64(count))
		if tip.TimeSeconds != times[count-1].Unix() || tip.TimeNanos != int32(times[count-1].Nanosecond()) {
			t.Fatal("exact scheduled time changed")
		}
		if count > 1 {
			first := prefix(full.Bytes(), int64(count-1))
			var suffix bytes.Buffer
			if err := runFrom(path, digest(encoded), directory, int64(count), &first, &suffix); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(prefix(suffix.Bytes(), int64(count)), tip) {
				t.Fatal("signed suffix timestamp differs")
			}
		}
	}
	for _, bad := range [][]time.Time{times[:0], append(append([]time.Time{}, times...), times[5].Add(time.Second)), {times[0], times[0]}, {times[0].Add(time.Nanosecond)}, {times[0], time.Unix(-1, 0).UTC()}, {times[0], time.Unix(253402300800, 0).UTC()}} {
		root := t.TempDir()
		if _, err := llwrBuildBlocksWithTimes(checked, roster, keys, rows[:min(len(bad), 6)], bad, root); err == nil {
			t.Fatal("invalid time schedule accepted")
		}
		files, _ := os.ReadDir(root)
		if len(files) != 0 {
			t.Fatal("invalid schedule published before validation")
		}
	}
}

// Separate explicit v3 signed-packet role. Post-state hashes and CEC entry
// validity remain the CEC driver's responsibility; native replay authenticates
// the exact offered bytes and consensus clocks here.
type llwrSwapSignedRow struct {
	Schema           string   `json:"schema"`
	Height           int64    `json:"height"`
	HeaderAppHashHex string   `json:"header_app_hash_hex"`
	PostAppHashHex   string   `json:"post_app_hash_hex"`
	EntriesHex       []string `json:"entries_hex"`
	Seconds          *int64   `json:"time_seconds"`
	Nanos            *int32   `json:"time_nanos"`
}
type llwrSwapSignedRequest struct {
	Schema       string              `json:"schema"`
	Genesis      string              `json:"engine_genesis_file"`
	GenesisSHA   string              `json:"engine_genesis_sha256"`
	Output       string              `json:"output_directory"`
	NativePublic []string            `json:"native_public_keys_hex"`
	Rows         []llwrSwapSignedRow `json:"rows"`
}

func llwrSwapSignedPacket(raw []byte, requestPath string, seedInput io.Reader) error {
	return llwrSignedPacketForRole(raw, requestPath, seedInput, "cec-network-descriptor-v3")
}

// The ordinary compatibility fixture shares bounded signing, never widens the
// established swap-only fixture entry point.
func llwrSignedPacketForRole(raw []byte, requestPath string, seedInput io.Reader, expectedRole string) error {
	var request llwrSwapSignedRequest
	if llwrDecode(raw, &request) != nil || request.Schema != "cec-swap-signed-prefix-request-v1" || len(request.Rows) < 1 || len(request.Rows) > 6 ||
		request.Genesis != filepath.Join(filepath.Dir(requestPath), "engine-genesis.json") || request.Output == request.Genesis ||
		filepath.Dir(request.Output) != filepath.Dir(requestPath) || llwrCanonical(request.Output, true) != nil {
		return errors.New("S2_SIGNED_REQUEST")
	}
	if _, err := os.Lstat(request.Output); !os.IsNotExist(err) {
		return errors.New("S2_SIGNED_FRESH_OUTPUT")
	}
	parent, err := os.Lstat(filepath.Dir(request.Output))
	if err != nil || !parent.IsDir() || parent.Mode().Perm() != 0700 {
		return errors.New("S2_SIGNED_PRIVATE_DIRECTORY")
	}
	owner, ok := parent.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Getuid()) {
		return errors.New("S2_SIGNED_DIRECTORY_OWNER")
	}
	genesisRaw, err := llwrFairnessRead(request.Genesis)
	if err != nil || digest(genesisRaw) != request.GenesisSHA {
		return errors.New("S2_SIGNED_GENESIS_PIN")
	}
	genesis, roster, err := loadGenesis(genesisRaw)
	if err != nil {
		return errors.New("S2_SIGNED_GENESIS")
	}
	var app llwrFairnessApp
	if llwrDecode(genesis.AppState, &app) != nil {
		return errors.New("S2_SIGNED_APP")
	}
	descriptor, err := llwrHex(app.Descriptor, 1024*1024)
	if err != nil {
		return errors.New("S2_SIGNED_DESCRIPTOR")
	}
	var role map[string]interface{}
	if json.Unmarshal(descriptor, &role) != nil || role["schema_version"] != expectedRole {
		return errors.New("S2_SIGNED_V3_ROLE")
	}
	// Reuse strict fresh-wrapper binding; require exact existing genesis bytes,
	// including its native roster, consensus parameters and initial timestamp.
	wrapped, err := json.Marshal(llwrFairnessRequest{Schema: "cec-llwr-backend-fairness-wrapper-v1", Output: request.Genesis, ChainID: genesis.ChainID, AppHash: hex.EncodeToString(genesis.AppHash), AppState: genesis.AppState, NativePublic: request.NativePublic})
	if err != nil {
		return errors.New("S2_SIGNED_GENESIS")
	}
	canonical, _, err := llwrFairnessWrap(wrapped, requestPath)
	if err != nil || !bytes.Equal(canonical, genesisRaw) {
		return errors.New("S2_SIGNED_GENESIS_BINDING")
	}
	rows := make([]llwrScheduleRow, len(request.Rows))
	times := make([]time.Time, len(rows))
	previous := hex.EncodeToString(genesis.AppHash)
	for i, row := range request.Rows {
		if row.Schema != "cec-swap-signed-schedule-row-v1" || row.Height != int64(i+1) || row.HeaderAppHashHex != previous ||
			row.Seconds == nil || row.Nanos == nil || *row.Seconds < 0 || *row.Seconds > 253402300799 || *row.Nanos < 0 || *row.Nanos >= 1000000000 || len(row.EntriesHex) > 16 {
			return errors.New("S2_SIGNED_ROW")
		}
		if _, err := llwrHash(row.PostAppHashHex); err != nil {
			return errors.New("S2_SIGNED_ROW_HASH")
		}
		for _, entry := range row.EntriesHex {
			value, err := llwrHex(entry, 512*1024)
			if err != nil || len(value) == 0 {
				return errors.New("S2_SIGNED_ENTRY")
			}
		}
		times[i] = time.Unix(*row.Seconds, int64(*row.Nanos)).UTC()
		if (i == 0 && !times[i].Equal(genesis.GenesisTime)) || (i > 0 && !times[i].After(times[i-1])) ||
			(i == len(rows)-1 && *row.Seconds == 253402300799 && *row.Nanos == 999999999) {
			return errors.New("S2_SIGNED_TIME")
		}
		rows[i] = llwrScheduleRow{Schema: "cec-llwr-signed-schedule-row-v1", Height: row.Height, HeaderAppHashHex: row.HeaderAppHashHex, PostAppHashHex: row.PostAppHashHex, EntriesHex: row.EntriesHex}
		previous = row.PostAppHashHex
	}
	seeds, err := io.ReadAll(io.LimitReader(seedInput, 129))
	defer func() {
		for i := range seeds {
			seeds[i] = 0
		}
	}()
	if err != nil || len(seeds) != 128 {
		return errors.New("S2_SIGNED_RAM_SEED_BOUND")
	}
	keys, err := llwrFairnessNativeKeys(seeds, request.NativePublic)
	if err != nil {
		return err
	}
	defer llwrFairnessClearKeys(keys)
	if err := os.Mkdir(request.Output, 0700); err != nil {
		return errors.New("S2_SIGNED_OUTPUT_CREATE")
	}
	manifest, err := llwrBuildBlocksWithTimes(genesis, roster, keys, rows, times, request.Output)
	if err != nil {
		return errors.New("S2_SIGNED_BUILD")
	}
	var verified bytes.Buffer
	if runFrom(request.Genesis, request.GenesisSHA, request.Output, int64(len(rows)), nil, &verified) != nil {
		return errors.New("S2_SIGNED_NATIVE_VERIFICATION")
	}
	manifest["schema"] = "cec-swap-signed-native-prefix-fixture-v1"
	manifest["status"] = "NATIVE_SIGNED_VERIFIED_CEC_NOT_EVALUATED"
	manifest["request_sha256"] = digest(raw)
	manifest["engine_genesis_sha256"] = request.GenesisSHA
	manifest["request_builder_source_sha256"] = digest(llwrFairnessBuilderSource)
	manifest["authenticated_prefix_stream_sha256"] = digest(verified.Bytes())
	encoded, err := json.Marshal(manifest)
	if err != nil || llwrWrite(filepath.Join(request.Output, "signed-swap-prefix-manifest.json"), encoded) != nil {
		return errors.New("S2_SIGNED_MANIFEST")
	}
	for _, path := range []string{request.Output, filepath.Dir(request.Output)} {
		f, err := os.Open(path)
		if err != nil {
			return errors.New("S2_SIGNED_DIRECTORY")
		}
		err = f.Sync()
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			return errors.New("S2_SIGNED_DIRECTORY_SYNC")
		}
	}
	again, err := llwrFairnessRead(request.Genesis)
	if err != nil || !bytes.Equal(again, genesisRaw) {
		return errors.New("S2_SIGNED_GENESIS_CHANGED")
	}
	return nil
}

func TestLLWRBackendFairnessSignedSwapReplayFixture(t *testing.T) {
	llwrSignedFixtureFromRequest(t, "cec-network-descriptor-v3")
}
func TestPhase3OrdinarySignedReplayFixture(t *testing.T) {
	llwrSignedFixtureFromRequest(t, "cec-network-descriptor-v2")
}
func llwrSignedFixtureFromRequest(t *testing.T, expectedRole string) {
	path := os.Getenv("CEC_S2_SIGNED_REPLAY_REQUEST")
	if path == "" {
		t.Skip("explicit private signed-v3 request absent")
	}
	if digest(llwrFairnessBuilderSource) != os.Getenv("CEC_S2_SIGNED_REPLAY_SOURCE_SHA256") {
		t.Fatal("S2_SIGNED_SOURCE_PIN")
	}
	raw, err := llwrFairnessRead(path)
	if err != nil || digest(raw) != os.Getenv("CEC_S2_SIGNED_REPLAY_REQUEST_SHA256") {
		t.Fatal("S2_SIGNED_REQUEST_PIN")
	}
	if err := llwrSignedPacketForRole(raw, path, os.Stdin, expectedRole); err != nil {
		t.Fatal(err.Error())
	}
	again, err := llwrFairnessRead(path)
	if err != nil || !bytes.Equal(again, raw) {
		t.Fatal("S2_SIGNED_REQUEST_CHANGED")
	}
}

func TestS2SignedRequestRoleAndNativePacket(t *testing.T) {
	validators, keys := llwrKeys()
	defer llwrFairnessClearKeys(keys)
	seeds := make([]byte, 0, 128)
	defer func() {
		for i := range seeds {
			seeds[i] = 0
		}
	}()
	public := make([]string, 4)
	members := make([]map[string]interface{}, 4)
	for i, v := range validators {
		public[i] = hex.EncodeToString(v.PubKey.Bytes())
		seeds = append(seeds, keys[string(v.Address)][:32]...)
		members[i] = map[string]interface{}{"cec_public_key_hex": public[i], "comet_public_key_hex": public[i], "transport_peer_id": "fixture-only"}
	}
	config := hex.EncodeToString(bytes.Repeat([]byte{9}, 32))
	fixture := func(version string) (llwrSwapSignedRequest, string) {
		root := t.TempDir()
		if os.Chmod(root, 0700) != nil {
			t.Fatal("fixture private directory")
		}
		path := filepath.Join(root, "signed-request.json")
		d := map[string]interface{}{"schema_version": version, "recovery_contract": "cec-recovery-convergence-v2", "protocol_version": 0, "epoch": 0, "network_nonce_hex": config, "mode": "cec", "profile_id_hex": config, "fixed_fee_atomic": "1", "consensus_limits": map[string]interface{}{}, "roster": members}
		if version == "cec-network-descriptor-v3" {
			d["swap_contract"] = "cec-frozen-native-swaps-v1"
			d["swap_fee_policy_id_hex"] = config
		}
		desc, _ := json.Marshal(d)
		app, _ := json.Marshal(llwrFairnessApp{Schema: "cec-engine-app-state-v0", Descriptor: hex.EncodeToString(desc), Config: config, Profile: "00", Metadata: "00", Bundles: "00"})
		wrap, _ := json.Marshal(llwrFairnessRequest{Schema: "cec-llwr-backend-fairness-wrapper-v1", Output: filepath.Join(root, "engine-genesis.json"), ChainID: "cec0-" + config[:40], AppHash: config, AppState: app, NativePublic: public})
		genesis, target, err := llwrFairnessWrap(wrap, path)
		if err != nil || llwrWrite(target, genesis) != nil {
			t.Fatal("fixture genesis")
		}
		rows := make([]llwrSwapSignedRow, 6)
		for i := range rows {
			sec, nano := int64(1700000000), int32(i)
			rows[i] = llwrSwapSignedRow{Schema: "cec-swap-signed-schedule-row-v1", Height: int64(i + 1), HeaderAppHashHex: config, PostAppHashHex: config, EntriesHex: []string{"abcd"}, Seconds: &sec, Nanos: &nano}
		}
		return llwrSwapSignedRequest{Schema: "cec-swap-signed-prefix-request-v1", Genesis: target, GenesisSHA: digest(genesis), Output: filepath.Join(root, "signed-blocks"), NativePublic: public, Rows: rows}, path
	}
	request, path := fixture("cec-network-descriptor-v3")
	raw, _ := json.Marshal(request)
	if err := llwrSwapSignedPacket(raw, path, bytes.NewReader(seeds)); err != nil {
		t.Fatal(err)
	}
	if err := llwrSwapSignedPacket(raw, path, bytes.NewReader(seeds)); err == nil {
		t.Fatal("existing output accepted")
	}
	manifest, err := llwrFairnessRead(filepath.Join(request.Output, "signed-swap-prefix-manifest.json"))
	if err != nil || !bytes.Contains(manifest, []byte("NATIVE_SIGNED_VERIFIED_CEC_NOT_EVALUATED")) {
		t.Fatal("manifest role")
	}
	var commit types.SignedHeader
	commitRaw, err := llwrFairnessRead(filepath.Join(request.Output, "commit-6.json"))
	var envelope struct {
		SignedHeader types.SignedHeader `json:"signed_header"`
		Canonical    bool               `json:"canonical"`
	}
	if err != nil || cmtjson.Unmarshal(commitRaw, &envelope) != nil {
		t.Fatal("commit read")
	}
	commit = envelope.SignedHeader
	if !commit.Commit.Signatures[0].Timestamp.Equal(time.Unix(1700000000, 6).UTC()) {
		t.Fatal("terminal canonical +1ns")
	}
	cases := []func(*llwrSwapSignedRequest){
		func(r *llwrSwapSignedRequest) { r.Rows = nil },
		func(r *llwrSwapSignedRequest) { r.Rows = append(r.Rows, r.Rows[5]) },
		func(r *llwrSwapSignedRequest) { r.Rows[0].Seconds = nil },
		func(r *llwrSwapSignedRequest) { v := int32(1000000000); r.Rows[0].Nanos = &v },
		func(r *llwrSwapSignedRequest) { r.Rows[1].Nanos = r.Rows[0].Nanos },
		func(r *llwrSwapSignedRequest) {
			r.Rows[1].HeaderAppHashHex = hex.EncodeToString(bytes.Repeat([]byte{1}, 32))
		},
		func(r *llwrSwapSignedRequest) { r.Rows[0].EntriesHex = []string{"AB"} },
		func(r *llwrSwapSignedRequest) { r.GenesisSHA = hex.EncodeToString(bytes.Repeat([]byte{1}, 32)) },
		func(r *llwrSwapSignedRequest) { r.NativePublic = []string{} },
	}
	for i, mutate := range cases {
		r, p := fixture("cec-network-descriptor-v3")
		mutate(&r)
		data, _ := json.Marshal(r)
		if llwrSwapSignedPacket(data, p, bytes.NewReader(seeds)) == nil {
			t.Fatal("negative request", i)
		}
		if _, err := os.Lstat(r.Output); !os.IsNotExist(err) {
			t.Fatal("invalid request published", i)
		}
	}
	for _, count := range []int{0, 127, 129} {
		r, p := fixture("cec-network-descriptor-v3")
		data, _ := json.Marshal(r)
		if llwrSwapSignedPacket(data, p, bytes.NewReader(make([]byte, count))) == nil {
			t.Fatal("seed frame", count)
		}
		if _, err := os.Lstat(r.Output); !os.IsNotExist(err) {
			t.Fatal("invalid seeds published")
		}
	}
	r, p := fixture("cec-network-descriptor-v2")
	data, _ := json.Marshal(r)
	if llwrSwapSignedPacket(data, p, bytes.NewReader(seeds)) == nil {
		t.Fatal("legacy role relabeled")
	}
	if err := llwrSignedPacketForRole(data, p, bytes.NewReader(seeds), "cec-network-descriptor-v2"); err != nil {
		t.Fatal("ordinary compatibility packet", err)
	}
}
