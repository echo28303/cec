package main

// Genesis-wrapper DATA construction, not native/CEC/wallet qualification. No
// signing keys, validator initializer, network client, or block creation.
import (
	"bytes"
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
	"syscall"
	"testing"
	"time"
)

//go:embed llwr_backend_fairness_fixture_test.go
var llwrFairnessBuilderSource []byte

type llwrFairnessRequest struct {
	Schema       string          `json:"schema"`
	Output       string          `json:"output"`
	ChainID      string          `json:"chain_id"`
	AppHash      string          `json:"app_hash_hex"`
	AppState     json.RawMessage `json:"app_state"`
	NativePublic []string        `json:"native_public_keys_hex"`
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
		Schema   string          `json:"schema_version"`
		Contract string          `json:"recovery_contract"`
		Protocol uint32          `json:"protocol_version"`
		Epoch    uint64          `json:"epoch"`
		Nonce    string          `json:"network_nonce_hex"`
		Mode     string          `json:"mode"`
		Profile  string          `json:"profile_id_hex"`
		Fee      string          `json:"fixed_fee_atomic"`
		Limits   json.RawMessage `json:"consensus_limits"`
		Roster   []struct {
			CEC   string `json:"cec_public_key_hex"`
			Comet string `json:"comet_public_key_hex"`
			Peer  string `json:"transport_peer_id"`
		} `json:"roster"`
	}
	if llwrDecode(descriptor, &d) != nil || d.Schema != "cec-network-descriptor-v2" || d.Contract != "cec-recovery-convergence-v2" ||
		d.Protocol != 0 || d.Epoch != 0 || d.Mode != "cec" || d.Fee != "1" || len(d.Roster) != 4 {
		return nil, "", errors.New("T12_WRAPPER_ROSTER")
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
