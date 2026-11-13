package main

// Test-only interactive signed history. Private seeds arrive over stdin and are
// never serialized; CEC evaluates each returned exact block hash before sending
// the next application hash. This fixture does not establish CEC economics.
import (
	"bufio"
	"bytes"
	stded "crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"
	cmted "github.com/cometbft/cometbft/crypto/ed25519"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	rpctypes "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/state"
	"github.com/cometbft/cometbft/types"
)

const s03InputLimit = 2 * 1024 * 1024

type s03InitRequest struct {
	// Test-only initial time for a recent SystemClock caller fixture. Omission
	// preserves every historical signed fixture's exact 100s/123ns binding.
	InitialSeconds *int64 `json:"initial_seconds,omitempty"`
	InitialNanos   int32  `json:"initial_nanos,omitempty"`
	Op             string `json:"op"`
	ChainID        string `json:"chain_id"`
	AppStateHex    string `json:"app_state_hex"`
	AppHashHex     string `json:"app_hash_hex"`
	Validators     []struct {
		SeedHex string `json:"seed_hex"`
		Power   int64  `json:"power"`
	} `json:"validators"`
}

type s03BlockRequest struct {
	Op               string   `json:"op"`
	Height           int64    `json:"height"`
	HeaderAppHashHex string   `json:"header_app_hash_hex"`
	EntriesHex       []string `json:"entries_hex"`
}

type s03Fixture struct {
	root, genesisSHA string
	genesis          *types.GenesisDoc
	roster           *types.ValidatorSet
	keys             map[string]cmted.PrivKey
	height           int64
	previousID       types.BlockID
	previousCommit   *types.Commit
	previousResults  []byte
}

func (f *s03Fixture) clearKeys() {
	for _, key := range f.keys {
		clear(key)
	}
}

func (f *s03Fixture) init(raw []byte) (interface{}, error) {
	var request s03InitRequest
	if f.genesis != nil || llwrDecode(raw, &request) != nil || len(request.Validators) != 4 || request.ChainID == "" || len(request.ChainID) > 50 {
		return nil, errors.New("S03_INIT_SHAPE")
	}
	defer func() {
		for i := range request.Validators {
			request.Validators[i].SeedHex = ""
		}
	}()
	app, err := llwrHex(request.AppStateHex, s03InputLimit/2)
	if err != nil || !json.Valid(app) {
		return nil, errors.New("S03_APP_STATE")
	}
	initial, err := llwrHash(request.AppHashHex)
	if err != nil {
		return nil, errors.New("S03_INITIAL_HASH")
	}
	validators := make([]types.GenesisValidator, 4)
	public := make([]string, 4)
	powers := make([]int64, 4)
	f.keys = make(map[string]cmted.PrivKey, 4)
	var total int64
	for i, validator := range request.Validators {
		seed, err := llwrHex(validator.SeedHex, 32)
		if err != nil || len(seed) != 32 || validator.Power < 1 || validator.Power > types.MaxTotalVotingPower-total {
			clear(seed)
			return nil, errors.New("S03_VALIDATOR_SHAPE")
		}
		key := cmted.PrivKey(stded.NewKeyFromSeed(seed))
		clear(seed)
		address := string(key.PubKey().Address())
		if _, exists := f.keys[address]; exists {
			clear(key)
			return nil, errors.New("S03_DUPLICATE_VALIDATOR")
		}
		f.keys[address] = key
		total += validator.Power
		validators[i] = types.GenesisValidator{Address: key.PubKey().Address(), PubKey: key.PubKey(), Power: validator.Power}
		public[i], powers[i] = hex.EncodeToString(key.PubKey().Bytes()), validator.Power
	}
	params := types.DefaultConsensusParams()
	params.Block.MaxBytes = 32 * 1024 * 1024
	params.ABCI.VoteExtensionsEnableHeight = 0
	initialTime := time.Unix(100, 123).UTC()
	if request.InitialSeconds != nil {
		if *request.InitialSeconds < 0 || *request.InitialSeconds > 253402300799 || request.InitialNanos < 0 || request.InitialNanos >= 1000000000 {
			return nil, errors.New("S03_INITIAL_TIME")
		}
		initialTime = time.Unix(*request.InitialSeconds, int64(request.InitialNanos)).UTC()
	} else if request.InitialNanos != 0 {
		return nil, errors.New("S03_INITIAL_TIME")
	}
	genesis := &types.GenesisDoc{GenesisTime: initialTime, ChainID: request.ChainID, InitialHeight: 1, ConsensusParams: params, Validators: validators, AppHash: initial, AppState: app}
	encoded, err := cmtjson.Marshal(genesis)
	if err != nil {
		return nil, errors.New("S03_GENESIS_ENCODING")
	}
	f.genesis, f.roster, err = loadGenesis(encoded)
	if err != nil {
		return nil, errors.New("S03_GENESIS_VALIDATION")
	}
	rosterRaw, err := json.Marshal(map[string]interface{}{"schema": "cec-swaps-s03-native-roster-v1", "public_keys_hex": public, "powers": powers, "fixture_only": true})
	if err != nil || llwrWrite(filepath.Join(f.root, "native-roster.json"), rosterRaw) != nil || llwrWrite(filepath.Join(f.root, "engine-genesis.json"), encoded) != nil || os.Mkdir(filepath.Join(f.root, "blocks"), 0700) != nil {
		return nil, errors.New("S03_GENESIS_STORAGE")
	}
	f.genesisSHA = digest(encoded)
	f.previousCommit, f.previousResults = &types.Commit{}, types.NewResults(nil).Hash()
	return map[string]interface{}{"op": "init", "genesis_sha256": f.genesisSHA}, nil
}

func (f *s03Fixture) block(raw []byte) (interface{}, error) {
	var request s03BlockRequest
	if f.genesis == nil || llwrDecode(raw, &request) != nil || request.Height != f.height+1 || request.Height > 16 || len(request.EntriesHex) > 16 {
		return nil, errors.New("S03_BLOCK_SHAPE")
	}
	appHash, err := llwrHash(request.HeaderAppHashHex)
	if err != nil || (f.height == 0 && !bytes.Equal(appHash, f.genesis.AppHash)) {
		return nil, errors.New("S03_HEADER_APP_HASH")
	}
	txs := make([]types.Tx, len(request.EntriesHex))
	results := make([]*abci.ExecTxResult, len(txs))
	for i, encoded := range request.EntriesHex {
		txs[i], err = llwrHex(encoded, 512*1024)
		if err != nil || len(txs[i]) == 0 {
			return nil, errors.New("S03_ENTRY_SHAPE")
		}
		results[i] = &abci.ExecTxResult{}
	}
	block := types.MakeBlock(request.Height, txs, f.previousCommit, nil)
	block.ChainID, block.Version.App = f.genesis.ChainID, f.genesis.ConsensusParams.Version.App
	block.Time = f.genesis.GenesisTime
	if request.Height > 1 {
		block.Time, err = state.MedianTime(f.previousCommit, f.roster)
		if err != nil {
			return nil, errors.New("S03_MEDIAN_TIME")
		}
	}
	block.LastBlockID, block.AppHash = f.previousID, appHash
	block.ValidatorsHash, block.NextValidatorsHash = f.roster.Hash(), f.roster.Hash()
	block.ConsensusHash, block.LastResultsHash = f.genesis.ConsensusParams.Hash(), f.previousResults
	block.ProposerAddress = f.roster.Validators[0].Address
	if block.ValidateBasic() != nil || int64(block.Size()) > f.genesis.ConsensusParams.Block.MaxBytes {
		return nil, errors.New("S03_BLOCK_VALIDATION")
	}
	parts, err := block.MakePartSet(types.BlockPartSizeBytes)
	if err != nil {
		return nil, errors.New("S03_PART_SET")
	}
	id := types.BlockID{Hash: block.Hash(), PartSetHeader: parts.Header()}
	commit, err := llwrCommit(f.genesis.ChainID, request.Height, id, f.roster, f.keys, block.Time.Add(time.Second))
	if err != nil {
		return nil, errors.New("S03_SIGNING")
	}
	objects := []struct {
		name  string
		value interface{}
	}{
		{fmt.Sprintf("block-%d.json", request.Height), rpctypes.ResultBlock{BlockID: id, Block: block}},
		{fmt.Sprintf("commit-%d.json", request.Height), rpctypes.ResultCommit{SignedHeader: types.SignedHeader{Header: &block.Header, Commit: commit}, CanonicalCommit: true}},
	}
	for _, object := range objects {
		encoded, err := cmtjson.Marshal(object.value)
		if err != nil || int64(len(encoded)) > maxFileBytes || llwrWrite(filepath.Join(f.root, "blocks", object.name), encoded) != nil {
			return nil, errors.New("S03_BLOCK_STORAGE")
		}
	}
	f.height, f.previousID, f.previousCommit, f.previousResults = request.Height, id, commit, types.NewResults(results).Hash()
	return map[string]interface{}{"op": "block", "height": request.Height, "block_hash_hex": hex.EncodeToString(id.Hash), "time_seconds": block.Time.Unix(), "time_nanos": block.Time.Nanosecond()}, nil
}

func (f *s03Fixture) finish(t *testing.T, raw []byte) (interface{}, error) {
	var request struct {
		Op string `json:"op"`
	}
	if llwrDecode(raw, &request) != nil || f.height < 2 {
		return nil, errors.New("S03_FINISH_SHAPE")
	}
	var full, suffix bytes.Buffer
	genesis, blocks := filepath.Join(f.root, "engine-genesis.json"), filepath.Join(f.root, "blocks")
	if runFrom(genesis, f.genesisSHA, blocks, f.height, nil, &full) != nil {
		return nil, errors.New("S03_NATIVE_FULL_VERIFICATION")
	}
	prefix := llwrSuffixPrefix(t, full.Bytes(), f.height-1)
	if runFrom(genesis, f.genesisSHA, blocks, f.height, &prefix, &suffix) != nil {
		return nil, errors.New("S03_NATIVE_SUFFIX_VERIFICATION")
	}
	last := llwrSuffixPrefix(t, full.Bytes(), f.height)
	if !reflect.DeepEqual(last, llwrSuffixPrefix(t, suffix.Bytes(), f.height)) {
		return nil, errors.New("S03_NATIVE_SUFFIX_MISMATCH")
	}
	return map[string]interface{}{"op": "finish", "prefix": last}, nil
}

func s03RunFixture(t *testing.T, root string, input io.Reader, output io.Writer) error {
	t.Helper()
	if llwrCanonical(root, false) != nil {
		return errors.New("S03_ROOT_PATH")
	}
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("S03_ROOT_MODE")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	entries, err := os.ReadDir(root)
	if !ok || owner.Uid != uint32(os.Getuid()) || err != nil || len(entries) != 0 {
		return errors.New("S03_ROOT_FRESH_OWNER_REQUIRED")
	}
	fixture := s03Fixture{root: root}
	defer fixture.clearKeys()
	scanner := bufio.NewScanner(io.LimitReader(input, s03InputLimit+1))
	scanner.Buffer(make([]byte, 4096), s03InputLimit+1)
	total := 0
	for scanner.Scan() {
		raw := scanner.Bytes()
		total += len(raw) + 1
		if total > s03InputLimit {
			clear(raw)
			return errors.New("S03_INPUT_BOUND")
		}
		var request struct {
			Op string `json:"op"`
		}
		if json.Unmarshal(raw, &request) != nil {
			clear(raw)
			return errors.New("S03_REQUEST_JSON")
		}
		var response interface{}
		switch request.Op {
		case "init":
			response, err = fixture.init(raw)
		case "block":
			response, err = fixture.block(raw)
		case "finish":
			response, err = fixture.finish(t, raw)
		default:
			err = errors.New("S03_REQUEST_OPERATION")
		}
		clear(raw)
		if err != nil {
			return err
		}
		encoded, encodeErr := json.Marshal(response)
		if encodeErr != nil {
			return errors.New("S03_RESPONSE_ENCODING")
		}
		if _, err = fmt.Fprintf(output, "S03:%s\n", encoded); err != nil {
			return errors.New("S03_RESPONSE_WRITE")
		}
		if request.Op == "finish" {
			return nil
		}
	}
	return errors.New("S03_INPUT_CLOSED_OR_BOUND")
}

func TestS03SignedSwapFixture(t *testing.T) {
	root := os.Getenv("CEC_SWAPS_S03_SIGNED_ROOT")
	if root == "" {
		t.Skip("explicit fresh public fixture required")
	}
	// Closing the owned child stdin bounds a stalled client without printing its
	// request or letting a test timeout dump private request contents.
	timer := time.AfterFunc(5*time.Minute, func() { _ = os.Stdin.Close() })
	defer timer.Stop()
	if err := s03RunFixture(t, root, os.Stdin, os.Stdout); err != nil {
		t.Fatal(err)
	}
}

func TestS03SignedSwapFixtureProtocol(t *testing.T) {
	var input, output bytes.Buffer
	request := s03InitRequest{Op: "init", ChainID: "s03-native-structural-only", AppStateHex: "7b7d", AppHashHex: strings.Repeat("01", 32)}
	for i := 0; i < 4; i++ {
		seed := make([]byte, 32)
		if _, err := rand.Read(seed); err != nil {
			t.Fatal("structural seed")
		}
		request.Validators = append(request.Validators, struct {
			SeedHex string `json:"seed_hex"`
			Power   int64  `json:"power"`
		}{hex.EncodeToString(seed), int64(10 + i)})
	}
	encoder := json.NewEncoder(&input)
	if encoder.Encode(request) != nil {
		t.Fatal("structural init encoding")
	}
	for height := int64(1); height <= 4; height++ {
		if encoder.Encode(s03BlockRequest{Op: "block", Height: height, HeaderAppHashHex: strings.Repeat("01", 32), EntriesHex: []string{}}) != nil {
			t.Fatal("structural block encoding")
		}
	}
	if encoder.Encode(map[string]string{"op": "finish"}) != nil {
		t.Fatal("structural finish encoding")
	}
	root := t.TempDir()
	if os.Chmod(root, 0700) != nil {
		t.Fatal("structural root mode")
	}
	if err := s03RunFixture(t, root, &input, &output); err != nil {
		t.Fatal("structural protocol", err)
	}
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 6 {
		t.Fatal("structural response count")
	}
	for i, line := range lines {
		var response struct {
			Op      string       `json:"op"`
			Height  int64        `json:"height"`
			Seconds int64        `json:"time_seconds"`
			Nanos   int32        `json:"time_nanos"`
			Prefix  nativePrefix `json:"prefix"`
		}
		if !strings.HasPrefix(line, "S03:") || json.Unmarshal([]byte(strings.TrimPrefix(line, "S03:")), &response) != nil {
			t.Fatal("structural response shape")
		}
		if i > 0 && i < 5 && (response.Height != int64(i) || response.Seconds != int64(99+i) || response.Nanos != 123) {
			t.Fatal("structural signed clock")
		}
		if i == 5 && (response.Op != "finish" || response.Prefix.Height != 4 || response.Prefix.TimeSeconds != 103 || response.Prefix.TimeNanos != 123) {
			t.Fatal("structural native prefix")
		}
	}
	// Sequence errors stop before any block can be signed or written.
	bad := s03Fixture{genesis: &types.GenesisDoc{}, height: 1}
	if _, err := bad.block([]byte(`{"op":"block","height":3,"header_app_hash_hex":"","entries_hex":[]}`)); err == nil {
		t.Fatal("nonsequential block accepted")
	}
}
