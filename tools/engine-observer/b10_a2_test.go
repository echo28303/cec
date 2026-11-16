package main

// A2 has one distinct primary and five finite invocation records. No A1 permit
// or private file is consulted. The native descriptor/economics stay unchanged.
import (
	"bufio"
	"bytes"
	stded "crypto/ed25519"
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

	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/types"
)

const b10A2Root = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p7-a2/reserve-01"

var b10A2H22Prefix = b10P3PrefixSelection{b10A2Root, "resume_b10_a2_h22", "same-a2-retained-01-h22-original-capture", b10RetainedSchema, b10RetainedProfile}
var b10A2H26Prefix = b10P3PrefixSelection{b10A2Root, "resume_b10_a2_h26", "same-a2-retained-01-h26-original-withdraw", b10RetainedSchema, b10RetainedProfile}

// The diagnosed continuations select two exact, complete H22 decision sets.
// Invocation04 adds only the verified zero-signature invocation03 restore pair.
func b10A2H22DecisionSequence(path string) (int, error) {
	invocation, err := b10A2InvocationPath(path)
	if err != nil {
		return 0, err
	}
	switch invocation {
	case 3:
		return 24, nil
	case 4:
		return 25, nil
	default:
		return 0, errors.New("B10_A2_H22_INVOCATION")
	}
}

func b10A2ParseH22Request(raw []byte, permit, source string) (b04ResumeRequest, error) {
	var request b04ResumeRequest
	var fields map[string]json.RawMessage
	if llwrDecode(raw, &request) != nil || json.Unmarshal(raw, &fields) != nil || len(fields) != 7 || request.Op != b10A2H22Prefix.operation || request.Purpose != b10A2H22Prefix.purpose || request.Height != 22 || !b10A2Hex(source, 40) || request.SourceCommit != source || !b10A2Hex(permit, 64) || request.PermitSHA != permit || !b10A2Hex(request.GenesisSHA, 64) || !b10A2Hex(request.TipHash, 64) {
		return request, errors.New("B10_A2_H22_REQUEST")
	}
	return request, nil
}

func b10A2ParseH26Request(raw []byte, permit, source string) (b04ResumeRequest, error) {
	var request b04ResumeRequest
	var fields map[string]json.RawMessage
	if llwrDecode(raw, &request) != nil || json.Unmarshal(raw, &fields) != nil || len(fields) != 7 || request.Op != b10A2H26Prefix.operation || request.Purpose != b10A2H26Prefix.purpose || request.Height != 26 || !b10A2Hex(source, 40) || request.SourceCommit != source || !b10A2Hex(permit, 64) || request.PermitSHA != permit || !b10A2Hex(request.GenesisSHA, 64) || !b10A2Hex(request.TipHash, 64) {
		return request, errors.New("B10_A2_H26_REQUEST")
	}
	return request, nil
}

func b10A2BlockPosition(sequence int, height int64, h26 bool) bool {
	if sequence >= 2 && sequence <= 23 {
		return height == int64(sequence-2)
	}
	return h26 && sequence >= 26 && sequence <= 29 && height == int64(sequence-4)
}

func b10A2ResumeH26(f *s03Fixture, raw []byte) (interface{}, error) {
	if f.root != filepath.Join(b10A2Root, "public") || f.genesis != nil || f.keys != nil || f.height != 0 {
		return nil, errors.New("B10_A2_H26_ROOT")
	}
	if sequence, err := b10A2InvocationPath(os.Getenv("CEC_B10_A2_INVOCATION_PATH")); err != nil || sequence != 5 {
		return nil, errors.New("B10_A2_H26_INVOCATION")
	}
	request, err := b10A2ParseH26Request(raw, os.Getenv("CEC_B10_A2_INVOCATION_SHA256"), os.Getenv("CEC_B10_A2_SOURCE_COMMIT"))
	if err != nil {
		return nil, err
	}
	candidate := s03Fixture{root: f.root}
	if err := b10A2CheckInvocation(&candidate, false); err != nil {
		return nil, err
	}
	accepted := false
	defer func() {
		if !accepted {
			candidate.clearKeys()
		}
	}()
	result, err := b10P3ResumeSelectedExactPrefix(&candidate, raw, b10A2H26Prefix)
	if err != nil {
		return nil, err
	}
	if err := b10A1CheckRetainedSelection(&candidate, b10A1SegmentBlocks); err != nil {
		return nil, err
	}
	if err := b10A2CheckInvocation(&candidate, false); err != nil {
		return nil, err
	}
	*f = candidate
	accepted = true
	result.(map[string]interface{})["permit_sha256"] = request.PermitSHA
	return result, nil
}

func b10A2ResumeH22(f *s03Fixture, raw []byte) (interface{}, error) {
	if f.root != filepath.Join(b10A2Root, "public") || f.genesis != nil || f.keys != nil || f.height != 0 {
		return nil, errors.New("B10_A2_H22_ROOT")
	}
	if _, err := b10A2H22DecisionSequence(os.Getenv("CEC_B10_A2_INVOCATION_PATH")); err != nil {
		return nil, errors.New("B10_A2_H22_INVOCATION")
	}
	request, err := b10A2ParseH22Request(raw, os.Getenv("CEC_B10_A2_INVOCATION_SHA256"), os.Getenv("CEC_B10_A2_SOURCE_COMMIT"))
	if err != nil {
		return nil, err
	}
	candidate := s03Fixture{root: f.root}
	if err := b10A2CheckInvocation(&candidate, false); err != nil {
		return nil, err
	}
	accepted := false
	defer func() {
		if !accepted {
			candidate.clearKeys()
		}
	}()
	result, err := b10P3ResumeSelectedExactPrefix(&candidate, raw, b10A2H22Prefix)
	if err != nil {
		return nil, err
	}
	if err := b10A1CheckRetainedSelection(&candidate, b10A1SegmentBlocks); err != nil {
		return nil, err
	}
	if err := b10A2CheckInvocation(&candidate, false); err != nil {
		return nil, err
	}
	*f = candidate
	accepted = true
	result.(map[string]interface{})["permit_sha256"] = request.PermitSHA
	return result, nil
}

func b10A2CheckHistoricalH22(raw, response, invocation []byte, genesis, tip string) error {
	return b10A2CheckHistoricalH22Selected(raw, response, invocation, genesis, tip, 3)
}

func b10A2CheckHistoricalH22Selected(raw, response, invocation []byte, genesis, tip string, sequence uint64) error {
	if sequence != 3 && sequence != 4 {
		return errors.New("B10_A2_H22_PRIOR_INVOCATION")
	}
	var old b10A2Invocation
	if llwrDecode(invocation, &old) != nil {
		return errors.New("B10_A2_H22_PRIOR_INVOCATION")
	}
	permit := digest(invocation)
	path := filepath.Join(b10A2Root, "invocations", fmt.Sprintf("%02d.json", sequence))
	// Historical record validation establishes its original bindings, not a
	// current clock grant. The wrapper independently requires its live invocation.
	if _, err := b10A2ParseInvocation(invocation, path, permit, old.Source, old.NotBefore, false); err != nil {
		return err
	}
	prior, err := b10A2ParseH22Request(raw, permit, old.Source)
	if err != nil || prior.GenesisSHA != genesis || prior.TipHash != tip {
		return errors.New("B10_A2_H22_PRIOR_SELECTION")
	}
	var result struct {
		Op         string `json:"op"`
		Height     *int64 `json:"height"`
		Genesis    string `json:"genesis_sha256"`
		Tip        string `json:"block_hash_hex"`
		Signatures *int   `json:"new_signatures"`
		Permit     string `json:"permit_sha256"`
	}
	if llwrDecode(response, &result) != nil || result.Op != prior.Op || result.Height == nil || *result.Height != 22 || result.Genesis != genesis || result.Tip != tip || result.Signatures == nil || *result.Signatures != 0 || result.Permit != permit {
		return errors.New("B10_A2_H22_PRIOR_RESPONSE")
	}
	return nil
}

func b10A2PriorH22Restore(raw, response []byte, f *s03Fixture, sequence uint64) error {
	if f.height != 22 || sequence != 3 && sequence != 4 {
		return errors.New("B10_A2_H22_PRIOR_HEIGHT")
	}
	invocation, err := b10A2ReadInvocation(filepath.Join(b10A2Root, "invocations", fmt.Sprintf("%02d.json", sequence)))
	if err != nil {
		return err
	}
	return b10A2CheckHistoricalH22Selected(raw, response, invocation, f.genesisSHA, hex.EncodeToString(f.previousID.Hash), sequence)
}

// A prior H0 restoration is a recorded zero-signature decision, not another
// execution. Its old invocation is checked as historical DATA at its own start;
// only the independently selected current invocation can authorize new work.
func b10A2PriorH0Restore(raw, response, initRaw, initResponse []byte, f *s03Fixture) error {
	var historical b10A2H0Request
	if llwrDecode(raw, &historical) != nil {
		return errors.New("B10_A2_H22_PRIOR_H0")
	}
	prior, err := b10A2ParseH0Request(raw, historical.Source)
	if err != nil || prior.Genesis != f.genesisSHA || prior.InitRequest != digest(initRaw) || prior.InitResponse != digest(initResponse) {
		return errors.New("B10_A2_H22_PRIOR_H0_ORIGINAL")
	}
	authorization, err := b05F1Read(filepath.Join(b10A2Root, "authorization.json"))
	if err != nil || digest(authorization) != prior.Authorization {
		return errors.New("B10_A2_H22_PRIOR_H0_AUTHORIZATION")
	}
	path := filepath.Join(b10A2Root, "invocations/02.json")
	invocation, err := b10A2ReadInvocation(path)
	if err != nil {
		return err
	}
	var old b10A2Invocation
	if llwrDecode(invocation, &old) != nil {
		return errors.New("B10_A2_H22_PRIOR_INVOCATION")
	}
	if _, err := b10A2ParseInvocation(invocation, path, digest(invocation), prior.Source, old.NotBefore, false); err != nil {
		return err
	}
	var result struct {
		Op         string `json:"op"`
		Height     *int64 `json:"height"`
		Genesis    string `json:"genesis_sha256"`
		Tip        string `json:"block_hash_hex"`
		Signatures *int   `json:"new_signatures"`
	}
	if llwrDecode(response, &result) != nil || result.Op != prior.Op || result.Height == nil || *result.Height != 0 || result.Genesis != prior.Genesis || result.Tip != strings.Repeat("0", 64) || result.Signatures == nil || *result.Signatures != 0 {
		return errors.New("B10_A2_H22_PRIOR_H0_RESPONSE")
	}
	return nil
}

type b10A2Invocation struct {
	Schema    string `json:"schema"`
	Root      string `json:"run_root"`
	Source    string `json:"source_commit"`
	Sequence  uint64 `json:"sequence"`
	NotBefore int64  `json:"not_before_unix"`
	Work      int64  `json:"work_expires_unix"`
	Expires   int64  `json:"expires_unix"`
	Maximum   uint64 `json:"max_native_height"`
	Fresh     uint64 `json:"max_fresh_work"`
	Originals uint64 `json:"max_originals"`
	Markers   uint64 `json:"max_admission_markers"`
	Handovers uint64 `json:"max_handovers"`
}

func b10A2InvocationPath(path string) (uint64, error) {
	for n := uint64(1); n <= 5; n++ {
		if path == filepath.Join(b10A2Root, "invocations", fmt.Sprintf("%02d.json", n)) {
			return n, nil
		}
	}
	return 0, errors.New("B10_A2_INVOCATION_PATH")
}

func b10A2Hex(value string, size int) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(value) == size && value == strings.ToLower(value) && !bytes.Equal(decoded, make([]byte, len(decoded)))
}

func b10A2ParseInvocation(raw []byte, path, expectedSHA, source string, now int64, cleanup bool) (b10A2Invocation, error) {
	var p b10A2Invocation
	sequence, err := b10A2InvocationPath(path)
	if err != nil {
		return p, err
	}
	if !b10A2Hex(expectedSHA, 64) || digest(raw) != expectedSHA || !b10A2Hex(source, 40) || llwrDecode(raw, &p) != nil {
		return p, errors.New("B10_A2_INVOCATION_ENCODING")
	}
	var value map[string]json.RawMessage
	if json.Unmarshal(raw, &value) != nil {
		return p, errors.New("B10_A2_INVOCATION_ENCODING")
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(canonical, raw) || p.Schema != "cec-dpos-b10-a2-invocation-v1" || p.Root != b10A2Root || p.Source != source || p.Sequence != sequence || p.Maximum != 64 || p.Fresh != 2 || p.Originals != 12 || p.Markers != 8 || p.Handovers != 8 || p.NotBefore <= 0 || p.Work <= p.NotBefore || p.Work-p.NotBefore > 1500 || p.Expires <= p.Work || p.Expires-p.Work != 300 {
		return p, errors.New("B10_A2_INVOCATION_BINDING")
	}
	deadline := p.Work
	if cleanup {
		deadline = p.Expires
	}
	if now < p.NotBefore || now >= deadline {
		return p, errors.New("B10_A2_INVOCATION_EXPIRED")
	}
	return p, nil
}

func b10A2ReadInvocation(path string) ([]byte, error) {
	if llwrCanonical(path, false) != nil {
		return nil, errors.New("B10_A2_INVOCATION_CANONICAL_PATH")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || info.Size() > 8192 {
		return nil, errors.New("B10_A2_INVOCATION_FILE")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 8193))
	if err != nil || len(raw) > 8192 {
		return nil, errors.New("B10_A2_INVOCATION_BYTES")
	}
	return raw, nil
}

// The root owns this requirement even before INIT has populated a descriptor or
// deadlines. Neither absent fixture fields nor a different native schema can
// turn off A2's independently selected invocation/source/clock check.
func b10A2CheckInvocation(f *s03Fixture, cleanup bool) error {
	if f.root != filepath.Join(b10A2Root, "public") {
		return nil
	}
	path := os.Getenv("CEC_B10_A2_INVOCATION_PATH")
	if _, err := b10A2InvocationPath(path); err != nil {
		return err
	}
	raw, err := b10A2ReadInvocation(path)
	if err != nil {
		return err
	}
	p, err := b10A2ParseInvocation(raw, path, os.Getenv("CEC_B10_A2_INVOCATION_SHA256"), os.Getenv("CEC_B10_A2_SOURCE_COMMIT"), time.Now().Unix(), cleanup)
	if err != nil {
		return err
	}
	// The existing deadline signer checks Work immediately before every key.Sign;
	// cleanup only permits verification/export through Expires, never signing.
	f.a1WorkExpires, f.a1Expires = p.Work, p.Expires
	return nil
}

func b10A2GuardedCommit(f *s03Fixture, height int64, id types.BlockID, roster *types.ValidatorSet, timestamp time.Time) (*types.Commit, error) {
	if err := b10A2CheckInvocation(f, false); err != nil {
		return nil, err
	}
	return b10A1DeadlineCommit(f, height, id, roster, timestamp)
}

type b10A2H0Request struct {
	Op            string `json:"op"`
	Height        int64  `json:"height"`
	Source        string `json:"source_commit"`
	Genesis       string `json:"engine_genesis_sha256"`
	InitRequest   string `json:"original_init_request_sha256"`
	InitResponse  string `json:"original_init_response_sha256"`
	Authorization string `json:"authorization_sha256"`
}

func b10A2ParseH0Request(raw []byte, source string) (b10A2H0Request, error) {
	var request b10A2H0Request
	var fields map[string]json.RawMessage
	if llwrDecode(raw, &request) != nil || json.Unmarshal(raw, &fields) != nil || len(fields) != 7 || request.Op != "resume_b10_a2_h0" || request.Height != 0 || !b10A2Hex(source, 40) || request.Source != source {
		return request, errors.New("B10_A2_H0_REQUEST")
	}
	for _, hash := range []string{request.Genesis, request.InitRequest, request.InitResponse, request.Authorization} {
		if !b10A2Hex(hash, 64) {
			return request, errors.New("B10_A2_H0_REQUEST_HASH")
		}
	}
	return request, nil
}

// Rust retain writes exactly JSON plus one LF; the fixture Scanner removes LF.
// Match that framing explicitly without accepting other whitespace changes.
func b10A2SavedIntentMatches(saved, raw []byte) bool {
	return len(saved) == len(raw)+1 && saved[len(raw)] == '\n' && bytes.Equal(saved[:len(raw)], raw)
}

func b10A2ExactNames(directory string, expected []string) error {
	if b05F1Private(directory, true) != nil {
		return errors.New("B10_A2_H0_DIRECTORY")
	}
	names, err := os.ReadDir(directory)
	if err != nil || len(names) != len(expected) {
		return errors.New("B10_A2_H0_INVENTORY")
	}
	want := make(map[string]bool, len(expected))
	for _, name := range expected {
		want[name] = true
	}
	for _, entry := range names {
		if !want[entry.Name()] || b05F1Private(filepath.Join(directory, entry.Name()), entry.IsDir()) != nil {
			return errors.New("B10_A2_H0_INVENTORY")
		}
	}
	return nil
}

func b10A2H0Inventory(root string) error {
	for _, row := range []struct {
		directory string
		names     []string
	}{
		{"public", []string{"engine-genesis.json", "native-roster.json", "blocks", "staking"}},
		{"public/blocks", nil},
		{"driver-decisions", []string{"0000-request.json", "0000-response.json", "0001-request.json"}},
		{"requests", nil}, {"controls", nil}, {"engine", []string{"config"}}, {"engine/config", []string{"genesis.json"}},
	} {
		if err := b10A2ExactNames(filepath.Join(root, row.directory), row.names); err != nil {
			return err
		}
	}
	for i := 0; i < 4; i++ {
		directory := filepath.Join(root, fmt.Sprintf("writer-v%d", i))
		if err := b10A2ExactNames(directory, []string{"cec-continuity.bin", "cec-signing-key.bin"}); err != nil {
			return err
		}
		for name, size := range map[string]int64{"cec-continuity.bin": 80, "cec-signing-key.bin": 32} {
			info, err := os.Lstat(filepath.Join(directory, name))
			if err != nil || !info.Mode().IsRegular() || info.Size() != size {
				return errors.New("B10_A2_H0_WRITER_DUTY")
			}
		}
	}
	custody := []string{"bond.secret", "finalizer.seed", "issuer.seed", "network.id", "owner.seed", "target-owner.seed", "unused-successor.seed"}
	for i := 0; i < 4; i++ {
		custody = append(custody, fmt.Sprintf("native-%d.seed", i), fmt.Sprintf("operator-%d.seed", i))
	}
	if err := b10A2ExactNames(filepath.Join(root, "custody"), custody); err != nil {
		return err
	}
	for _, name := range custody {
		info, err := os.Lstat(filepath.Join(root, "custody", name))
		if err != nil || !info.Mode().IsRegular() || info.Size() != 32 {
			return errors.New("B10_A2_H0_CUSTODY")
		}
	}
	for _, name := range []string{"owner", "claimant"} {
		if _, err := os.Lstat(filepath.Join(root, name)); !os.IsNotExist(err) {
			return errors.New("B10_A2_H0_OWNER_DUTY")
		}
	}
	return nil
}

// This sole H0 restoration reads the original INIT and custody; it calls no
// initialization writer, proof producer or signing function and changes no file.
func b10A2ResumeH0(f *s03Fixture, raw []byte) (interface{}, error) {
	if f.root != filepath.Join(b10A2Root, "public") || f.genesis != nil || f.keys != nil || f.height != 0 {
		return nil, errors.New("B10_A2_H0_ROOT")
	}
	if sequence, err := b10A2InvocationPath(os.Getenv("CEC_B10_A2_INVOCATION_PATH")); err != nil || sequence != 2 {
		return nil, errors.New("B10_A2_H0_INVOCATION")
	}
	if err := b10A2CheckInvocation(f, false); err != nil {
		return nil, err
	}
	request, err := b10A2ParseH0Request(raw, os.Getenv("CEC_B10_A2_SOURCE_COMMIT"))
	if err != nil {
		return nil, err
	}
	if err := b10A2H0Inventory(b10A2Root); err != nil {
		return nil, err
	}
	intent, err := b05F1Read(filepath.Join(b10A2Root, "driver-decisions/0001-request.json"))
	if err != nil || !b10A2SavedIntentMatches(intent, raw) {
		return nil, errors.New("B10_A2_H0_CURRENT_INTENT")
	}
	read := func(name, hash string) ([]byte, error) {
		value, err := b05F1Read(filepath.Join(b10A2Root, name))
		if err != nil || digest(value) != hash {
			clear(value)
			return nil, errors.New("B10_A2_H0_ORIGINAL_HASH")
		}
		return value, nil
	}
	original, err := read("driver-decisions/0000-request.json", request.InitRequest)
	if err != nil {
		return nil, err
	}
	defer clear(original)
	response, err := read("driver-decisions/0000-response.json", request.InitResponse)
	if err != nil {
		return nil, err
	}
	authorization, err := read("authorization.json", request.Authorization)
	if err != nil {
		return nil, err
	}
	genesisRaw, err := read("public/engine-genesis.json", request.Genesis)
	if err != nil {
		return nil, err
	}
	engineRaw, err := read("engine/config/genesis.json", request.Genesis)
	if err != nil || !bytes.Equal(engineRaw, genesisRaw) {
		return nil, errors.New("B10_A2_H0_ENGINE_GENESIS")
	}
	genesis, roster, err := loadGenesis(genesisRaw)
	if err != nil || len(genesis.Validators) != 4 {
		return nil, errors.New("B10_A2_H0_GENESIS")
	}
	descriptor, err := readNativeDescriptorSelection(genesis)
	if err != nil || descriptor.Schema != b10RetainedSchema || descriptor.Staking.Profile != b10RetainedProfile || s07FixtureKeyedCapability(genesis) != b03AuthorityContinuityCapability {
		return nil, errors.New("B10_A2_H0_PROFILE")
	}
	var auth struct {
		Schema  string `json:"schema_version"`
		Root    string `json:"run_root"`
		Profile string `json:"local_profile_hex"`
		Genesis string `json:"engine_genesis_sha256"`
	}
	if json.Unmarshal(authorization, &auth) != nil || auth.Schema != "cec-dpos-b10-retained-local-authorization-v1" || auth.Root != b10A2Root || auth.Profile != b10RetainedProfile || auth.Genesis != request.Genesis {
		return nil, errors.New("B10_A2_H0_AUTHORIZATION")
	}
	candidate := s03Fixture{root: f.root, genesisSHA: request.Genesis, genesis: genesis, roster: roster, previousRoster: roster, previousCommit: &types.Commit{}, previousResults: types.NewResults(nil).Hash(), keys: map[string]ed25519.PrivKey{}, a1WorkExpires: f.a1WorkExpires, a1Expires: f.a1Expires}
	accepted := false
	defer func() {
		if !accepted {
			candidate.clearKeys()
		}
	}()
	if err := b10A2RestoreH0Init(&candidate, original, response); err != nil {
		return nil, err
	}
	if err := b10A2CheckInvocation(&candidate, false); err != nil {
		return nil, err
	}
	*f = candidate
	accepted = true
	return map[string]interface{}{"op": request.Op, "height": 0, "genesis_sha256": request.Genesis, "block_hash_hex": strings.Repeat("0", 64), "new_signatures": 0}, nil
}

func b10A2RestoreH0Init(f *s03Fixture, raw, response []byte) error {
	var fields map[string]json.RawMessage
	if llwrDecode(raw, &fields) != nil {
		return errors.New("B10_A2_H0_INIT")
	}
	var successor string
	if json.Unmarshal(fields["successor_seed_hex"], &successor) != nil {
		return errors.New("B10_A2_H0_SUCCESSOR")
	}
	delete(fields, "successor_seed_hex")
	stripped, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	defer clear(stripped)
	var init s03InitRequest
	if llwrDecode(stripped, &init) != nil || init.Op != "init" || len(init.Validators) != 4 || init.InitialSeconds != nil || init.InitialNanos != 0 || init.ChainID != f.genesis.ChainID {
		return errors.New("B10_A2_H0_INIT")
	}
	defer func() {
		successor = ""
		for i := range init.Validators {
			init.Validators[i].SeedHex = ""
		}
	}()
	app, appErr := hex.DecodeString(init.AppStateHex)
	initial, hashErr := llwrHash(init.AppHashHex)
	params := types.DefaultConsensusParams()
	params.Block.MaxBytes = 32 * 1024 * 1024
	params.ABCI.VoteExtensionsEnableHeight = 0
	if appErr != nil || hashErr != nil || !bytes.Equal(app, f.genesis.AppState) || !bytes.Equal(initial, f.genesis.AppHash) || !f.genesis.GenesisTime.Equal(time.Unix(100, 123).UTC()) || !reflect.DeepEqual(params, f.genesis.ConsensusParams) || f.genesis.InitialHeight != 1 {
		return errors.New("B10_A2_H0_INIT_GENESIS")
	}
	var roster struct {
		Schema  string   `json:"schema"`
		Public  []string `json:"public_keys_hex"`
		Powers  []int64  `json:"powers"`
		Fixture bool     `json:"fixture_only"`
	}
	rosterRaw, err := b05F1Read(filepath.Join(b10A2Root, "public/native-roster.json"))
	if err != nil || llwrDecode(rosterRaw, &roster) != nil || roster.Schema != "cec-swaps-s03-native-roster-v1" || !roster.Fixture || len(roster.Public) != 4 || len(roster.Powers) != 4 {
		return errors.New("B10_A2_H0_ROSTER")
	}
	restore := func(encoded, name string, power int64, member bool) error {
		seed, err := llwrHex(encoded, 32)
		if err != nil || len(seed) != 32 {
			clear(seed)
			return errors.New("B10_A2_H0_KEY")
		}
		saved, err := b05F1Read(filepath.Join(b10A2Root, "custody", name))
		matches := err == nil && bytes.Equal(seed, saved)
		key := ed25519.PrivKey(stded.NewKeyFromSeed(seed))
		clear(seed)
		clear(saved)
		bound := false
		for _, v := range f.genesis.Validators {
			if bytes.Equal(v.PubKey.Bytes(), key.PubKey().Bytes()) && v.Power == power {
				bound = true
			}
		}
		address := string(key.PubKey().Address())
		if !matches || bound != member || f.keys[address] != nil {
			clear(key)
			return errors.New("B10_A2_H0_KEY_BINDING")
		}
		f.keys[address] = key
		return nil
	}
	for i, v := range init.Validators {
		if err := restore(v.SeedHex, fmt.Sprintf("native-%d.seed", i), v.Power, true); err != nil {
			return err
		}
		key := f.keys[string(f.genesis.Validators[i].Address)]
		if key == nil || roster.Public[i] != hex.EncodeToString(key.PubKey().Bytes()) || roster.Powers[i] != v.Power {
			return errors.New("B10_A2_H0_ROSTER_BINDING")
		}
	}
	if err := restore(successor, "unused-successor.seed", 0, false); err != nil {
		return err
	}
	var result struct {
		Op        string            `json:"op"`
		Genesis   string            `json:"genesis_sha256"`
		Successor string            `json:"successor_public_key_hex"`
		Params    s07EvidenceParams `json:"native_evidence_params"`
	}
	if llwrDecode(response, &result) != nil || result.Op != "init" || result.Genesis != f.genesisSHA || !reflect.DeepEqual(result.Params, s07NativeEvidenceParams(f)) {
		return errors.New("B10_A2_H0_INIT_RESPONSE")
	}
	for address, key := range f.keys {
		if bytes.Equal([]byte(address), b10P3SuccessorAddress(f.keys, f.genesis)) && result.Successor != hex.EncodeToString(key.PubKey().Bytes()) {
			return errors.New("B10_A2_H0_SUCCESSOR_RESPONSE")
		}
	}
	return b10P3GenesisDuties(b10A2Root, f)
}

func TestB10A2H0Request(t *testing.T) {
	p := b10A2H0Request{Op: "resume_b10_a2_h0", Height: 0, Source: strings.Repeat("a", 40), Genesis: strings.Repeat("b", 64), InitRequest: strings.Repeat("c", 64), InitResponse: strings.Repeat("d", 64), Authorization: strings.Repeat("e", 64)}
	raw, _ := json.Marshal(p)
	if _, err := b10A2ParseH0Request(raw, p.Source); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*b10A2H0Request){
		func(p *b10A2H0Request) { p.Op = "init" }, func(p *b10A2H0Request) { p.Height = 1 }, func(p *b10A2H0Request) { p.Source = strings.Repeat("f", 40) }, func(p *b10A2H0Request) { p.Genesis = "" }, func(p *b10A2H0Request) { p.InitRequest = "" }, func(p *b10A2H0Request) { p.InitResponse = "" }, func(p *b10A2H0Request) { p.Authorization = "" },
	} {
		bad := p
		change(&bad)
		value, _ := json.Marshal(bad)
		if _, err := b10A2ParseH0Request(value, p.Source); err == nil {
			t.Fatal("crossed H0 request accepted")
		}
	}
	if _, err := b10A2ParseH0Request(bytes.Replace(raw, []byte(`"height":0,`), nil, 1), p.Source); err == nil {
		t.Fatal("missing H0 height accepted")
	}
	f := s03Fixture{root: filepath.Join(b10A2Root, "public")}
	t.Setenv("CEC_B10_A2_INVOCATION_PATH", filepath.Join(b10A2Root, "invocations/01.json"))
	if _, err := b10A2ResumeH0(&f, raw); err == nil || err.Error() != "B10_A2_H0_INVOCATION" {
		t.Fatalf("H0 continuation borrowed invocation01: %v", err)
	}
}

func TestB10A2H22Selection(t *testing.T) {
	p := b04ResumeRequest{Op: b10A2H22Prefix.operation, Purpose: b10A2H22Prefix.purpose, Height: 22, GenesisSHA: strings.Repeat("a", 64), TipHash: strings.Repeat("b", 64), PermitSHA: strings.Repeat("c", 64), SourceCommit: strings.Repeat("d", 40)}
	raw, _ := json.Marshal(p)
	if _, err := b10A2ParseH22Request(raw, p.PermitSHA, p.SourceCommit); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*b04ResumeRequest){
		func(p *b04ResumeRequest) { p.Op = b10A1H22Prefix.operation }, func(p *b04ResumeRequest) { p.Purpose = b10A1H22Prefix.purpose }, func(p *b04ResumeRequest) { p.Height = 21 }, func(p *b04ResumeRequest) { p.Height = 23 }, func(p *b04ResumeRequest) { p.GenesisSHA = "" }, func(p *b04ResumeRequest) { p.TipHash = strings.Repeat("0", 64) }, func(p *b04ResumeRequest) { p.PermitSHA = strings.Repeat("e", 64) }, func(p *b04ResumeRequest) { p.SourceCommit = strings.Repeat("e", 40) },
	} {
		bad := p
		change(&bad)
		value, _ := json.Marshal(bad)
		if _, err := b10A2ParseH22Request(value, p.PermitSHA, p.SourceCommit); err == nil {
			t.Fatal("crossedH22selection accepted")
		}
	}
	for _, height := range []int64{0, 21, 23, 32} {
		bad := p
		bad.Height = height
		value, _ := json.Marshal(bad)
		f := s03Fixture{root: t.TempDir()}
		if _, err := b04ReconcilePrefixSelection(&f, value, false, &b10A2H22Prefix); err == nil || err.Error() != "B04_RESUME_SHAPE" {
			t.Fatalf("A2 sharedreader accepted nonH22shape: %v", err)
		}
	}
	f := s03Fixture{root: filepath.Join(b10A2Root, "public")}
	t.Setenv("CEC_B10_A2_INVOCATION_PATH", filepath.Join(b10A2Root, "invocations/02.json"))
	if _, err := b10A2ResumeH22(&f, raw); err == nil || err.Error() != "B10_A2_H22_INVOCATION" {
		t.Fatalf("H22 borrowed historical invocation02: %v", err)
	}
}

func TestB10A2H22DiagnosedContinuation(t *testing.T) {
	for invocation, want := range map[int]int{3: 24, 4: 25} {
		got, err := b10A2H22DecisionSequence(filepath.Join(b10A2Root, "invocations", fmt.Sprintf("%02d.json", invocation)))
		if err != nil || got != want {
			t.Fatalf("invocation%d decisionsequence=%d: %v", invocation, got, err)
		}
	}
	for _, invocation := range []int{1, 2, 5} {
		if _, err := b10A2H22DecisionSequence(filepath.Join(b10A2Root, "invocations", fmt.Sprintf("%02d.json", invocation))); err == nil {
			t.Fatal("unselected H22 continuation accepted")
		}
	}
	old := b10A2Invocation{Schema: "cec-dpos-b10-a2-invocation-v1", Root: b10A2Root, Source: strings.Repeat("a", 40), Sequence: 3, NotBefore: 1000, Work: 2500, Expires: 2800, Maximum: 64, Fresh: 2, Originals: 12, Markers: 8, Handovers: 8}
	value, _ := json.Marshal(old)
	var canonical map[string]json.RawMessage
	_ = json.Unmarshal(value, &canonical)
	invocation, _ := json.Marshal(canonical)
	p := b04ResumeRequest{Op: b10A2H22Prefix.operation, Purpose: b10A2H22Prefix.purpose, Height: 22, GenesisSHA: strings.Repeat("b", 64), TipHash: strings.Repeat("c", 64), PermitSHA: digest(invocation), SourceCommit: old.Source}
	raw, _ := json.Marshal(p)
	result := map[string]interface{}{"op": p.Op, "height": 22, "genesis_sha256": p.GenesisSHA, "block_hash_hex": p.TipHash, "new_signatures": 0, "permit_sha256": p.PermitSHA}
	response, _ := json.Marshal(result)
	// This old record expired long ago; DATA verification cannot renew it.
	if err := b10A2CheckHistoricalH22(raw, response, invocation, p.GenesisSHA, p.TipHash); err != nil {
		t.Fatal(err)
	}
	for key, bad := range map[string]interface{}{"op": "init", "height": 21, "genesis_sha256": strings.Repeat("d", 64), "block_hash_hex": strings.Repeat("d", 64), "new_signatures": 1, "permit_sha256": strings.Repeat("d", 64)} {
		changed := make(map[string]interface{}, len(result))
		for k, v := range result {
			changed[k] = v
		}
		changed[key] = bad
		encoded, _ := json.Marshal(changed)
		if err := b10A2CheckHistoricalH22(raw, encoded, invocation, p.GenesisSHA, p.TipHash); err == nil {
			t.Fatalf("crossed priorH22 %s accepted", key)
		}
		delete(changed, key)
		encoded, _ = json.Marshal(changed)
		if err := b10A2CheckHistoricalH22(raw, encoded, invocation, p.GenesisSHA, p.TipHash); err == nil {
			t.Fatalf("missing priorH22 %s accepted", key)
		}
	}
	for _, change := range []func(*b04ResumeRequest){func(p *b04ResumeRequest) { p.SourceCommit = strings.Repeat("e", 40) }, func(p *b04ResumeRequest) { p.PermitSHA = strings.Repeat("e", 64) }, func(p *b04ResumeRequest) { p.TipHash = strings.Repeat("e", 64) }, func(p *b04ResumeRequest) { p.Height = 23 }} {
		bad := p
		change(&bad)
		encoded, _ := json.Marshal(bad)
		if err := b10A2CheckHistoricalH22(encoded, response, invocation, p.GenesisSHA, p.TipHash); err == nil {
			t.Fatal("crossed priorH22 request accepted")
		}
	}
	old.Sequence = 4
	old.Source = strings.Repeat("f", 40)
	old.NotBefore = 3000
	old.Work = 4500
	old.Expires = 4800
	value, _ = json.Marshal(old)
	_ = json.Unmarshal(value, &canonical)
	invocation, _ = json.Marshal(canonical)
	p.SourceCommit = old.Source
	p.PermitSHA = digest(invocation)
	raw, _ = json.Marshal(p)
	result["permit_sha256"] = p.PermitSHA
	response, _ = json.Marshal(result)
	if err := b10A2CheckHistoricalH22Selected(raw, response, invocation, p.GenesisSHA, p.TipHash, 4); err != nil {
		t.Fatal(err)
	}
	if err := b10A2CheckHistoricalH22Selected(raw, response, invocation, p.GenesisSHA, p.TipHash, 3); err == nil {
		t.Fatal("historical invocation04 crossed into03")
	}
}

func TestB10A2H26SelectionAndChronology(t *testing.T) {
	p := b04ResumeRequest{Op: b10A2H26Prefix.operation, Purpose: b10A2H26Prefix.purpose, Height: 26, GenesisSHA: strings.Repeat("a", 64), TipHash: strings.Repeat("b", 64), PermitSHA: strings.Repeat("c", 64), SourceCommit: strings.Repeat("d", 40)}
	raw, _ := json.Marshal(p)
	if _, err := b10A2ParseH26Request(raw, p.PermitSHA, p.SourceCommit); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*b04ResumeRequest){func(p *b04ResumeRequest) { p.Op = b10A2H22Prefix.operation }, func(p *b04ResumeRequest) { p.Purpose = b10A2H22Prefix.purpose }, func(p *b04ResumeRequest) { p.Height = 22 }, func(p *b04ResumeRequest) { p.Height = 25 }, func(p *b04ResumeRequest) { p.Height = 27 }, func(p *b04ResumeRequest) { p.PermitSHA = strings.Repeat("e", 64) }, func(p *b04ResumeRequest) { p.SourceCommit = strings.Repeat("e", 40) }} {
		bad := p
		change(&bad)
		value, _ := json.Marshal(bad)
		if _, err := b10A2ParseH26Request(value, p.PermitSHA, p.SourceCommit); err == nil {
			t.Fatal("crossed H26 selection accepted")
		}
	}
	for _, height := range []int64{0, 22, 25, 27, 32} {
		bad := p
		bad.Height = height
		value, _ := json.Marshal(bad)
		f := s03Fixture{root: t.TempDir()}
		if _, err := b04ReconcilePrefixSelection(&f, value, false, &b10A2H26Prefix); err == nil || err.Error() != "B04_RESUME_SHAPE" {
			t.Fatalf("A2 sharedreader accepted nonH26shape: %v", err)
		}
	}
	for sequence := 2; sequence <= 23; sequence++ {
		if !b10A2BlockPosition(sequence, int64(sequence-2), true) || !b10A2BlockPosition(sequence, int64(sequence-2), false) {
			t.Fatal("original H1-H22 chronology refused")
		}
	}
	for sequence := 26; sequence <= 29; sequence++ {
		if !b10A2BlockPosition(sequence, int64(sequence-4), true) || b10A2BlockPosition(sequence, int64(sequence-4), false) || b10A2BlockPosition(sequence, int64(sequence-3), true) {
			t.Fatal("H23-H26 chronology crossed")
		}
	}
	for _, sequence := range []int{0, 1, 24, 25, 30, 31} {
		if b10A2BlockPosition(sequence, 22, true) {
			t.Fatal("restore/extra decision treated as block")
		}
	}
	f := s03Fixture{root: filepath.Join(b10A2Root, "public")}
	t.Setenv("CEC_B10_A2_INVOCATION_PATH", filepath.Join(b10A2Root, "invocations/04.json"))
	if _, err := b10A2ResumeH26(&f, raw); err == nil || err.Error() != "B10_A2_H26_INVOCATION" {
		t.Fatalf("H26 borrowed invocation04: %v", err)
	}
}

func TestB10A2H0IntentFraming(t *testing.T) {
	raw := []byte(`{"op":"resume_b10_a2_h0","height":0}`)
	saved := append(append([]byte(nil), raw...), '\n')
	scanner := bufio.NewScanner(bytes.NewReader(saved))
	if !scanner.Scan() || !b10A2SavedIntentMatches(saved, scanner.Bytes()) || scanner.Scan() || scanner.Err() != nil {
		t.Fatal("Rust retained JSON+LF did not match scanner request")
	}
	for _, bad := range [][]byte{raw, append(append([]byte(nil), saved...), '\n'), append(append([]byte(nil), raw...), '\r', '\n'), append([]byte(" "), saved...)} {
		if b10A2SavedIntentMatches(bad, raw) {
			t.Fatal("changed intent payload or framing accepted")
		}
	}
}

func TestB10A2H0Inventory(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"public/blocks", "public/staking", "driver-decisions", "requests", "controls", "engine/config", "custody", "writer-v0", "writer-v1", "writer-v2", "writer-v3"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name string, size int) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), make([]byte, size), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"public/engine-genesis.json", "public/native-roster.json", "driver-decisions/0000-request.json", "driver-decisions/0000-response.json", "driver-decisions/0001-request.json", "engine/config/genesis.json"} {
		write(name, 1)
	}
	for _, name := range []string{"bond.secret", "finalizer.seed", "issuer.seed", "network.id", "owner.seed", "target-owner.seed", "unused-successor.seed"} {
		write("custody/"+name, 32)
	}
	for i := 0; i < 4; i++ {
		write(fmt.Sprintf("custody/native-%d.seed", i), 32)
		write(fmt.Sprintf("custody/operator-%d.seed", i), 32)
		write(fmt.Sprintf("writer-v%d/cec-continuity.bin", i), 80)
		write(fmt.Sprintf("writer-v%d/cec-signing-key.bin", i), 32)
	}
	if err := b10A2H0Inventory(root); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"public/blocks/block-1.json", "driver-decisions/0001-response.json", "writer-v0/guard.wal", "requests/unknown.json", "custody/replacement.seed"} {
		write(name, 1)
		if err := b10A2H0Inventory(root); err == nil {
			t.Fatalf("unreconciled H0 duty accepted: %s", name)
		}
		if err := os.Remove(filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	write("writer-v0/cec-continuity.bin", 79)
	if err := b10A2H0Inventory(root); err == nil {
		t.Fatal("wrong H0 continuity size accepted")
	}
	write("writer-v0/cec-continuity.bin", 80)
	if err := os.Mkdir(filepath.Join(root, "owner"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := b10A2H0Inventory(root); err == nil {
		t.Fatal("prior owner duty accepted")
	}
}

func TestB10A2InvocationBinding(t *testing.T) {
	p := b10A2Invocation{Schema: "cec-dpos-b10-a2-invocation-v1", Root: b10A2Root, Source: strings.Repeat("a", 40), Sequence: 1, NotBefore: 1000, Work: 2500, Expires: 2800, Maximum: 64, Fresh: 2, Originals: 12, Markers: 8, Handovers: 8}
	encode := func(p b10A2Invocation) []byte {
		raw, _ := json.Marshal(p)
		var value map[string]json.RawMessage
		_ = json.Unmarshal(raw, &value)
		raw, _ = json.Marshal(value)
		return raw
	}
	path := filepath.Join(b10A2Root, "invocations/01.json")
	raw := encode(p)
	if _, err := b10A2ParseInvocation(raw, path, digest(raw), p.Source, 1000, false); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*b10A2Invocation){
		"schema":    func(p *b10A2Invocation) { p.Schema = "cec-dpos-b10-a1-invocation-v1" },
		"root":      func(p *b10A2Invocation) { p.Root = b10A1Root },
		"source":    func(p *b10A2Invocation) { p.Source = strings.Repeat("b", 40) },
		"sequence":  func(p *b10A2Invocation) { p.Sequence = 2 },
		"height":    func(p *b10A2Invocation) { p.Maximum = 65 },
		"fresh":     func(p *b10A2Invocation) { p.Fresh = 3 },
		"originals": func(p *b10A2Invocation) { p.Originals = 13 },
		"markers":   func(p *b10A2Invocation) { p.Markers = 9 },
		"handovers": func(p *b10A2Invocation) { p.Handovers = 9 },
		"work":      func(p *b10A2Invocation) { p.Work++; p.Expires++ },
		"cleanup":   func(p *b10A2Invocation) { p.Expires++ },
	} {
		t.Run(name, func(t *testing.T) {
			bad := p
			change(&bad)
			value := encode(bad)
			if _, err := b10A2ParseInvocation(value, path, digest(value), p.Source, 1000, false); err == nil {
				t.Fatal("crossed invocation accepted")
			}
		})
	}
	for _, test := range []struct {
		now               int64
		cleanup, accepted bool
	}{{999, false, false}, {2499, false, true}, {2500, false, false}, {2500, true, true}, {2799, true, true}, {2800, true, false}} {
		_, err := b10A2ParseInvocation(raw, path, digest(raw), p.Source, test.now, test.cleanup)
		if (err == nil) != test.accepted {
			t.Fatalf("window now=%d cleanup=%t: %v", test.now, test.cleanup, err)
		}
	}
	for _, bad := range [][]byte{append(append([]byte(nil), raw...), '\n'), bytes.Replace(raw, []byte(`"max_fresh_work":2`), []byte(`"max_fresh_work":2,"unexpected":1`), 1), bytes.Replace(raw, []byte(`"sequence":1`), []byte(`"sequence":1,"sequence":1`), 1)} {
		if _, err := b10A2ParseInvocation(bad, path, digest(bad), p.Source, 1000, false); err == nil {
			t.Fatal("noncanonical/unknown/duplicate field accepted")
		}
	}
	if _, err := b10A2ParseInvocation(raw, path, strings.Repeat("b", 64), p.Source, 1000, false); err == nil {
		t.Fatal("wrong hash accepted")
	}
	for n := 1; n <= 5; n++ {
		if _, err := b10A2InvocationPath(filepath.Join(b10A2Root, "invocations", fmt.Sprintf("%02d.json", n))); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []string{"", "01.json", filepath.Join(b10A2Root, "invocations/00.json"), filepath.Join(b10A2Root, "invocations/06.json"), b10A2Root + "/invocations//01.json", b10A2Root + "/invocations/../invocations/01.json", filepath.Join(b10A1Root, "invocations/01.json")} {
		if _, err := b10A2InvocationPath(bad); err == nil {
			t.Fatal("unselected path accepted")
		}
	}
}

func TestB10A2InvocationFile(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "invocation.json")
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := b10A2ReadInvocation(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := b10A2ReadInvocation(path); err == nil {
		t.Fatal("public mode accepted")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "linked.json")
	if err := os.Link(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := b10A2ReadInvocation(path); err == nil {
		t.Fatal("hard link accepted")
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := b10A2ReadInvocation(link); err == nil {
		t.Fatal("symlink accepted")
	}
	if _, err := b10A2ReadInvocation(root); err == nil {
		t.Fatal("directory accepted")
	}
	fifo := filepath.Join(root, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := b10A2ReadInvocation(fifo); err == nil {
		t.Fatal("FIFO accepted")
	}
}

func TestB10A2MissingInvocationBeforeEffects(t *testing.T) {
	t.Setenv("CEC_B10_A2_INVOCATION_PATH", "")
	f := s03Fixture{root: filepath.Join(b10A2Root, "public")}
	if err := b10A2CheckInvocation(&f, false); err == nil || err.Error() != "B10_A2_INVOCATION_PATH" {
		t.Fatalf("INIT bypassed invocation: %v", err)
	}
	if _, err := s07Block(&f, []byte(`{}`)); err == nil || err.Error() != "B10_A2_INVOCATION_PATH" {
		t.Fatalf("block bypassed invocation: %v", err)
	}
	if _, err := b10A2GuardedCommit(&f, 1, types.BlockID{}, nil, time.Time{}); err == nil || err.Error() != "B10_A2_INVOCATION_PATH" {
		t.Fatalf("signature bypassed invocation: %v", err)
	}
	if _, err := s07Finish(t, &f, []byte(`{}`)); err == nil || err.Error() != "B10_A2_INVOCATION_PATH" {
		t.Fatalf("cleanup bypassed invocation: %v", err)
	}
}

func TestB10A2FixtureInitExactRoot(t *testing.T) {
	descriptor, _ := json.Marshal(map[string]interface{}{"schema_version": b10RetainedSchema, "staking": map[string]string{"local_profile_hex": b10RetainedProfile}})
	app, _ := json.Marshal(map[string]string{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(descriptor)})
	raw, _ := json.Marshal(map[string]string{"app_state_hex": hex.EncodeToString(app)})
	if err := b10P6FixtureInitRoot(filepath.Join(b10A2Root, "public"), raw); err != nil {
		t.Fatal(err)
	}
	if err := b10P6FixtureInitRoot(filepath.Join(b10A1Root, "public"), raw); err != nil {
		t.Fatal("A1 admission changed:", err)
	}
	if err := b10P6FixtureInitRoot(t.TempDir(), raw); err == nil {
		t.Fatal("foreign retained root accepted")
	}
	if err := b10P6FixtureInitRoot(filepath.Join(b10A2Root, "public"), []byte(`{"app_state_hex":"7b7d"}`)); err == nil {
		t.Fatal("A2 accepted another descriptor")
	}
}
