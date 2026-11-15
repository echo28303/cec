package main

// Native producer guard only. Rust independently replays CEC state and the
// transition reducer; these retained decisions cannot replace private custody.
import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/cometbft/cometbft/types"
)

func b10P7CheckRetainedSelection(f *s03Fixture) error {
	if f.lifetimeSelected {
		return nil
	}
	if f.height < 16 {
		return errors.New("B10_P7_SELECTION_NOT_ANCHORED")
	}
	descriptor, err := readNativeDescriptorSelection(f.genesis)
	if err != nil || descriptor.Schema != b10LifetimeSchema || descriptor.Staking.Profile != b10LifetimeProfile {
		return errors.New("B10_P7_SELECTION_CONTEXT")
	}
	cut, _, err := s07ReadBlock(f, 14)
	if err != nil {
		return err
	}
	selected, selectedCommit, err := s07ReadBlock(f, 15)
	if err != nil {
		return err
	}
	anchor, anchorCommit, err := s07ReadBlock(f, 16)
	if err != nil {
		return err
	}
	if cut.Block == nil || selected.Block == nil || anchor.Block == nil || !bytes.Equal(selected.Block.LastBlockID.Hash, cut.Block.Hash()) || !bytes.Equal(anchor.Block.LastBlockID.Hash, selected.Block.Hash()) || !bytes.Equal(selected.Block.NextValidatorsHash, anchor.Block.ValidatorsHash) || len(anchor.Block.AppHash) != 32 || bytes.Equal(anchor.Block.AppHash, make([]byte, 32)) {
		return errors.New("B10_P7_SELECTION_CHAIN")
	}
	for _, row := range []struct {
		block  *types.Block
		signed *types.SignedHeader
	}{{selected.Block, selectedCommit}, {anchor.Block, anchorCommit}} {
		vals, err := s07RosterAt(f, row.block.Height)
		if err != nil || row.signed == nil || row.signed.Header == nil || row.signed.Commit == nil || !bytes.Equal(row.signed.Header.Hash(), row.block.Hash()) || vals.VerifyCommit(f.genesis.ChainID, types.BlockID{Hash: row.block.Hash(), PartSetHeader: row.signed.Commit.BlockID.PartSetHeader}, row.block.Height, row.signed.Commit) != nil {
			return errors.New("B10_P7_SELECTION_SIGNATURE")
		}
	}
	if len(selected.Block.Txs) != 1 {
		return errors.New("B10_P7_SELECTION_ENTRY_COUNT")
	}
	raw := []byte(selected.Block.Txs[0])
	if len(raw) != 308 || binary.LittleEndian.Uint32(raw[:4]) != 304 {
		return errors.New("B10_P7_SELECTION_ENCODING")
	}
	marker := raw[4:]
	for _, offset := range []int{8, 40, 72, 104, 136, 176, 208, 240, 272} {
		if bytes.Equal(marker[offset:offset+32], make([]byte, 32)) {
			return errors.New("B10_P7_SELECTION_ZERO_ID")
		}
	}
	if string(marker[:8]) != "CECLIF01" || binary.LittleEndian.Uint64(marker[168:176]) != 14 || hex.EncodeToString(marker[136:168]) != f.genesisSHA || hex.EncodeToString(marker[240:272]) != b10LifetimeProfile || !bytes.Equal(marker[176:208], selected.Block.AppHash) || !bytes.Equal(marker[208:240], cut.Block.Hash()) {
		return errors.New("B10_P7_SELECTION_BINDING")
	}
	// Read only the public canonical NAM envelope needed to bind all marker IDs.
	var wrapper struct {
		Genesis string `json:"nam_genesis_hex"`
		Config  string `json:"config_hash_hex"`
	}
	if json.Unmarshal(f.genesis.AppState, &wrapper) != nil {
		return errors.New("B10_P7_GENESIS_WRAPPER")
	}
	nam, err := hex.DecodeString(wrapper.Genesis)
	if err != nil || len(nam) < 5+12+64+32 || string(nam[:5]) != "NAMI2" {
		return errors.New("B10_P7_GENESIS_SHAPE")
	}
	rest := nam[5:]
	var bootstrap []byte
	for i := 0; i < 3; i++ {
		if len(rest) < 4 {
			return errors.New("B10_P7_GENESIS_SHAPE")
		}
		size := uint64(binary.LittleEndian.Uint32(rest[:4]))
		rest = rest[4:]
		if size > uint64(len(rest)) {
			return errors.New("B10_P7_GENESIS_SHAPE")
		}
		if i == 0 {
			bootstrap = rest[:int(size)]
		}
		rest = rest[int(size):]
	}
	if len(bootstrap) != 70 || string(bootstrap[:5]) != "NAMB1" || len(rest) < 64 || !bytes.Equal(marker[8:40], bootstrap[5:37]) || hex.EncodeToString(marker[40:72]) != wrapper.Config || !bytes.Equal(marker[72:104], rest[:32]) || !bytes.Equal(marker[104:136], nam[len(nam)-32:]) {
		return errors.New("B10_P7_SELECTION_CONTEXT_IDS")
	}
	// The new boundary forbids evidence-bearing selection blocks. The complete
	// native input is fixed by independently checked current/next authorities.
	if len(selected.Block.Evidence.Evidence) != 0 {
		return errors.New("B10_P7_SELECTION_EVIDENCE")
	}
	native := []byte("CECNI\x01\x00")
	for _, height := range []int64{15, 16} {
		vals, err := s07RosterAt(f, height)
		if err != nil {
			return err
		}
		rows := append([]*types.Validator(nil), vals.Validators...)
		sort.Slice(rows, func(i, j int) bool { return bytes.Compare(rows[i].PubKey.Bytes(), rows[j].PubKey.Bytes()) < 0 })
		native = binary.LittleEndian.AppendUint32(native, uint32(len(rows)))
		for _, v := range rows {
			native = append(native, v.PubKey.Bytes()...)
			native = binary.LittleEndian.AppendUint64(native, uint64(v.VotingPower))
		}
	}
	evidenceHash, _ := hex.DecodeString(digest(selected.Block.EvidenceHash))
	native = append(native, evidenceHash...)
	native = binary.LittleEndian.AppendUint32(native, 0)
	identity := b10P7DomainDigest([]byte("CEC/DPoS/native-finalized-input/v1"), native)
	if !bytes.Equal(marker[272:304], identity) {
		return errors.New("B10_P7_SELECTION_NATIVE_INPUT")
	}
	// Every boundary signature must have its exact retained request/response.
	names, err := os.ReadDir(filepath.Join(filepath.Dir(f.root), "driver-decisions"))
	if err != nil || len(names) > 1025 {
		return errors.New("B10_P7_SELECTION_DECISIONS")
	}
	found := map[int64]bool{}
	for seq := len(names) / 2; seq >= 1 && (!found[15] || !found[16]); seq-- {
		path := filepath.Join(filepath.Dir(f.root), "driver-decisions", fmt.Sprintf("%04d-request.json", seq))
		raw, err := b05F1Read(path)
		if err != nil {
			continue
		}
		var request s07BlockRequest
		if json.Unmarshal(raw, &request) != nil || request.Op != "block" || (request.Height != 15 && request.Height != 16) {
			continue
		}
		if found[request.Height] {
			return errors.New("B10_P7_REPEATED_BOUNDARY_DUTY")
		}
		result, err := b05F1Read(filepath.Join(filepath.Dir(f.root), "driver-decisions", fmt.Sprintf("%04d-response.json", seq)))
		var response struct {
			Op     string `json:"op"`
			Height int64  `json:"height"`
			Hash   string `json:"block_hash_hex"`
		}
		block := selected.Block
		if request.Height == 16 {
			block = anchor.Block
		}
		if err != nil || json.Unmarshal(result, &response) != nil || response.Op != "block" || response.Height != request.Height || response.Hash != hex.EncodeToString(block.Hash()) || request.Header != hex.EncodeToString(block.AppHash) || len(request.Entries) != len(block.Txs) {
			return errors.New("B10_P7_BOUNDARY_RESPONSE")
		}
		for i, entry := range request.Entries {
			if entry != hex.EncodeToString(block.Txs[i]) {
				return errors.New("B10_P7_BOUNDARY_REQUEST")
			}
		}
		found[request.Height] = true
	}
	if !found[15] || !found[16] {
		return errors.New("B10_P7_BOUNDARY_HISTORY_MISSING")
	}
	f.lifetimeSelected = true
	return nil
}
func b10P7DomainDigest(domain, part []byte) []byte {
	raw := binary.LittleEndian.AppendUint64(nil, uint64(len(domain)))
	raw = append(raw, domain...)
	raw = binary.LittleEndian.AppendUint64(raw, uint64(len(part)))
	raw = append(raw, part...)
	result, _ := hex.DecodeString(digest(raw))
	return result
}

func TestB10P7ExactSelectionAndOriginalPrefix(t *testing.T) {
	testB10SupplyVestingExactSelection(t, b10LifetimeSchema, b10LifetimeProfile)
	testB10P3ResumeH0AndCompletePrefix(t, b10P7Prefix)
}
func TestB10P7MissingBoundaryCannotAuthorizeSignature(t *testing.T) {
	descriptor, _ := json.Marshal(map[string]interface{}{"schema_version": b10LifetimeSchema, "staking": map[string]string{"local_profile_hex": b10LifetimeProfile}})
	app, _ := json.Marshal(map[string]string{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(descriptor)})
	fixture := s03Fixture{root: t.TempDir(), genesis: &types.GenesisDoc{AppState: app}, height: 16}
	request, _ := json.Marshal(s07BlockRequest{Op: "block", Height: 17, Header: hex.EncodeToString(make([]byte, 32))})
	if _, err := s07Block(&fixture, request); err == nil || fixture.height != 16 || fixture.lifetimeSelected {
		t.Fatal("missing transition granted successor signing")
	}
	fixture.height = 32
	request, _ = json.Marshal(s07BlockRequest{Op: "block", Height: 33, Header: hex.EncodeToString(make([]byte, 32))})
	if _, err := s07Block(&fixture, request); err == nil || fixture.height != 32 {
		t.Fatal("aggregate horizon granted signature")
	}
}
