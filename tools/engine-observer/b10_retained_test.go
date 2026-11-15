package main

// A1 signed-offline producer guards. These checks preserve original native
// signing decisions; Rust independently authenticates full CEC genesis replay.
import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/cometbft/cometbft/types"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

const b10A1SegmentBlocks int64 = 20

func b10A1CheckRetainedSelection(f *s03Fixture, boundary int64) error {
	if f.retainedBoundary == boundary {
		return nil
	}
	if f.height < boundary || boundary < b10A1SegmentBlocks || boundary > 60 || boundary%b10A1SegmentBlocks != 0 {
		return errors.New("B10_A1_SELECTION_NOT_ANCHORED")
	}
	descriptor, err := readNativeDescriptorSelection(f.genesis)
	if err != nil || descriptor.Schema != b10RetainedSchema || descriptor.Staking.Profile != b10RetainedProfile {
		return errors.New("B10_A1_SELECTION_CONTEXT")
	}
	cut, _, err := s07ReadBlock(f, boundary-2)
	if err != nil {
		return err
	}
	selected, selectedCommit, err := s07ReadBlock(f, boundary-1)
	if err != nil {
		return err
	}
	anchor, anchorCommit, err := s07ReadBlock(f, boundary)
	if err != nil {
		return err
	}
	if cut.Block == nil || selected.Block == nil || anchor.Block == nil || !bytes.Equal(selected.Block.LastBlockID.Hash, cut.Block.Hash()) || !bytes.Equal(anchor.Block.LastBlockID.Hash, selected.Block.Hash()) || !bytes.Equal(selected.Block.NextValidatorsHash, anchor.Block.ValidatorsHash) || len(anchor.Block.AppHash) != 32 || bytes.Equal(anchor.Block.AppHash, make([]byte, 32)) {
		return errors.New("B10_A1_SELECTION_CHAIN")
	}
	for _, row := range []struct {
		block  *types.Block
		signed *types.SignedHeader
	}{{selected.Block, selectedCommit}, {anchor.Block, anchorCommit}} {
		vals, err := s07RosterAt(f, row.block.Height)
		if err != nil || row.signed == nil || row.signed.Header == nil || row.signed.Commit == nil || !bytes.Equal(row.signed.Header.Hash(), row.block.Hash()) || vals.VerifyCommit(f.genesis.ChainID, types.BlockID{Hash: row.block.Hash(), PartSetHeader: row.signed.Commit.BlockID.PartSetHeader}, row.block.Height, row.signed.Commit) != nil {
			return errors.New("B10_A1_SELECTION_SIGNATURE")
		}
	}
	if len(selected.Block.Txs) != 1 {
		return errors.New("B10_A1_SELECTION_ENTRY_COUNT")
	}
	raw := []byte(selected.Block.Txs[0])
	if len(raw) != 388 || binary.LittleEndian.Uint32(raw[:4]) != 384 {
		return errors.New("B10_A1_SELECTION_ENCODING")
	}
	marker := raw[4:]
	for _, offset := range []int{8, 40, 72, 104, 136, 168, 256, 288, 320, 352} {
		if bytes.Equal(marker[offset:offset+32], make([]byte, 32)) {
			return errors.New("B10_A1_SELECTION_ZERO_ID")
		}
	}
	if string(marker[:8]) != "CECRSG01" || hex.EncodeToString(marker[8:40]) != b10RetainedProfile ||
		binary.LittleEndian.Uint64(marker[200:208]) != uint64(boundary/b10A1SegmentBlocks) ||
		binary.LittleEndian.Uint64(marker[240:248]) != uint64(boundary) ||
		binary.LittleEndian.Uint64(marker[248:256]) != uint64(boundary-2) ||
		hex.EncodeToString(marker[168:200]) != f.genesisSHA ||
		!bytes.Equal(marker[256:288], selected.Block.AppHash) || !bytes.Equal(marker[288:320], cut.Block.Hash()) {
		return errors.New("B10_A1_SELECTION_BINDING")
	}
	if boundary == b10A1SegmentBlocks {
		if !bytes.Equal(marker[208:240], make([]byte, 32)) {
			return errors.New("B10_A1_PREDECESSOR")
		}
	} else {
		previous, _, err := s07ReadBlock(f, boundary-b10A1SegmentBlocks-1)
		if err != nil || previous.Block == nil || len(previous.Block.Txs) != 1 {
			return errors.New("B10_A1_PREDECESSOR")
		}
		previousRaw := []byte(previous.Block.Txs[0])
		if len(previousRaw) != 388 || string(previousRaw[4:12]) != "CECRSG01" ||
			!bytes.Equal(marker[208:240], b10P7DomainDigest([]byte("CEC/retained-history-segment-selection/v1"), previousRaw[4:])) {
			return errors.New("B10_A1_PREDECESSOR")
		}
	}
	// Read only the public canonical NAM envelope needed to bind all marker IDs.
	var wrapper struct {
		Genesis string `json:"nam_genesis_hex"`
		Config  string `json:"config_hash_hex"`
	}
	if json.Unmarshal(f.genesis.AppState, &wrapper) != nil {
		return errors.New("B10_A1_GENESIS_WRAPPER")
	}
	nam, err := hex.DecodeString(wrapper.Genesis)
	if err != nil || len(nam) < 5+12+64+32 || string(nam[:5]) != "NAMI2" {
		return errors.New("B10_A1_GENESIS_SHAPE")
	}
	rest := nam[5:]
	var bootstrap []byte
	for i := 0; i < 3; i++ {
		if len(rest) < 4 {
			return errors.New("B10_A1_GENESIS_SHAPE")
		}
		size := uint64(binary.LittleEndian.Uint32(rest[:4]))
		rest = rest[4:]
		if size > uint64(len(rest)) {
			return errors.New("B10_A1_GENESIS_SHAPE")
		}
		if i == 0 {
			bootstrap = rest[:int(size)]
		}
		rest = rest[int(size):]
	}
	if len(bootstrap) != 70 || string(bootstrap[:5]) != "NAMB1" || len(rest) < 64 || !bytes.Equal(marker[40:72], bootstrap[5:37]) || hex.EncodeToString(marker[72:104]) != wrapper.Config || !bytes.Equal(marker[104:136], rest[:32]) || !bytes.Equal(marker[136:168], nam[len(nam)-32:]) {
		return errors.New("B10_A1_SELECTION_CONTEXT_IDS")
	}
	// The new boundary forbids evidence-bearing selection blocks. The complete
	// native input is fixed by independently checked current/next authorities.
	if len(selected.Block.Evidence.Evidence) != 0 {
		return errors.New("B10_A1_SELECTION_EVIDENCE")
	}
	native := []byte("CECNI\x01\x00")
	for _, height := range []int64{boundary - 1, boundary} {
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
	if !bytes.Equal(marker[352:384], identity) {
		return errors.New("B10_A1_SELECTION_NATIVE_INPUT")
	}
	// Every boundary signature must have its exact retained request/response.
	names, err := os.ReadDir(filepath.Join(filepath.Dir(f.root), "driver-decisions"))
	if err != nil || len(names) > 1025 {
		return errors.New("B10_A1_SELECTION_DECISIONS")
	}
	found := map[int64]bool{}
	for seq := len(names) / 2; seq >= 1 && (!found[boundary-1] || !found[boundary]); seq-- {
		path := filepath.Join(filepath.Dir(f.root), "driver-decisions", fmt.Sprintf("%04d-request.json", seq))
		raw, err := b05F1Read(path)
		if err != nil {
			continue
		}
		var request s07BlockRequest
		if json.Unmarshal(raw, &request) != nil || request.Op != "block" || (request.Height != boundary-1 && request.Height != boundary) {
			continue
		}
		if found[request.Height] {
			return errors.New("B10_A1_REPEATED_BOUNDARY_DUTY")
		}
		result, err := b05F1Read(filepath.Join(filepath.Dir(f.root), "driver-decisions", fmt.Sprintf("%04d-response.json", seq)))
		var response struct {
			Op     string `json:"op"`
			Height int64  `json:"height"`
			Hash   string `json:"block_hash_hex"`
		}
		block := selected.Block
		if request.Height == boundary {
			block = anchor.Block
		}
		if err != nil || json.Unmarshal(result, &response) != nil || response.Op != "block" || response.Height != request.Height || response.Hash != hex.EncodeToString(block.Hash()) || request.Header != hex.EncodeToString(block.AppHash) || len(request.Entries) != len(block.Txs) {
			return errors.New("B10_A1_BOUNDARY_RESPONSE")
		}
		for i, entry := range request.Entries {
			if entry != hex.EncodeToString(block.Txs[i]) {
				return errors.New("B10_A1_BOUNDARY_REQUEST")
			}
		}
		found[request.Height] = true
	}
	if !found[boundary-1] || !found[boundary] {
		return errors.New("B10_A1_BOUNDARY_HISTORY_MISSING")
	}
	f.retainedBoundary = boundary
	return nil
}

const b10A1Root = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p7-a1/retained-01"

func TestB10A1FixtureInitExactRoot(t *testing.T) {
	descriptor, _ := json.Marshal(map[string]interface{}{"schema_version": b10RetainedSchema, "staking": map[string]string{"local_profile_hex": b10RetainedProfile}})
	app, _ := json.Marshal(map[string]string{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(descriptor)})
	raw, _ := json.Marshal(map[string]string{"app_state_hex": hex.EncodeToString(app)})
	if b10P6FixtureInitRoot(filepath.Join(b10A1Root, "public"), raw) != nil {
		t.Fatal("exact A1 root refused")
	}
	if b10P6FixtureInitRoot(t.TempDir(), raw) == nil {
		t.Fatal("foreign A1 root admitted")
	}
}
