package main

// T03 native linkage regression. This test is included explicitly with the
// staged observer main.go and llwr_history_fixture_test.go, never a production
// source list. The existing fixture builder supplies fresh in-memory native
// keys; only public genesis, blocks and signatures are written. All branches
// and derived suffix directories remain separate and original bytes unchanged.
//
// Both incompatible branches are genuinely signed by the same fixture roster.
// This intentional offline equivocation is adversarial test construction, not
// evidence that either arbitrary entry/app hash is a valid CEC transition. No
// serialized nativePrefix DATA here creates a Rust VerifiedReplay capability.
// Rust protected-head restore, CEC fold equivalence and accepted no-change work
// need a separate genuine ApplicationGenesis/selected-head integration fixture.
import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	cmtjson "github.com/cometbft/cometbft/libs/json"
	rpctypes "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/types"
)

type llwrCompetingFixture struct {
	genesis, genesisSHA string
	a, b                string
	roster              *types.ValidatorSet
}

func llwrCompetingHistory(t *testing.T, differentResultCounts bool) llwrCompetingFixture {
	t.Helper()
	directory := t.TempDir()
	validators, keys := llwrKeys()
	t.Cleanup(func() {
		for address, key := range keys {
			for index := range key {
				key[index] = 0
			}
			delete(keys, address)
		}
	})
	params := types.DefaultConsensusParams()
	params.Block.MaxBytes = 32 * 1024 * 1024
	params.ABCI.VoteExtensionsEnableHeight = 0
	params.Version.App = 7
	genesis := &types.GenesisDoc{
		GenesisTime: time.Unix(1700000000, 123456789).UTC(),
		ChainID:     "llwr-competing-native-only", InitialHeight: 1,
		ConsensusParams: params, Validators: validators,
		AppHash: bytes.Repeat([]byte{1}, 32), AppState: json.RawMessage(`{}`),
	}
	raw, err := cmtjson.Marshal(genesis)
	if err != nil {
		t.Fatal("competing fixture genesis encoding")
	}
	checked, roster, err := loadGenesis(raw)
	if err != nil {
		t.Fatal("competing fixture genesis validation")
	}
	result := llwrCompetingFixture{
		genesis: filepath.Join(directory, "engine-genesis.json"), genesisSHA: digest(raw),
		a: filepath.Join(directory, "branch-a"), b: filepath.Join(directory, "branch-b"), roster: roster,
	}
	if llwrWrite(result.genesis, raw) != nil || os.Mkdir(result.a, 0700) != nil || os.Mkdir(result.b, 0700) != nil {
		t.Fatal("competing fixture storage")
	}
	row := func(height int64, before, after string, entries ...string) llwrScheduleRow {
		return llwrScheduleRow{Schema: "cec-llwr-signed-schedule-row-v1", Height: height,
			HeaderAppHashHex: strings.Repeat(before, 32), PostAppHashHex: strings.Repeat(after, 32), EntriesHex: entries}
	}
	common := row(1, "01", "02", "010203")
	a := []llwrScheduleRow{common, row(2, "02", "03", "a10203"), row(3, "03", "05", "a301")}
	b := []llwrScheduleRow{common, row(2, "02", "04", "b10203"), row(3, "04", "06", "b301")}
	if differentResultCounts {
		b[1].EntriesHex = append(b[1].EntriesHex, "b20203")
	}
	for _, branch := range []struct {
		directory string
		rows      []llwrScheduleRow
	}{{result.a, a}, {result.b, b}} {
		manifest, err := llwrBuildBlocks(checked, roster, keys, branch.rows, branch.directory)
		if err != nil || manifest["status"] != "CONSTRUCTED_NOT_CEC_QUALIFIED" {
			t.Fatal("competing fixture signed construction")
		}
	}
	// Signing is deterministic for fixed bytes under this one fresh roster;
	// repeat runs deliberately have fresh keys and therefore different hashes.
	for _, name := range []string{"block-1.json", "commit-1.json"} {
		first := llwrCompetingRead(t, result.a, name)
		if !bytes.Equal(first, llwrCompetingRead(t, result.b, name)) {
			t.Fatal("branches lack the exact common signed first checkpoint")
		}
	}
	return result
}

func llwrCompetingRead(t *testing.T, directory, name string) []byte {
	t.Helper()
	raw, err := llwrRead(filepath.Join(directory, name), maxFileBytes)
	if err != nil {
		t.Fatal("competing fixture bounded public read")
	}
	return raw
}

func llwrCompetingCopy(t *testing.T, sources map[int64]string) string {
	t.Helper()
	directory := t.TempDir()
	for height := int64(1); height <= 3; height++ {
		source, present := sources[height]
		if !present {
			continue
		}
		for _, kind := range []string{"block", "commit"} {
			name := fmt.Sprintf("%s-%d.json", kind, height)
			if llwrWrite(filepath.Join(directory, name), llwrCompetingRead(t, source, name)) != nil {
				t.Fatal("competing fixture immutable derived public write")
			}
		}
	}
	return directory
}

// Native output is DATA. This decoder requires a successful complete finite
// stream including EOF, and counts actual emitted batch work. It has no Rust
// authority conversion and does not infer wallet or CEC work from these counts.
type llwrCompetingReplay struct {
	start                         nativePrefix
	blocks                        map[int64]nativePrefix
	blockBytes, commitBytes       uint64
	commitsVerified, genesisBytes uint64
}

func llwrCompetingReplayFrom(t *testing.T, fixture llwrCompetingFixture, directory string, end int64, prefix *nativePrefix) llwrCompetingReplay {
	t.Helper()
	var output bytes.Buffer
	if err := runFrom(fixture.genesis, fixture.genesisSHA, directory, end, prefix, &output); err != nil {
		t.Fatal("native verifier rejected matching signed branch")
	}
	result := llwrCompetingReplay{blocks: make(map[int64]nativePrefix)}
	decoder := newReplayTestDecoder(output.Bytes())
	start := int64(0)
	if prefix != nil {
		start = prefix.Height
	}
	next, started, complete := start+1, false, false
	for {
		var frame struct {
			Schema          string       `json:"schema"`
			Prefix          nativePrefix `json:"prefix"`
			Height          int64        `json:"height"`
			VerifiedHeight  int64        `json:"verified_height"`
			BlockHash       string       `json:"block_hash_hex"`
			BlockBytes      uint64       `json:"block_bytes"`
			CommitBytes     uint64       `json:"commit_bytes"`
			CommitsVerified uint64       `json:"commits_verified"`
			GenesisBytes    uint64       `json:"genesis_bytes"`
		}
		err := decoder.Decode(&frame)
		if err == io.EOF {
			break
		}
		if err != nil || complete {
			t.Fatal("native output is not one complete stream with EOF")
		}
		switch frame.Schema {
		case "cec-native-observer-start-v2":
			if started || frame.Prefix.Height != start || frame.GenesisBytes == 0 {
				t.Fatal("native start population or work mismatch")
			}
			started, result.start, result.genesisBytes = true, frame.Prefix, frame.GenesisBytes
		case "cec-native-observer-block-v2":
			if !started || frame.Height != next || frame.Prefix.Height != next || frame.BlockHash != frame.Prefix.BlockHash {
				t.Fatal("native verified block order or identity mismatch")
			}
			if frame.BlockBytes != uint64(len(llwrCompetingRead(t, directory, fmt.Sprintf("block-%d.json", next)))) ||
				frame.CommitBytes != uint64(len(llwrCompetingRead(t, directory, fmt.Sprintf("commit-%d.json", next)))) ||
				frame.CommitsVerified != func() uint64 {
					if next == 1 {
						return 1
					}
					return 2
				}() {
				t.Fatal("native emitted batch work disagrees with actual fixture files")
			}
			result.blocks[next] = frame.Prefix
			result.blockBytes += frame.BlockBytes
			result.commitBytes += frame.CommitBytes
			result.commitsVerified += frame.CommitsVerified
			next++
		case "cec-native-observer-complete-v2":
			if !started || next != end+1 || frame.VerifiedHeight != end {
				t.Fatal("native complete height or population mismatch")
			}
			complete = true
		default:
			t.Fatal("unexpected native output schema")
		}
	}
	if !complete || len(result.blocks) != int(end-start) {
		t.Fatal("native verification lacked complete coverage")
	}
	return result
}

func llwrCompetingAssertSigned(t *testing.T, fixture llwrCompetingFixture, directory string, height int64) {
	t.Helper()
	var block rpctypes.ResultBlock
	var commit rpctypes.ResultCommit
	if cmtjson.Unmarshal(llwrCompetingRead(t, directory, fmt.Sprintf("block-%d.json", height)), &block) != nil ||
		cmtjson.Unmarshal(llwrCompetingRead(t, directory, fmt.Sprintf("commit-%d.json", height)), &commit) != nil ||
		block.Block == nil || commit.Commit == nil || commit.Header == nil {
		t.Fatal("signed competing checkpoint shape")
	}
	if len(commit.Commit.Signatures) != len(fixture.roster.Validators) || !bytes.Equal(commit.Header.Hash(), block.Block.Hash()) {
		t.Fatal("signed competing checkpoint lacks complete header/signatures")
	}
	for _, signature := range commit.Commit.Signatures {
		if signature.BlockIDFlag != types.BlockIDFlagCommit {
			t.Fatal("competing fixture must have every present signature")
		}
	}
	if fixture.roster.VerifyCommit(commit.Header.ChainID, block.BlockID, height, commit.Commit) != nil {
		t.Fatal("individual competing checkpoint signature invalid")
	}
}

func llwrCompetingAssertRefused(t *testing.T, fixture llwrCompetingFixture, directory string, prefix *nativePrefix, verifiedBeforeFailure int) {
	t.Helper()
	var output bytes.Buffer
	err := runFrom(fixture.genesis, fixture.genesisSHA, directory, 3, prefix, &output)
	if err == nil || !strings.Contains(err.Error(), "continuity") {
		t.Fatal("genuinely signed incompatible branch was not refused for continuity")
	}
	decoder := newReplayTestDecoder(output.Bytes())
	verified := 0
	for {
		var metadata map[string]interface{}
		err := decoder.Decode(&metadata)
		if err == io.EOF {
			break
		}
		if err != nil || decoder.kind == 3 {
			t.Fatal("failed branch emitted malformed frame or Complete")
		}
		if decoder.kind == 2 {
			verified++
		}
	}
	if verified != verifiedBeforeFailure {
		t.Fatal("failed branch verified count")
	}
}

func TestLLWRCompetingSignedTargetsAndOldCommonPrefix(t *testing.T) {
	fixture := llwrCompetingHistory(t, false)
	fullA := llwrCompetingReplayFrom(t, fixture, fixture.a, 3, nil)
	fullB := llwrCompetingReplayFrom(t, fixture, fixture.b, 3, nil)
	// These old proofs were completed at height one, before either target.
	firstA := llwrCompetingReplayFrom(t, fixture, fixture.a, 1, nil)
	firstB := llwrCompetingReplayFrom(t, fixture, fixture.b, 1, nil)
	commonA, commonB := firstA.blocks[1], firstB.blocks[1]
	a, b := fullA.blocks[2], fullB.blocks[2]
	if !reflect.DeepEqual(commonA, commonB) || !reflect.DeepEqual(commonA, fullA.blocks[1]) || !reflect.DeepEqual(commonB, fullB.blocks[1]) || a.BlockHash == b.BlockHash || a.PartSetHash == b.PartSetHash || fullA.blocks[3].BlockHash == fullB.blocks[3].BlockHash {
		t.Fatal("fixture lacks common prefix and incompatible full native target identities")
	}
	// Isolate full BlockID linkage: other retained native contexts, times and
	// post-results are identical. Refusal cannot be explained by foreign genesis.
	if a.GenesisSHA != b.GenesisSHA || a.ChainID != b.ChainID || a.ValidatorsHash != b.ValidatorsHash ||
		a.ConsensusHash != b.ConsensusHash || a.BlockVersion != b.BlockVersion || a.AppVersion != b.AppVersion ||
		a.TimeSeconds != b.TimeSeconds || a.TimeNanos != b.TimeNanos || a.ResultsHash != b.ResultsHash {
		t.Fatal("same-count competing prefix context unexpectedly differs")
	}
	for _, directory := range []string{fixture.a, fixture.b} {
		llwrCompetingAssertSigned(t, fixture, directory, 2)
		llwrCompetingAssertSigned(t, fixture, directory, 3)
	}
	suffixA := llwrCompetingCopy(t, map[int64]string{2: fixture.a, 3: fixture.a})
	suffixB := llwrCompetingCopy(t, map[int64]string{2: fixture.b, 3: fixture.b})
	for _, test := range []struct {
		suffix      string
		common, own nativePrefix
		full        llwrCompetingReplay
	}{
		{suffixA, commonB, a, fullA}, {suffixB, commonA, b, fullB},
	} {
		// The old common prefix came from the other branch before their fork,
		// and was actually emitted by a completed height-one native full
		// replay. Its old files are absent in this immutable suffix-only view.
		for _, name := range []string{"block-1.json", "commit-1.json"} {
			if _, err := os.Lstat(filepath.Join(test.suffix, name)); !os.IsNotExist(err) {
				t.Fatal("old prefix unexpectedly present")
			}
		}
		old := llwrCompetingReplayFrom(t, fixture, test.suffix, 3, &test.common)
		first := llwrCompetingReplayFrom(t, fixture, test.suffix, 2, &test.common)
		last := llwrCompetingReplayFrom(t, fixture, test.suffix, 3, &test.own)
		if !reflect.DeepEqual(old.blocks[3], test.full.blocks[3]) || !reflect.DeepEqual(first.blocks[2], test.own) || !reflect.DeepEqual(last.blocks[3], test.full.blocks[3]) ||
			!reflect.DeepEqual(old.start, test.common) || !reflect.DeepEqual(last.start, test.own) || first.blockBytes+last.blockBytes != old.blockBytes ||
			first.commitBytes+last.commitBytes != old.commitBytes || first.commitsVerified+last.commitsVerified != old.commitsVerified {
			t.Fatal("completed full and batched old-prefix suffix native results/work differ")
		}
	}
	llwrCompetingAssertRefused(t, fixture, suffixB, &a, 0)
	llwrCompetingAssertRefused(t, fixture, suffixA, &b, 0)
	// Every individual commit is valid, yet mixing branches in a full replay
	// fails before Complete. Original branch files remain untouched.
	mixed := llwrCompetingCopy(t, map[int64]string{1: fixture.a, 2: fixture.a, 3: fixture.b})
	llwrCompetingAssertSigned(t, fixture, mixed, 3)
	llwrCompetingAssertRefused(t, fixture, mixed, nil, 2)
}

func TestLLWRCompetingSignedTargetsWithDifferentResults(t *testing.T) {
	fixture := llwrCompetingHistory(t, true)
	a := llwrCompetingReplayFrom(t, fixture, fixture.a, 3, nil)
	b := llwrCompetingReplayFrom(t, fixture, fixture.b, 3, nil)
	firstA, firstB := a.blocks[2], b.blocks[2]
	if !reflect.DeepEqual(a.blocks[1], b.blocks[1]) || firstA.ResultsHash == firstB.ResultsHash {
		t.Fatal("different-count genuinely signed fixture lacks changed result commitment")
	}
	llwrCompetingAssertRefused(t, fixture, fixture.b, &firstA, 0)
	llwrCompetingAssertRefused(t, fixture, fixture.a, &firstB, 0)
}

func TestLLWRNativeNoChangeDoesNotStartMissingHistoryReplay(t *testing.T) {
	fixture := llwrCompetingHistory(t, false)
	full := llwrCompetingReplayFrom(t, fixture, fixture.a, 3, nil)
	actual := full.blocks[3]
	// Native batches must advance. This checks finite guard refusal only, not
	// Rust accepted no-change sync or zero total protected-store I/O. Missing
	// paths and zero emitted output prevent a fake full-history success claim.
	var output bytes.Buffer
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	if runFrom(missing, fixture.genesisSHA, missing, 3, &actual, &output) == nil || output.Len() != 0 {
		t.Fatal("native no-change must refuse without a replay stream")
	}
	// A genuinely advancing suffix still validates h3 without h1/h2 files.
	lastOnly := llwrCompetingCopy(t, map[int64]string{3: fixture.a})
	prefix := full.blocks[2]
	last := llwrCompetingReplayFrom(t, fixture, lastOnly, 3, &prefix)
	if !reflect.DeepEqual(last.blocks[3], actual) || last.commitsVerified != 2 || len(last.blocks) != 1 {
		t.Fatal("missing-old-files native suffix population mismatch")
	}
}
