package main

// Isolated fixture-only signing authority exists exclusively in this process.
// Standalone RPC certificate variations preserve the block's embedded LastCommit.
import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	rpctypes "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/types"
)

func llwrPrefixKeys() ([]types.GenesisValidator, map[string]ed25519.PrivKey) {
	validators := make([]types.GenesisValidator, 9)
	keys := make(map[string]ed25519.PrivKey, 9)
	for i := range validators {
		key := ed25519.GenPrivKey()
		validators[i] = types.GenesisValidator{Address: key.PubKey().Address(), PubKey: key.PubKey(), Power: 10}
		keys[string(key.PubKey().Address())] = key
	}
	return validators, keys
}
func llwrPrefixErase(keys map[string]ed25519.PrivKey) {
	for _, k := range keys {
		for i := range k {
			k[i] = 0
		}
	}
}
func llwrPrefixVariation(t *testing.T, source, out, kind string, end int64, fixtureKeys ...map[string]ed25519.PrivKey) {
	t.Helper()
	if os.Mkdir(out, 0700) != nil {
		t.Fatal("PREFIX_FIXTURE_DIRECTORY")
	}
	for h := int64(1); h <= end; h++ {
		for _, role := range []string{"block", "commit"} {
			raw, e := llwrRead(filepath.Join(source, fmt.Sprintf("%s-%d.json", role, h)), maxFileBytes)
			if e != nil {
				t.Fatal("PREFIX_FIXTURE_READ")
			}
			if role == "commit" && h == 1 {
				var signed rpctypes.ResultCommit
				if cmtjson.Unmarshal(raw, &signed) != nil {
					t.Fatal("PREFIX_FIXTURE_DECODE")
				}
				switch kind {
				case "seven-noncanonical":
					for i := 7; i < 9; i++ {
						signed.Commit.Signatures[i] = types.NewCommitSigAbsent()
					}
					signed.CanonicalCommit = false
				case "six-insufficient":
					for i := 6; i < 9; i++ {
						signed.Commit.Signatures[i] = types.NewCommitSigAbsent()
					}
					signed.CanonicalCommit = true
				case "invalid-extra-signature":
					signed.Commit.Signatures[8].Signature[0] ^= 1
				case "duplicate-signer":
					signed.Commit.Signatures[8] = signed.Commit.Signatures[0]
				case "foreign-signer":
					signed.Commit.Signatures[8].ValidatorAddress = ed25519.GenPrivKey().PubKey().Address()
				case "signed-round-one":
					if len(fixtureKeys) != 1 {
						t.Fatal("PREFIX_FIXTURE_SIGNING_SCOPE")
					}
					signed.Commit.Round = 1
					for i := range signed.Commit.Signatures {
						vote := signed.Commit.GetVote(int32(i))
						key, present := fixtureKeys[0][string(vote.ValidatorAddress)]
						if !present {
							t.Fatal("PREFIX_FIXTURE_SIGNING_SCOPE")
						}
						vote.Signature, e = key.Sign(types.VoteSignBytes(signed.Header.ChainID, vote.ToProto()))
						if e != nil {
							t.Fatal("PREFIX_FIXTURE_SIGNING")
						}
						signed.Commit.Signatures[i] = vote.CommitSig()
					}
				case "round":
					signed.Commit.Round++
				case "height":
					signed.Commit.Height++
				case "part-set":
					signed.Commit.BlockID.PartSetHeader.Total++
				case "header":
					signed.Header.AppHash[0] ^= 1
				}
				raw, e = cmtjson.Marshal(signed)
				if e != nil {
					t.Fatal("PREFIX_FIXTURE_ENCODE")
				}
			}
			if role == "block" && h == 2 {
				var block rpctypes.ResultBlock
				if cmtjson.Unmarshal(raw, &block) != nil {
					t.Fatal("PREFIX_FIXTURE_DECODE")
				}
				switch kind {
				case "payload":
					block.Block.Txs = []types.Tx{types.Tx{1, 2, 3}}
				case "predecessor":
					block.Block.LastBlockID.Hash[0] ^= 1
				case "embedded-round":
					block.Block.LastCommit.Round++
				case "embedded-height":
					block.Block.LastCommit.Height++
				case "embedded-part-set":
					block.Block.LastCommit.BlockID.PartSetHeader.Total++
				}
				raw, e = cmtjson.Marshal(block)
				if e != nil {
					t.Fatal("PREFIX_FIXTURE_ENCODE")
				}
			}
			if kind == "envelope" {
				var value interface{}
				if json.Unmarshal(raw, &value) != nil {
					t.Fatal("PREFIX_FIXTURE_ENVELOPE")
				}
				raw, e = json.MarshalIndent(map[string]interface{}{"jsonrpc": "2.0", "id": 7, "result": value}, "", "  ")
				if e != nil {
					t.Fatal("PREFIX_FIXTURE_ENVELOPE")
				}
			}
			if llwrWrite(filepath.Join(out, fmt.Sprintf("%s-%d.json", role, h)), raw) != nil {
				t.Fatal("PREFIX_FIXTURE_WRITE")
			}
		}
	}
}

func TestLLWRRetainedPrefixNativeCertificateVariations(t *testing.T) {
	validators, keys := llwrPrefixKeys()
	defer llwrPrefixErase(keys)
	initial := bytes.Repeat([]byte{1}, 32)
	params := types.DefaultConsensusParams()
	params.Block.MaxBytes = 32 * 1024 * 1024
	doc := &types.GenesisDoc{GenesisTime: time.Unix(1700000000, 0).UTC(), ChainID: "llwr-n9-native-structural-only", InitialHeight: 1, ConsensusParams: params, Validators: validators, AppHash: initial, AppState: json.RawMessage(`{}`)}
	raw, e := cmtjson.Marshal(doc)
	if e != nil {
		t.Fatal("PREFIX_FIXTURE_GENESIS")
	}
	genesis, roster, e := loadGenesis(raw)
	if e != nil {
		t.Fatal("PREFIX_FIXTURE_GENESIS")
	}
	dir := t.TempDir()
	gp := filepath.Join(dir, "engine-genesis.json")
	blocks := filepath.Join(dir, "nine")
	if llwrWrite(gp, raw) != nil || os.Mkdir(blocks, 0700) != nil {
		t.Fatal("PREFIX_FIXTURE_STORAGE")
	}
	rows := []llwrScheduleRow{{Schema: "cec-llwr-signed-schedule-row-v1", Height: 1, HeaderAppHashHex: hex.EncodeToString(initial), PostAppHashHex: hex.EncodeToString(initial), EntriesHex: []string{}}, {Schema: "cec-llwr-signed-schedule-row-v1", Height: 2, HeaderAppHashHex: hex.EncodeToString(initial), PostAppHashHex: hex.EncodeToString(initial), EntriesHex: []string{}}}
	if _, e = llwrBuildBlocks(genesis, roster, keys, rows, blocks); e != nil {
		t.Fatal("PREFIX_FIXTURE_BUILD")
	}
	for _, kind := range []string{"identical", "seven-noncanonical", "envelope", "six-insufficient", "invalid-extra-signature", "duplicate-signer", "foreign-signer", "round", "height", "part-set", "header", "payload", "predecessor", "embedded-round", "embedded-height", "embedded-part-set"} {
		t.Run(kind, func(t *testing.T) {
			out := filepath.Join(dir, kind)
			llwrPrefixVariation(t, blocks, out, kind, 2)
			var verified bytes.Buffer
			err := runFrom(gp, digest(raw), out, 2, nil, true, &verified)
			valid := kind == "identical" || kind == "seven-noncanonical" || kind == "envelope"
			if (err == nil) != valid {
				t.Fatal("PREFIX_FIXTURE_NATIVE_DISPOSITION")
			}
		})
	}
}

// Explicit bounded CEC author job. Three empty checkpoints are derived by the
// production ledger in the pinned driver, then genuinely n9 native-signed here.
func TestLLWRBuildRetainedPrefixFixture(t *testing.T) {
	directory := os.Getenv("CEC_LLWR_PREFIX_FIXTURE_DIRECTORY")
	driver := os.Getenv("CEC_LLWR_PREFIX_FIXTURE_DRIVER")
	driverSHA := os.Getenv("CEC_LLWR_PREFIX_FIXTURE_DRIVER_SHA256")
	if directory == "" && driver == "" && driverSHA == "" {
		t.Skip("explicit retained-prefix offline CEC fixture not selected")
	}
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || llwrCanonical(directory, true) != nil || llwrCanonical(driver, false) != nil {
		t.Fatal("PREFIX_FIXTURE_PATH")
	}
	parent, e := os.Stat(filepath.Dir(directory))
	if e != nil || !parent.IsDir() || parent.Mode().Perm() != 0700 || os.Mkdir(directory, 0700) != nil {
		t.Fatal("PREFIX_FIXTURE_PRIVATE_NEW_DIRECTORY")
	}
	validators, keys := llwrPrefixKeys()
	defer llwrPrefixErase(keys)
	public := make([]string, len(validators))
	for i, v := range validators {
		public[i] = hex.EncodeToString(v.PubKey.Bytes())
	}
	rosterRaw, e := json.Marshal(map[string]interface{}{"schema": "cec-llwr-native-roster-v1", "public_keys_hex": public, "equal_power": 10, "fixture_only": true})
	if e != nil || llwrWrite(filepath.Join(directory, "native-roster.json"), rosterRaw) != nil {
		t.Fatal("PREFIX_FIXTURE_ROSTER")
	}
	if e = llwrRunDriver(driver, driverSHA, directory, 180); e != nil {
		t.Fatal("PREFIX_FIXTURE_CEC_DRIVER")
	}
	metadataRaw, e := llwrRead(filepath.Join(directory, "cec-fixture.json"), 16384)
	if e != nil {
		t.Fatal("PREFIX_FIXTURE_CEC_CONTEXT")
	}
	var metadata struct {
		Schema  string `json:"schema"`
		Heights int64  `json:"heights"`
		Chain   string `json:"chain_id"`
		Initial string `json:"genesis_app_hash_hex"`
	}
	if json.Unmarshal(metadataRaw, &metadata) != nil || metadata.Schema != "cec-llwr-prefix-component-cec-v1" || metadata.Heights != 3 {
		t.Fatal("PREFIX_FIXTURE_CEC_CONTEXT")
	}
	initial, e := llwrHash(metadata.Initial)
	if e != nil {
		t.Fatal("PREFIX_FIXTURE_CEC_CONTEXT")
	}
	app, e := llwrRead(filepath.Join(directory, "app-state.json"), maxFileBytes)
	if e != nil {
		t.Fatal("PREFIX_FIXTURE_CEC_APP")
	}
	params := types.DefaultConsensusParams()
	params.Block.MaxBytes = 32 * 1024 * 1024
	doc := &types.GenesisDoc{GenesisTime: time.Unix(1700000000, 0).UTC(), ChainID: metadata.Chain, InitialHeight: 1, ConsensusParams: params, Validators: validators, AppHash: initial, AppState: app}
	raw, e := cmtjson.Marshal(doc)
	if e != nil {
		t.Fatal("PREFIX_FIXTURE_GENESIS")
	}
	genesis, roster, e := loadGenesis(raw)
	if e != nil || llwrWrite(filepath.Join(directory, "engine-genesis.json"), raw) != nil {
		t.Fatal("PREFIX_FIXTURE_GENESIS")
	}
	rows, e := llwrReadSchedule(filepath.Join(directory, "schedule.jsonl"), initial, 3, false)
	if e != nil {
		t.Fatal("PREFIX_FIXTURE_SCHEDULE")
	}
	blocks := filepath.Join(directory, "nine")
	if os.Mkdir(blocks, 0700) != nil {
		t.Fatal("PREFIX_FIXTURE_BLOCKS")
	}
	manifest, e := llwrBuildBlocks(genesis, roster, keys, rows, blocks)
	if e != nil {
		t.Fatal("PREFIX_FIXTURE_BUILD")
	}
	for _, kind := range []string{"seven-noncanonical", "identical", "envelope", "six-insufficient", "invalid-extra-signature", "duplicate-signer", "foreign-signer", "round", "height", "part-set", "header", "payload", "predecessor", "embedded-round", "embedded-height", "embedded-part-set"} {
		llwrPrefixVariation(t, blocks, filepath.Join(directory, kind), kind, 3)
	}
	llwrPrefixVariation(t, blocks, filepath.Join(directory, "lower-tip"), "identical", 1)
	llwrPrefixVariation(t, blocks, filepath.Join(directory, "signed-round-one"), "signed-round-one", 3, keys)
	var validRound bytes.Buffer
	if runFrom(filepath.Join(directory, "engine-genesis.json"), digest(raw), filepath.Join(directory, "signed-round-one"), 3, nil, true, &validRound) != nil {
		t.Fatal("PREFIX_FIXTURE_VALID_ROUND_NATIVE_AUTH")
	}

	wrongStateRows := append([]llwrScheduleRow(nil), rows...)
	wrongStateRows[1].HeaderAppHashHex = hex.EncodeToString(bytes.Repeat([]byte{0xff}, 32))
	wrongState := filepath.Join(directory, "signed-wrong-apphash")
	if os.Mkdir(wrongState, 0700) != nil {
		t.Fatal("PREFIX_FIXTURE_DIRECTORY")
	}
	if _, e = llwrBuildBlocks(genesis, roster, keys, wrongStateRows, wrongState); e != nil {
		t.Fatal("PREFIX_FIXTURE_NEGATIVE_BUILD")
	}

	manifest["engine_genesis_sha256"] = digest(raw)
	manifest["driver_sha256"] = driverSHA
	manifest["classification"] = "fresh signed offline component; CEC qualification independently required"
	encoded, e := json.Marshal(manifest)
	if e != nil || llwrWrite(filepath.Join(directory, "fixture-manifest.json"), encoded) != nil {
		t.Fatal("PREFIX_FIXTURE_MANIFEST")
	}
}
