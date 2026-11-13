package main

// B05-F2's stopped retained-custody check. Replay uses the ordinary journal
// verifier in a scratch guard, with no FilePV, signer, node or append capability.
import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
)

const b05F2Root = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b05/native-01"
const b05F2Run = "82e531f6c8e5117cce8b385e89b5d95a"
const b05F2Config = "6d0e4be1e16589822225907e2d028bcc971e23a84a5885da344bae0354a89870"
const b05F2Genesis = "a0d01757ea62ee5d59c57d53a26b4f1a0f89f1ae3415569ea4a6df54e43ee8b1"

type b05F2HRS struct {
	Height int64 `json:"height"`
	Round  int32 `json:"round"`
	Step   int8  `json:"step"`
}

func (a b05F2HRS) less(b b05F2HRS) bool {
	return a.Height < b.Height || a.Height == b.Height && (a.Round < b.Round || a.Round == b.Round && a.Step < b.Step)
}

func b05F2ReadCustody(i int, public string) (row map[string]any, err error) {
	home, directory := filepath.Join(b05F2Root, fmt.Sprintf("v%d/engine", i)), filepath.Join(b05F2Root, fmt.Sprintf("v%d/guard", i))
	for _, p := range []string{home, filepath.Join(home, "config"), filepath.Join(home, "data"), directory} {
		if e := privateDir(p); e != nil {
			return nil, e
		}
	}
	var files []*os.File
	defer func() {
		for j := len(files) - 1; j >= 0; j-- {
			if e := files[j].Close(); err == nil && e != nil {
				err = e
			}
		}
	}()
	key, state, node := nativePaths(home)
	for _, p := range []string{filepath.Join(directory, "owner.lock"), key} {
		f, e := openRegular(p, syscall.O_RDONLY, true, maxPrivateFile)
		if e != nil {
			return nil, e
		}
		files = append(files, f)
		if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
			return nil, errors.New("B05_F2_CUSTODY_OWNED")
		}
	}
	protected := []string{key, state, node, filepath.Join(directory, "journal.bin"), filepath.Join(home, "config/config.toml"), filepath.Join(home, "config/genesis.json")}
	before := map[string]string{}
	for _, p := range protected {
		raw, e := readFile(p, true, maxJournal)
		if e != nil {
			return nil, e
		}
		before[p] = sha(raw)
		clear(raw)
	}
	f, e := openRegular(filepath.Join(directory, "journal.bin"), syscall.O_RDONLY, true, maxJournal)
	if e != nil {
		return nil, e
	}
	files = append(files, f)
	g := &guard{disk: osDisk{}, directoryLock: files[0]}
	j := newJournal(f, osDisk{})
	maxDecision, maxCommitted := b05F2HRS{}, b05F2HRS{}
	kinds := map[string]int{}
	if e = j.read(func(r record) error {
		if e := g.acceptRecord(r); e != nil {
			return e
		}
		kinds[r.Kind]++
		if r.Kind == "PREPARE" {
			request, e := g.decodeRequest(g.pending.Kind, g.pending.Request)
			if e != nil {
				return e
			}
			h := b05F2HRS{}
			switch v := request.(type) {
			case *cmtproto.Vote:
				h = b05F2HRS{v.Height, v.Round, 2}
				if v.Type == cmtproto.PrecommitType {
					h.Step = 3
				}
			case *cmtproto.Proposal:
				h = b05F2HRS{v.Height, v.Round, 1}
			default:
				return errors.New("B05_F2_CUSTODY_REQUEST")
			}
			if maxDecision.less(h) {
				maxDecision = h
			}
		}
		s, h, _, _, e := stateFields(g.expectedState)
		if e != nil {
			return e
		}
		v := b05F2HRS{h, s.Round, s.Step}
		if maxCommitted.less(v) {
			maxCommitted = v
		}
		return nil
	}); e != nil {
		return nil, e
	}
	if g.pv != nil || g.pending != nil || g.terminalFence != nil || g.successor != nil || g.rotationIntent != nil || g.rotationResult != nil ||
		g.genesisPopIntent == nil || g.genesisPopResult == nil || !validGuardIdentity(g.id) || g.id.Home != home || g.id.GuardDirectory != directory || g.id.PublicKey != public || g.id.CustodyRole != "" {
		return nil, errors.New("B05_F2_COMPLETE_CUSTODY")
	}
	raw, e := readFile(key, true, maxPrivateFile)
	if e != nil {
		return nil, e
	}
	pub, e := keyPublic(raw, false)
	keyHash := sha(raw)
	clear(raw)
	if e != nil || keyHash != g.id.KeySHA256 || hex.EncodeToString(pub) != public {
		return nil, errors.New("B05_F2_KEY_BINDING")
	}
	raw, e = readFile(node, true, maxPrivateFile)
	if e != nil {
		return nil, e
	}
	pub, e = keyPublic(raw, true)
	nodeHash := sha(raw)
	clear(raw)
	nodeID := sha256.Sum256(pub)
	if e != nil || nodeHash != g.id.NodeKeySHA256 || hex.EncodeToString(nodeID[:20]) != g.id.NodeID {
		return nil, errors.New("B05_F2_NODE_BINDING")
	}
	raw, e = readFile(state, true, maxPrivateFile)
	if e != nil {
		return nil, e
	}
	s, h, _, _, e := stateFields(raw)
	if e != nil || !bytes.Equal(raw, g.expectedState) {
		return nil, errors.New("B05_F2_FILEPV_JOURNAL")
	}
	clear(raw)
	if i < 4 {
		if g.bound == nil {
			return nil, errors.New("B05_F2_BOUND_ORIGINAL")
		}
		_, b, e := validatedGenesis(home, g.id, launchOptions{RunID: b05F2Run, CECConfigHash: b05F2Config, GenesisSHA256: b05F2Genesis})
		if e != nil {
			return nil, e
		}
		b.LeaseDevice, b.LeaseInode, e = lockIdentity(files[0])
		if e != nil || b != *g.bound {
			return nil, errors.New("B05_F2_ORIGINAL_CONTEXT")
		}
	} else if g.bound != nil || j.sequence != 3 || h != 0 || maxDecision.Height != 0 || g.genesisPopIntent.Schema != continuityLivePopSchema {
		return nil, errors.New("B05_F2_UNTOUCHED_SUCCESSOR")
	}
	for _, p := range protected {
		raw, e := readFile(p, true, maxJournal)
		if e != nil {
			return nil, e
		}
		same := sha(raw) == before[p]
		clear(raw)
		if !same {
			return nil, errors.New("B05_F2_CUSTODY_CHANGED")
		}
	}
	for _, f := range files {
		if e := sameNamedFile(f); e != nil {
			return nil, e
		}
	}
	hashes := map[string]string{}
	for p, digest := range before {
		rel, _ := filepath.Rel(b05F2Root, p)
		hashes[rel] = digest
	}
	return map[string]any{"engine_index": i, "public_key_hex": public, "journal_sequence": j.sequence, "journal_bytes": j.size, "journal_tip_sha256": j.tip, "record_kinds": kinds, "maximum_private_decision": maxDecision, "maximum_committed_signature": maxCommitted, "filepv": b05F2HRS{h, s.Round, s.Step}, "pending_intent": false, "sources_unchanged": true, "protected_sha256": hashes, "genesis_possession_request_sha256": g.genesisPopResult.RequestSHA256}, nil
}

func TestB05F2RetainedCustody(t *testing.T) {
	if os.Getenv("CEC_B05_F2_CUSTODY") != "verify" {
		t.Skip("explicit stopped retained B05 selection")
	}
	output := os.Getenv("CEC_B05_F2_CUSTODY_OUTPUT")
	expected := filepath.Join(filepath.Dir(b05F2Root), "../dpos-b05-f2/private-custody.json")
	expected = filepath.Clean(expected)
	if output != expected || privateDir(filepath.Dir(output)) != nil || privateDir(b05F2Root) != nil {
		t.Fatal("B05_F2_CUSTODY_OUTPUT")
	}
	raw, e := readFile(filepath.Join(b05F2Root, "network.json"), true, maxPrivateFile)
	if e != nil {
		t.Fatal("B05_F2_NETWORK")
	}
	var network struct {
		RunID string `json:"run_id"`
		Nodes []struct {
			Index  int    `json:"index"`
			Public string `json:"public_key_hex"`
		} `json:"nodes"`
	}
	if json.Unmarshal(raw, &network) != nil || network.RunID != b05F2Run || len(network.Nodes) != 5 {
		t.Fatal("B05_F2_NETWORK")
	}
	rows := []map[string]any{}
	for i, n := range network.Nodes {
		if n.Index != i || !lowerHex(n.Public, 32) {
			t.Fatal("B05_F2_NATIVE_IDENTITY")
		}
		row, e := b05F2ReadCustody(i, n.Public)
		if e != nil {
			t.Fatalf("B05_F2_SLOT_%d: %v", i, e)
		}
		rows = append(rows, row)
	}
	value := map[string]any{"status": "PASS", "schema": "cec-dpos-b05-f2-private-custody-v1", "root": b05F2Root, "run_id": b05F2Run, "config_hash": b05F2Config, "genesis_sha256": b05F2Genesis, "method": "complete ordinary journal.read/guard.acceptRecord signature/context replay into scratch guard; no FilePV/signer; exclusive original owner/key locks, exact expectedState/current FilePV join", "slots": rows}
	raw, e = json.MarshalIndent(value, "", "  ")
	if e != nil {
		t.Fatal("B05_F2_ENCODE")
	}
	f, e := createPrivate(output)
	if e != nil {
		t.Fatal("B05_F2_CREATE")
	}
	if _, e = f.Write(append(raw, '\n')); e != nil {
		f.Close()
		t.Fatal("B05_F2_WRITE")
	}
	if e = f.Sync(); e != nil {
		f.Close()
		t.Fatal("B05_F2_SYNC")
	}
	if e = f.Close(); e != nil {
		t.Fatal("B05_F2_CLOSE")
	}
	if e = syncDirectory(filepath.Dir(output), osDisk{}, "b05_f2_custody"); e != nil {
		t.Fatal("B05_F2_DIRECTORY_SYNC")
	}
}
