package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	dbm "github.com/cometbft/cometbft-db"
	abci "github.com/cometbft/cometbft/abci/types"
	"github.com/cometbft/cometbft/consensus"
	"github.com/cometbft/cometbft/crypto/merkle"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/cometbft/cometbft/proxy"
	sm "github.com/cometbft/cometbft/state"
	"github.com/cometbft/cometbft/store"
	"github.com/cometbft/cometbft/types"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

func terminalResult(g *guard, hash []byte, height int64) (*abci.RequestFinalizeBlock, *abci.ResponseFinalizeBlock) {
	request := &abci.RequestFinalizeBlock{Height: height, Hash: hash}
	response := &abci.ResponseFinalizeBlock{AppHash: bytes.Repeat([]byte{0x37}, 32)}
	response.Events = []abci.Event{{Type: "cec.terminal", Attributes: []abci.EventAttribute{
		{Key: "reason", Value: terminalReason},
		{Key: "height", Value: strconv.FormatInt(height, 10)},
		{Key: "block_hash", Value: hex.EncodeToString(hash)},
		{Key: "app_hash", Value: hex.EncodeToString(response.AppHash)},
		{Key: "context", Value: g.bound.CECConfigHash},
	}}}
	return request, response
}

// Read-only reconciliation of the single consumed H01 fixture that stopped
// before evidence inclusion. It neither signs nor resumes the native node.
func TestS07H01StoppedUntriggeredAudit(t *testing.T) {
	root := os.Getenv("CEC_S07_H01_ROOT")
	if root == "" {
		t.Skip("explicit stopped untriggered H01 fixture only")
	}
	var stopped struct {
		Processes []struct {
			Exit *int `json:"exit_code"`
		} `json:"processes"`
	}
	raw, err := os.ReadFile(filepath.Join(root, "cleanup.json"))
	if err != nil || json.Unmarshal(raw, &stopped) != nil || len(stopped.Processes) < 8 {
		t.Fatal("original stopped handles required")
	}
	for _, child := range stopped.Processes {
		if child.Exit == nil {
			t.Fatal("owned process active")
		}
	}
	rows := []map[string]interface{}{}
	for index := 0; index < 4; index++ {
		home, directory := filepath.Join(root, fmt.Sprintf("v%d/engine", index)), filepath.Join(root, fmt.Sprintf("v%d/guard", index))
		g, err := openGuard(home, directory, false)
		if err != nil {
			t.Fatal("original signing history", err)
		}
		if g.terminalFence != nil || g.currentState() != nil {
			t.Fatal("unexpected fence or inconsistent private history")
		}
		_, highwater, _, _, err := stateFields(g.expectedState)
		if err != nil || highwater != 2 {
			t.Fatal("observed signing highwater")
		}
		journal, err := readFile(filepath.Join(directory, "journal.bin"), true, maxJournal)
		if err != nil {
			t.Fatal(err)
		}
		stateDB, err := dbm.NewGoLevelDBWithOpts("state", filepath.Join(home, "data"), &opt.Options{ReadOnly: true, ErrorIfMissing: true})
		if err != nil {
			t.Fatal(err)
		}
		blockDB, err := dbm.NewGoLevelDBWithOpts("blockstore", filepath.Join(home, "data"), &opt.Options{ReadOnly: true, ErrorIfMissing: true})
		if err != nil {
			t.Fatal(err)
		}
		states, blocks := sm.NewStore(stateDB, sm.StoreOptions{}), store.NewBlockStore(blockDB)
		state, err := states.Load()
		if err != nil || state.LastBlockHeight != 2 || blocks.Height() != 2 || blocks.LoadBlock(3) != nil || blocks.LoadBlockCommit(1) == nil || blocks.LoadBlockCommit(2) != nil || blocks.LoadSeenCommit(2) == nil {
			t.Fatal("canonical prior commit boundary")
		}
		rows = append(rows, map[string]interface{}{"node": index, "engine_height": state.LastBlockHeight, "blockstore_height": blocks.Height(), "engine_app_hash_hex": hex.EncodeToString(state.AppHash), "signing_highwater": highwater, "terminal_fence": false, "canonical_commit_1": true, "canonical_commit_2": false, "seen_commit_2": true, "journal_sha256": sha(journal), "native_state_sha256": sha(g.expectedState)})
		if stateDB.Close() != nil || blockDB.Close() != nil || g.Close() != nil {
			t.Fatal("read-only audit close")
		}
		after, err := readFile(filepath.Join(directory, "journal.bin"), true, maxJournal)
		if err != nil || !bytes.Equal(after, journal) {
			t.Fatal("signing history changed")
		}
	}
	encoded, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(root, "stopped-untriggered-guard.json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write(append(encoded, '\n')); err != nil {
		t.Fatal(err)
	}
	if f.Sync() != nil || f.Close() != nil {
		t.Fatal("audit result persistence")
	}
}

func assertTerminalRefusal(t *testing.T, g *guard, height int64) {
	t.Helper()
	before := append([]byte(nil), g.expectedState...)
	sequence, journalSize := g.journal.sequence, g.journal.size
	vote := voteFor(g, height, cmtproto.PrecommitType, true)
	unsigned, _ := vote.Marshal()
	if g.SignVote(g.bound.ChainID, vote) == nil {
		t.Fatal("terminal guard signed a vote")
	}
	after, _ := vote.Marshal()
	proposal := proposalFor()
	proposal.Height = height
	if !bytes.Equal(unsigned, after) || g.SignProposal(g.bound.ChainID, proposal) == nil || len(proposal.Signature) != 0 ||
		!bytes.Equal(before, g.expectedState) || sequence != g.journal.sequence || journalSize != g.journal.size {
		t.Fatal("terminal refusal changed private signing state or caller")
	}
	if g.currentState() != nil {
		t.Fatal("terminal refusal changed retained native state")
	}
}

func TestS07H01FenceDurableBeforeNextSignature(t *testing.T) {
	o := fixture(t)
	g := openTest(t, o)
	g.terminalProfile = true
	if err := g.SignVote(g.bound.ChainID, voteFor(g, 1, cmtproto.PrecommitType, true)); err != nil {
		t.Fatal(err)
	}
	request, response := terminalResult(g, bytes.Repeat([]byte{3}, 32), 1)
	if err := g.fenceTerminal(request, response); err != nil {
		t.Fatal(err)
	}
	sequence := g.journal.sequence
	assertTerminalRefusal(t, g, 2)
	if g.fenceTerminal(request, response) != nil || g.journal.sequence != sequence {
		t.Fatal("exact terminal retry duplicated the fence")
	}
	if g.Close() != nil {
		t.Fatal("close")
	}
	g = openTest(t, o)
	g.terminalProfile = true
	if g.terminalFence == nil || g.terminalFence.Height != 1 || g.journal.sequence != sequence {
		t.Fatal("terminal fence did not survive ordinary reopen")
	}
	assertTerminalRefusal(t, g, 2)
	if g.terminalRequest(2, request.Hash) == nil || g.terminalRequest(1, bytes.Repeat([]byte{9}, 32)) == nil {
		t.Fatal("terminal execution accepted a different block")
	}
}

func TestS07H01FenceRefusesMalformedAndUnscopedEvents(t *testing.T) {
	for _, mutation := range []string{"height", "hash", "root", "context", "reason", "duplicate", "attribute", "updates", "profile", "omitted-retry", "signed-ahead"} {
		t.Run(mutation, func(t *testing.T) {
			o := fixture(t)
			g := openTest(t, o)
			g.terminalProfile = true
			request, response := terminalResult(g, bytes.Repeat([]byte{3}, 32), 1)
			switch mutation {
			case "height":
				response.Events[0].Attributes[1].Value = "01"
			case "hash":
				request.Hash[0]++
			case "root":
				response.AppHash[0]++
			case "context":
				response.Events[0].Attributes[4].Value = "bad"
			case "reason":
				response.Events[0].Attributes[0].Value = "QUORUM_LOSS"
			case "duplicate":
				response.Events = append(response.Events, response.Events[0])
			case "attribute":
				response.Events[0].Attributes[4] = response.Events[0].Attributes[0]
			case "updates":
				response.ValidatorUpdates = []abci.ValidatorUpdate{{Power: 0}}
			case "profile":
				g.terminalProfile = false
			case "omitted-retry":
				if g.fenceTerminal(request, response) != nil {
					t.Fatal("initial fence")
				}
				response.Events = nil
			case "signed-ahead":
				if g.SignVote(g.bound.ChainID, voteFor(g, 2, cmtproto.PrecommitType, true)) != nil {
					t.Fatal("initial vote")
				}
			}
			if g.fenceTerminal(request, response) == nil {
				t.Fatal("invalid terminal completion accepted")
			}
			assertTerminalRefusal(t, g, 3)
		})
	}
}

// This test executes the pinned engine's actual durable replay/handshake paths.
// The application is a small test result producer: genuine ledger economics
// and Stage/Activate/Commit seams are exercised by the Rust continuation.
type terminalHandshakeApp struct {
	abci.BaseApplication
	genesisHash []byte
	request     *abci.RequestFinalizeBlock
	response    *abci.ResponseFinalizeBlock
	committed   bool
	finalized   int
	commits     int
}

func (a *terminalHandshakeApp) Info(context.Context, *abci.RequestInfo) (*abci.ResponseInfo, error) {
	if a.committed {
		return &abci.ResponseInfo{LastBlockHeight: a.request.Height, LastBlockAppHash: a.response.AppHash}, nil
	}
	return &abci.ResponseInfo{LastBlockAppHash: a.genesisHash}, nil
}
func (a *terminalHandshakeApp) InitChain(context.Context, *abci.RequestInitChain) (*abci.ResponseInitChain, error) {
	return &abci.ResponseInitChain{AppHash: a.genesisHash}, nil
}
func (a *terminalHandshakeApp) FinalizeBlock(_ context.Context, request *abci.RequestFinalizeBlock) (*abci.ResponseFinalizeBlock, error) {
	if request.Height != a.request.Height || !bytes.Equal(request.Hash, a.request.Hash) || a.committed {
		return nil, fmt.Errorf("unexpected terminal replay")
	}
	a.finalized++
	return a.response, nil
}
func (a *terminalHandshakeApp) Commit(context.Context, *abci.RequestCommit) (*abci.ResponseCommit, error) {
	if a.committed || a.finalized != 1 {
		return nil, fmt.Errorf("duplicate terminal economic commit")
	}
	a.committed = true
	a.commits++
	return &abci.ResponseCommit{}, nil
}

func TestS07H01PinnedEnginePersistenceGap(t *testing.T) {
	for _, boundary := range []string{"before-application-commit", "after-application-commit-before-engine-save"} {
		t.Run(boundary, func(t *testing.T) {
			o := fixture(t)
			g := openTest(t, o)
			g.terminalProfile = true
			gen, _, err := validatedGenesis(o.Home, g.id, o)
			if err != nil {
				t.Fatal(err)
			}
			initial, err := sm.MakeGenesisState(gen)
			if err != nil {
				t.Fatal(err)
			}
			// Real InitChain installs the RFC6962 empty transaction-result
			// root before block one. Preserve that initialization in both
			// interrupted boundaries rather than inventing a pre-init block.
			initial.LastResultsHash = merkle.HashFromByteSlices(nil)
			block, err := initial.MakeBlock(1, nil, &types.Commit{}, nil, initial.Validators.Validators[0].Address)
			if err != nil {
				t.Fatal(err)
			}
			parts, err := block.MakePartSet(types.BlockPartSizeBytes)
			if err != nil {
				t.Fatal(err)
			}
			id := types.BlockID{Hash: block.Hash(), PartSetHeader: parts.Header()}
			vote := voteFor(g, 1, cmtproto.PrecommitType, true)
			vote.BlockID = id.ToProto()
			if err = g.SignVote(g.bound.ChainID, vote); err != nil {
				t.Fatal(err)
			}
			request, response := terminalResult(g, block.Hash(), 1)
			commit := &types.Commit{Height: 1, Round: 0, BlockID: id, Signatures: []types.CommitSig{{BlockIDFlag: types.BlockIDFlagCommit, ValidatorAddress: vote.ValidatorAddress, Timestamp: vote.Timestamp, Signature: vote.Signature}}}
			if initial.Validators.VerifyCommit(gen.ChainID, id, 1, commit) != nil {
				t.Fatal("genuine terminal signature")
			}
			dir := filepath.Join(o.Home, "data")
			stateDB, err := dbm.NewGoLevelDB("h01-state", dir)
			if err != nil {
				t.Fatal(err)
			}
			blockDB, err := dbm.NewGoLevelDB("h01-block", dir)
			if err != nil {
				t.Fatal(err)
			}
			states := sm.NewStore(stateDB, sm.StoreOptions{})
			blocks := store.NewBlockStore(blockDB)
			if states.Save(initial) != nil {
				t.Fatal("initial state")
			}
			blocks.SaveBlock(block, parts, commit)
			if g.fenceTerminal(request, response) != nil || states.SaveFinalizeBlockResponse(1, response) != nil {
				t.Fatal("terminal boundary persistence")
			}
			if stateDB.Close() != nil || blockDB.Close() != nil || g.Close() != nil {
				t.Fatal("interrupted boundary close")
			}
			g = openTest(t, o)
			g.terminalProfile = true
			assertTerminalRefusal(t, g, 2)
			sequence := g.journal.sequence
			stateDB, err = dbm.NewGoLevelDB("h01-state", dir)
			if err != nil {
				t.Fatal(err)
			}
			defer stateDB.Close()
			blockDB, err = dbm.NewGoLevelDB("h01-block", dir)
			if err != nil {
				t.Fatal(err)
			}
			defer blockDB.Close()
			states = sm.NewStore(stateDB, sm.StoreOptions{})
			blocks = store.NewBlockStore(blockDB)
			retained, err := states.Load()
			if err != nil || retained.LastBlockHeight != 0 || blocks.Height() != 1 {
				t.Fatal("did not retain application/engine gap")
			}
			app := &terminalHandshakeApp{genesisHash: initial.AppHash, request: request, response: response, committed: boundary == "after-application-commit-before-engine-save"}
			connections := proxy.NewAppConns(terminalClientCreator{ClientCreator: proxy.NewLocalClientCreator(app), guard: g}, proxy.NopMetrics())
			if connections.Start() != nil {
				t.Fatal("connections")
			}
			defer connections.Stop()
			handshake := consensus.NewHandshaker(states, retained, blocks, gen)
			if err = handshake.Handshake(connections); err != nil {
				t.Fatal(err)
			}
			final, err := states.Load()
			expectedCalls := 1
			if boundary == "after-application-commit-before-engine-save" {
				expectedCalls = 0
			}
			if err != nil || final.LastBlockHeight != 1 || !bytes.Equal(final.AppHash, response.AppHash) || app.commits != expectedCalls || app.finalized != expectedCalls || !app.committed || g.journal.sequence != sequence {
				t.Fatal("same-H recovery did not preserve exactly-once result")
			}
			assertTerminalRefusal(t, g, 2)
		})
	}
}

func TestS07H01FenceInterruptedWrite(t *testing.T) {
	for _, stage := range []string{"before_terminal_fence_write", "after_terminal_fence_sync"} {
		t.Run(stage, func(t *testing.T) {
			o := fixture(t)
			g := openTest(t, o)
			g.terminalProfile = true
			request, response := terminalResult(g, bytes.Repeat([]byte{3}, 32), 1)
			g.journal.disk = faultDisk{stage: stage}
			if g.fenceTerminal(request, response) == nil {
				t.Fatal("interrupted fence returned success")
			}
			assertTerminalRefusal(t, g, 2)
			if g.Close() != nil {
				t.Fatal("close")
			}
			g = openTest(t, o)
			g.terminalProfile = true
			if stage == "after_terminal_fence_sync" && g.terminalFence == nil {
				t.Fatal("durable uncertain fence was lost")
			}
			// Before-write interruption has not returned FinalizeBlock to the
			// engine. Its mandatory startup handshake repeats the SAME H before
			// consensus starts, installing the fence without another signature.
			if g.fenceTerminal(request, response) != nil {
				t.Fatal("exact terminal completion retry")
			}
			assertTerminalRefusal(t, g, 2)
		})
	}
}

// Explicitly selected only after all fresh native fixture processes have
// stopped. This audit never dispatches a successful signing operation.
func TestS07H01StoppedGuardAudit(t *testing.T) {
	root := os.Getenv("CEC_S07_H01_ROOT")
	if root == "" {
		t.Skip("explicit stopped S07-H01 fixture only")
	}
	if _, err := absolute(root); err != nil {
		t.Fatal(err)
	}
	var cut struct {
		H         int64  `json:"H"`
		BlockHash string `json:"block_hash"`
		AppHash   string `json:"app_hash"`
		Context   string `json:"context"`
	}
	raw, err := os.ReadFile(filepath.Join(root, "cut.json"))
	if err != nil || json.Unmarshal(raw, &cut) != nil || cut.H < 1 || !lowerHex(cut.BlockHash, 32) || !lowerHex(cut.AppHash, 32) || !lowerHex(cut.Context, 32) {
		t.Fatal("bound terminal cut required")
	}
	var stopped []struct {
		Exit *int `json:"exit_code"`
	}
	raw, err = os.ReadFile(filepath.Join(root, "stopped.json"))
	if err != nil || json.Unmarshal(raw, &stopped) != nil || len(stopped) < 8 {
		t.Fatal("stopped original children required")
	}
	for _, child := range stopped {
		if child.Exit == nil {
			t.Fatal("owned child still active")
		}
	}
	rows := make([]map[string]interface{}, 0, 4)
	for index := 0; index < 4; index++ {
		home, directory := filepath.Join(root, fmt.Sprintf("v%d/engine", index)), filepath.Join(root, fmt.Sprintf("v%d/guard", index))
		g, err := openGuard(home, directory, false)
		if err != nil {
			t.Fatal("original guard reopen", index, err)
		}
		f := g.terminalFence
		if f == nil || f.Height != cut.H || f.BlockHash != cut.BlockHash || f.AppHash != cut.AppHash || f.Context != cut.Context || f.Reason != terminalReason {
			g.Close()
			t.Fatal("terminal fence differs from exact derived cut", index)
		}
		beforeJournal, err := readFile(filepath.Join(directory, "journal.bin"), true, maxJournal)
		if err != nil {
			g.Close()
			t.Fatal(err)
		}
		beforeState := append([]byte(nil), g.expectedState...)
		count, maxHeight := 0, int64(0)
		audit := &guard{}
		journal := newJournal(g.journal.file, osDisk{})
		if err = journal.read(func(r record) error {
			kind := ""
			if audit.pending != nil {
				kind = audit.pending.Kind
			}
			if err := audit.acceptRecord(r); err != nil {
				return err
			}
			if r.Kind != "COMMIT" {
				return nil
			}
			var result result
			if err := strictJSON(r.Data, &result); err != nil {
				return err
			}
			object, err := audit.decodeRequest(kind, result.Response)
			if err != nil {
				return err
			}
			var height int64
			switch signed := object.(type) {
			case *cmtproto.Vote:
				height = signed.Height
			case *cmtproto.Proposal:
				height = signed.Height
			default:
				return fmt.Errorf("unknown signed object")
			}
			if height > cut.H {
				return fmt.Errorf("post-terminal signed object")
			}
			if height > maxHeight {
				maxHeight = height
			}
			count++
			return nil
		}); err != nil {
			g.Close()
			t.Fatal("full journal signed-object audit", index, err)
		}
		_, nativeHeight, _, _, err := stateFields(g.expectedState)
		if err != nil || nativeHeight > cut.H || maxHeight != nativeHeight || count == 0 {
			g.Close()
			t.Fatal("native highwater mismatch")
		}
		assertTerminalRefusal(t, g, cut.H+1)
		sequence := g.journal.sequence
		fence := *f
		if g.Close() != nil {
			t.Fatal("guard close")
		}
		g, err = openGuard(home, directory, false)
		if err != nil {
			t.Fatal("second original guard reopen", index, err)
		}
		assertTerminalRefusal(t, g, cut.H+1)
		afterJournal, err := readFile(filepath.Join(directory, "journal.bin"), true, maxJournal)
		if err != nil || !bytes.Equal(beforeJournal, afterJournal) || !bytes.Equal(beforeState, g.expectedState) || g.terminalFence == nil || *g.terminalFence != fence || g.journal.sequence != sequence {
			g.Close()
			t.Fatal("halted reopen/refusal changed original private state")
		}
		if g.Close() != nil {
			t.Fatal("guard close")
		}
		rows = append(rows, map[string]interface{}{"validator": index, "terminal_fence": fence, "native_highwater": nativeHeight, "maximum_signed_height": maxHeight, "signed_object_count": count, "journal_sha256": sha(afterJournal), "native_state_sha256": sha(beforeState), "reopens": 2, "post_h_vote_and_proposal_refused": true, "private_state_unchanged": true})
	}
	output, err := json.MarshalIndent(map[string]interface{}{"schema": "cec-s07-h01-stopped-guard-audit-v1", "status": "PASS", "terminal_height": cut.H, "scope": "retained signing history and completion fence; committed application authority established separately by verified block replay", "validators": rows}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(filepath.Join(root, "stopped-guard-audit.json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = file.Write(append(output, '\n')); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if file.Sync() != nil || file.Close() != nil {
		t.Fatal("audit durability")
	}
}
