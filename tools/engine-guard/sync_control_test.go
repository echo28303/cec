package main

// These are component fixtures with fresh in-memory Ed25519 keys and native
// signed-header verification. They do not start a native engine or establish
// that checkpoint synchronization or CEC payment validation has succeeded.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	cfg "github.com/cometbft/cometbft/config"
	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	coretypes "github.com/cometbft/cometbft/rpc/core/types"
	sm "github.com/cometbft/cometbft/state"
	"github.com/cometbft/cometbft/types"
)

type syncTestNative struct {
	control *nativeSyncControl
	state   sm.State
	header  types.Header
	keys    map[string]ed25519.PrivKey
	now     time.Time
	syncing bool
	healthy bool
}

// Genuine fresh PoP, durable bind and journal reopen; the in-memory native
// snapshot below is still only a control-component fixture, not finality.
func syncI5Fixture(t *testing.T) (*syncTestNative, *types.GenesisDoc, *guard) {
	t.Helper()
	options, request := genesisPopFixture(t)
	if _, err := signGenesisPop(options.Home, options.GuardDirectory, request); err != nil {
		t.Fatal(err)
	}
	options.RunID, options.CECConfigHash = strings.Repeat("01", 16), strings.Repeat("02", 32)
	configuration := cfg.DefaultConfig().SetRoot(options.Home)
	configuration.P2P.ListenAddress = "tcp://127.0.0.1:28656"
	configuration.P2P.PexReactor = false
	configuration.RPC.ListenAddress = "tcp://127.0.0.1:28657"
	configuration.ProxyApp = "tcp://127.0.0.1:28658"
	cfg.WriteConfigFile(filepath.Join(options.Home, "config", "config.toml"), configuration)
	descriptor := syncEncodeTest(t, map[string]interface{}{
		"schema_version": "cec-network-dpos-i5-local-v1", "genesis_artifact": strings.Repeat("03", 32), "profile_id": strings.Repeat("04", 32),
		"consensus_limits": map[string]interface{}{}, "resource_policy": map[string]interface{}{},
		"roster": []map[string]interface{}{{"cec_public_key_hex": strings.Repeat("05", 32), "comet_public_key_hex": request.Registration.Consensus, "transport_peer_id": "component-only"}},
		"staking": map[string]interface{}{"initial_height": 1, "protocol_minimum": 1_000_000, "trust_seconds": 300, "evidence_seconds": 360,
			"unbonding_seconds": 420, "local_profile_hex": "355016fdfc09e9f46c95edfc167ff0375e28a48204e1982f4724cc691a62c807"},
	})
	app := syncEncodeTest(t, map[string]interface{}{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(descriptor),
		"nam_genesis_hex": "00", "config_hash_hex": options.CECConfigHash})
	public, _ := hex.DecodeString(request.Registration.Consensus)
	genesis := types.GenesisDoc{GenesisTime: time.Date(2026, 10, 28, 0, 0, 0, 0, time.UTC), ChainID: "cec0-" + options.CECConfigHash[:40],
		InitialHeight: 1, ConsensusParams: types.DefaultConsensusParams(), Validators: []types.GenesisValidator{{PubKey: ed25519.PubKey(public), Power: 4_000_000_000_000}}, AppState: app}
	path := filepath.Join(options.Home, "config", "genesis.json")
	if err := genesis.SaveAs(path); err != nil {
		t.Fatal(err)
	}
	raw, err := readFile(path, false, 1024*1024)
	if err != nil {
		t.Fatal(err)
	}
	options.GenesisSHA256 = sha(raw)
	if err = bindFresh(options); err != nil {
		t.Fatal(err)
	}
	g := openTest(t, options)
	checked, expected, err := validatedGenesis(options.Home, g.id, options)
	if err != nil || expected != *g.bound {
		t.Fatal("original bound genesis was not retained", err)
	}
	key, err := dposI5SyncKey(checked, expected, g.id, g.genesisPopIntent, g.genesisPopResult)
	if err != nil || !bytes.Equal(key, public) {
		t.Fatal("original I5 control context refused", err)
	}
	fixture := syncNativeFixture(t, 1)
	set := types.NewValidatorSet([]*types.Validator{types.NewValidator(ed25519.PubKey(public), genesis.Validators[0].Power)})
	fixture.state.ChainID = genesis.ChainID
	fixture.state.Validators, fixture.state.NextValidators, fixture.state.LastValidators = set, set.Copy(), set.Copy()
	fixture.control.chainID, fixture.control.validatorHash, fixture.control.i5Key = genesis.ChainID, set.Hash(), key
	fixture.control.context = syncContext{RunID: expected.RunID, CECConfigHash: expected.CECConfigHash, GenesisSHA256: expected.GenesisSHA256, NodeID: g.id.NodeID}
	return fixture, checked, g
}

func TestSyncI5OriginalPowerTransitionsRemainOperationalOnly(t *testing.T) {
	fixture, _, _ := syncI5Fixture(t)
	control := fixture.control
	request := syncRequest{Context: control.context, Command: "status", RequestID: strings.Repeat("88", 16)}
	status := func() syncResponse { return control.evaluate(request, control.ownerUID, fixture.now.Add(time.Second)) }
	for _, powers := range [][2]int64{{4_000_000_000_000, 4_000_960_000_000}, {4_000_960_000_000, 4_000_960_000_000}, {4_000_960_000_000, 3_500_960_000_000}} {
		fixture.state.Validators.Validators[0].VotingPower = powers[0]
		fixture.state.NextValidators.Validators[0].VotingPower = powers[1]
		if reply := status(); reply.Outcome != "STATUS" || reply.Code != "OK" {
			t.Fatal("same-key current/next power transition refused", reply.Outcome, reply.Code)
		}
	}
	originalKey := control.i5Key
	control.i5Key = nil
	if reply := status(); reply.Outcome != "REFUSED" || reply.Code != "LOCAL_STATE_CONTEXT" {
		t.Fatal("ordinary NAM accepted changed genesis powers")
	}
	control.i5Key = originalKey
	for _, power := range []int64{0, -1, types.MaxTotalVotingPower + 1} {
		fixture.state.NextValidators.Validators[0].VotingPower = power
		if reply := status(); reply.Outcome != "REFUSED" || reply.Code != "LOCAL_STATE_CONTEXT" {
			t.Fatal("invalid next power accepted")
		}
	}
	fixture.state.NextValidators = fixture.state.Validators.Copy()
	other := types.NewValidatorSet([]*types.Validator{types.NewValidator(ed25519.GenPrivKey().PubKey(), 1)})
	fixture.state.NextValidators = other
	if reply := status(); reply.Outcome != "REFUSED" || reply.Code != "LOCAL_STATE_CONTEXT" {
		t.Fatal("new consensus key accepted")
	}
	fixture.state.NextValidators = fixture.state.Validators.Copy()
	request.Context.CECConfigHash = strings.Repeat("99", 32)
	if reply := status(); reply.Outcome != "REFUSED" || reply.Code != "IDENTITY_OR_SESSION" {
		t.Fatal("foreign request context accepted")
	}
	control.hasPeers = true
	if control.verifyHint(fixture.state, []byte("{}"), fixture.now.Add(time.Second)) {
		t.Fatal("I5 status widened sole-validator catch-up")
	}
	if control.pending != nil || len(control.tickets) != 0 {
		t.Fatal("status created a native lifecycle ticket")
	}
}

func TestSyncI5RequiresOriginalProfileAndCompletedPossession(t *testing.T) {
	_, genesis, g := syncI5Fixture(t)
	key := func(genesis *types.GenesisDoc, bound binding, result *genesisPopResult) error {
		_, err := dposI5SyncKey(genesis, bound, g.id, g.genesisPopIntent, result)
		return err
	}
	if key(genesis, *g.bound, nil) == nil {
		t.Fatal("missing completed possession accepted")
	}
	wrong := *g.genesisPopResult
	wrong.Signature = strings.Repeat("00", 64)
	if key(genesis, *g.bound, &wrong) == nil {
		t.Fatal("false possession accepted")
	}
	bound := *g.bound
	bound.CECConfigHash = strings.Repeat("99", 32)
	if key(genesis, bound, g.genesisPopResult) == nil {
		t.Fatal("foreign bound configuration accepted")
	}
	var wrapper map[string]string
	if err := json.Unmarshal(genesis.AppState, &wrapper); err != nil {
		t.Fatal(err)
	}
	descriptor, _ := hex.DecodeString(wrapper["network_descriptor_hex"])
	for _, replacement := range [][2]string{
		{"355016fdfc09e9f46c95edfc167ff0375e28a48204e1982f4724cc691a62c807", strings.Repeat("00", 32)},
		{"cec-network-dpos-i5-local-v1", "cec-network-nam-v1"},
		{g.id.PublicKey, strings.Repeat("99", 32)},
	} {
		changed := *genesis
		wrapper["network_descriptor_hex"] = hex.EncodeToString(bytes.Replace(descriptor, []byte(replacement[0]), []byte(replacement[1]), 1))
		changed.AppState = syncEncodeTest(t, wrapper)
		if key(&changed, *g.bound, g.genesisPopResult) == nil {
			t.Fatal("foreign profile or native member accepted")
		}
	}
	if selected, err := dposI5SyncKey(genesis, *g.bound, g.id, nil, nil); err != nil || selected != nil {
		t.Fatal("absent original possession selected I5")
	}
}

func syncNativeFixture(t *testing.T, count int) *syncTestNative {
	t.Helper()
	fixture := &syncTestNative{keys: make(map[string]ed25519.PrivKey), now: time.Date(2026, 9, 16, 0, 0, 0, 0, time.UTC), healthy: true}
	validators := make([]*types.Validator, count)
	for i := range validators {
		key := ed25519.GenPrivKey()
		validators[i] = types.NewValidator(key.PubKey(), 1)
		fixture.keys[string(key.PubKey().Address())] = key
	}
	set := types.NewValidatorSet(validators)
	fixture.state = sm.State{Version: sm.InitStateVersion, ChainID: "cec-sync-control-component", InitialHeight: 1,
		LastBlockHeight: 7, LastBlockID: types.BlockID{Hash: bytes.Repeat([]byte{1}, 32), PartSetHeader: types.PartSetHeader{Total: 1, Hash: bytes.Repeat([]byte{2}, 32)}},
		LastBlockTime: fixture.now, Validators: set, NextValidators: set.Copy(), LastValidators: set.Copy(),
		ConsensusParams: *types.DefaultConsensusParams(), AppHash: bytes.Repeat([]byte{3}, 32), LastResultsHash: bytes.Repeat([]byte{4}, 32)}
	fixture.header = types.Header{Version: fixture.state.Version.Consensus, ChainID: fixture.state.ChainID, Height: 8, Time: fixture.now.Add(time.Second),
		LastBlockID: fixture.state.LastBlockID, LastCommitHash: bytes.Repeat([]byte{5}, 32), DataHash: bytes.Repeat([]byte{6}, 32),
		ValidatorsHash: set.Hash(), NextValidatorsHash: set.Hash(), ConsensusHash: fixture.state.ConsensusParams.Hash(),
		AppHash: append([]byte(nil), fixture.state.AppHash...), LastResultsHash: append([]byte(nil), fixture.state.LastResultsHash...),
		EvidenceHash: bytes.Repeat([]byte{7}, 32), ProposerAddress: set.Validators[0].Address}
	fixture.control = &nativeSyncControl{context: syncContext{RunID: strings.Repeat("11", 16), CECConfigHash: strings.Repeat("22", 32), GenesisSHA256: strings.Repeat("33", 32), NodeID: strings.Repeat("44", 20)},
		ownerUID: 1000, nonce: strings.Repeat("66", 32), chainID: fixture.state.ChainID, validatorHash: set.Hash(), parameters: fixture.state.ConsensusParams,
		hasPeers: count > 1, tickets: make(chan *syncRestartTicket, 1), now: func() time.Time { return fixture.now }, healthy: func() bool { return fixture.healthy }}
	fixture.control.snapshot = func() syncNativeSnapshot {
		copy := fixture.state.Copy()
		copy.AppHash = append([]byte(nil), fixture.state.AppHash...)
		copy.LastResultsHash = append([]byte(nil), fixture.state.LastResultsHash...)
		return syncNativeSnapshot{State: copy, BlockSync: fixture.syncing}
	}
	return fixture
}

func TestSyncSignerStatusObservesWithoutAdvancingControl(t *testing.T) {
	fixture := syncNativeFixture(t, 1)
	control := fixture.control
	control.operational = true
	request := syncRequest{Context: control.context, Command: syncSignerStatus, RequestID: strings.Repeat("55", 16)}
	evaluate := func() syncResponse {
		return control.evaluate(request, control.ownerUID, fixture.now.Add(time.Second))
	}
	if response := evaluate(); response.Code != "COMMAND_OR_SESSION" || response.SigningHistory != nil {
		t.Fatal("unselected profile exposed signing history")
	}
	history := &syncSigningHistory{PublicKeyHex: strings.Repeat("44", 32), Height: "8", Round: 2, Step: 3,
		JournalSequence: "17", JournalTipSHA256: strings.Repeat("55", 32)}
	calls := 0
	waiting := true
	control.observeSigner = func() syncSignerObservation {
		calls++
		return syncSignerObservation{native: control.snapshot(), history: history, waiting: waiting}
	}
	control.signerStatus = func() (string, bool, string) {
		t.Fatal("signer_status read the independent legacy projection")
		return "", false, ""
	}
	if response := evaluate(); response.Outcome != "BUSY" || response.Code != "SIGNER_NOT_READY" ||
		response.SigningHistory != nil || response.SignerUsable || response.ControlEpoch != "0" {
		t.Fatal("startup observation exposed uncertified history or changed the control epoch")
	}
	waiting = false
	if response := evaluate(); response.Outcome != "STATUS" || response.Code != "OK" ||
		response.SigningHistory != history || !response.SignerUsable || response.PrivateSigningHeight != "8" ||
		response.NativeHeight != "7" || response.ControlEpoch != "0" || control.epoch.Load() != 0 {
		t.Fatal("fresh signer observation changed the control epoch or lost its history")
	}
	request.SessionNonce = strings.Repeat("77", 32)
	if response := evaluate(); response.Code != "IDENTITY_OR_SESSION" || response.SigningHistory != nil || calls != 2 {
		t.Fatal("foreign signer status inspected native custody")
	}
	request.SessionNonce = control.nonce
	control.epoch.Store(3)
	control.pending = &syncRestartTicket{control: control}
	if response := evaluate(); response.Code != "TRANSITION_PENDING" || response.SigningHistory != nil ||
		control.pending == nil || control.epoch.Load() != 3 || calls != 2 {
		t.Fatal("signer observation altered an ongoing transition")
	}
	control.pending = nil
	history = nil
	if response := evaluate(); response.Code != "NATIVE_HISTORY_UNAVAILABLE" || response.SignerUsable ||
		response.SignerReason != "GUARDED" || response.SigningHistory != nil || control.epoch.Load() != 3 {
		t.Fatal("unavailable native custody became signer readiness")
	}
}

func TestSyncSignerHistoryReportsRetainedFilePVAndJournalTip(t *testing.T) {
	options := fixture(t)
	g := openTest(t, options)
	vote := voteFor(g, 7, cmtproto.PrecommitType, true)
	vote.Round = 2
	if err := g.SignVote(g.bound.ChainID, vote); err != nil {
		t.Fatal(err)
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	g = openTest(t, options)
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.currentState(); err != nil {
		t.Fatal(err)
	}
	history := g.checkedSigningHistory(6)
	if history == nil || history.PublicKeyHex != g.id.PublicKey || history.Height != "7" ||
		history.Round != 2 || history.Step != 3 || history.JournalSequence != strconv.FormatUint(g.journal.sequence, 10) ||
		history.JournalTipSHA256 != g.journal.tip || g.checkedSigningHistory(5) != nil {
		t.Fatal("signer history failed to join the durable HRS and native floor")
	}
	if err := os.Truncate(g.journal.file.Name(), g.journal.size-1); err != nil {
		t.Fatal(err)
	}
	if g.checkedSigningHistory(6) != nil {
		t.Fatal("truncated journal reported healthy signing history")
	}
}

func TestSyncSignerHistoryRefusesSameSizeJournalEdit(t *testing.T) {
	options := fixture(t)
	g := openTest(t, options)
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	g = openTest(t, options)
	vote := voteFor(g, 1, cmtproto.PrecommitType, true)
	if err := g.SignVote(g.bound.ChainID, vote); err != nil {
		t.Fatal(err)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if history := g.checkedSigningHistory(0); history == nil || history.Height != "1" {
		t.Fatal("durable append did not refresh the observed journal stamp")
	}
	info, err := g.journal.file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt an earlier record without modifying the size, mtime, or final
	// checksum trailer. This is an owned isolated fixture with no native node.
	var byteAtOffset [1]byte
	if _, err := g.journal.file.ReadAt(byteAtOffset[:], 5); err != nil {
		t.Fatal(err)
	}
	byteAtOffset[0] ^= 1
	file, err := os.OpenFile(g.journal.file.Name(), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = file.WriteAt(byteAtOffset[:], 5)
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		t.Fatalf("same-size journal fixture edit: write=%v close=%v", err, closeErr)
	}
	if err := os.Chtimes(g.journal.file.Name(), info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	modified, err := g.journal.file.Stat()
	if err != nil || modified.Size() != info.Size() || !modified.ModTime().Equal(info.ModTime()) {
		t.Fatal("journal fixture changed size or mtime", err)
	}
	var checksum [32]byte
	if _, err := g.journal.file.ReadAt(checksum[:], modified.Size()-int64(len(checksum))); err != nil ||
		hex.EncodeToString(checksum[:]) != g.journal.tip {
		t.Fatal("journal fixture trailer changed", err)
	}
	if g.checkedSigningHistory(0) != nil {
		t.Fatal("an older same-size edit reported healthy signing history")
	}
}

func (fixture *syncTestNative) signed(t *testing.T, header types.Header) types.SignedHeader {
	t.Helper()
	block := types.BlockID{Hash: header.Hash(), PartSetHeader: types.PartSetHeader{Total: 1, Hash: bytes.Repeat([]byte{8}, 32)}}
	commit := &types.Commit{Height: header.Height, Round: 1, BlockID: block}
	for i, validator := range fixture.state.Validators.Validators {
		vote := &types.Vote{Type: cmtproto.PrecommitType, Height: header.Height, Round: 1, BlockID: block,
			Timestamp: fixture.now.Add(time.Second), ValidatorAddress: validator.Address, ValidatorIndex: int32(i)}
		signature, err := fixture.keys[string(validator.Address)].Sign(types.VoteSignBytes(header.ChainID, vote.ToProto()))
		if err != nil {
			t.Fatal("synthetic native signature construction failed")
		}
		commit.Signatures = append(commit.Signatures, types.CommitSig{BlockIDFlag: types.BlockIDFlagCommit, ValidatorAddress: validator.Address, Timestamp: vote.Timestamp, Signature: signature})
	}
	return types.SignedHeader{Header: &header, Commit: commit}
}

func syncCommitJSON(t *testing.T, signed types.SignedHeader) []byte {
	t.Helper()
	result, err := cmtjson.Marshal(coretypes.ResultCommit{SignedHeader: signed, CanonicalCommit: false})
	if err != nil {
		t.Fatal("synthetic native commit encoding failed")
	}
	return syncEncodeTest(t, map[string]interface{}{"jsonrpc": "2.0", "id": -1, "result": json.RawMessage(result)})
}

func (fixture *syncTestNative) request(t *testing.T) syncRequest {
	t.Helper()
	// Production catches must first observe a successful current STATUS.
	// Construct that same barrier in component fixtures, never assign epoch.
	status := syncRequest{Context: fixture.control.context, Command: "status", RequestID: strings.Repeat("88", 16), SessionNonce: fixture.control.nonce}
	response := fixture.control.evaluate(status, fixture.control.ownerUID, fixture.control.now().Add(time.Second))
	if response.Outcome != "STATUS" || response.Code != "OK" {
		t.Fatal("synthetic current native status refused")
	}
	return syncRequest{Context: fixture.control.context, Command: "catch_up_once", RequestID: strings.Repeat("55", 16),
		SessionNonce: fixture.control.nonce, ExpectedHeight: fixture.state.LastBlockHeight, ExpectedControlEpoch: fixture.control.epoch.Load(),
		CommitResponse: syncCommitJSON(t, fixture.signed(t, fixture.header))}
}

func TestSyncNativeHintRequiresExactStateAndAllSignatures(t *testing.T) {
	fixture := syncNativeFixture(t, 4)
	deadline := fixture.now.Add(time.Second)
	if !fixture.control.verifyHint(fixture.state, syncCommitJSON(t, fixture.signed(t, fixture.header)), deadline) {
		t.Fatal("genuine in-memory native signed header refused")
	}
	for _, mutation := range []func(*types.Header){
		func(header *types.Header) { header.ChainID = "other-chain" },
		func(header *types.Header) { header.Height++ },
		func(header *types.Header) { header.Version.App++ },
		func(header *types.Header) { header.LastBlockID.Hash = bytes.Repeat([]byte{40}, 32) },
		func(header *types.Header) { header.LastBlockID.PartSetHeader.Hash = bytes.Repeat([]byte{41}, 32) },
		func(header *types.Header) { header.AppHash = bytes.Repeat([]byte{42}, 32) },
		func(header *types.Header) { header.LastResultsHash = bytes.Repeat([]byte{43}, 32) },
		func(header *types.Header) { header.ValidatorsHash = bytes.Repeat([]byte{44}, 32) },
		func(header *types.Header) { header.NextValidatorsHash = bytes.Repeat([]byte{45}, 32) },
		func(header *types.Header) { header.ConsensusHash = bytes.Repeat([]byte{46}, 32) },
	} {
		header := fixture.header
		mutation(&header)
		// Resign the changed header: failure must be due to its wrong local
		// context, not merely a signature broken by editing an unsigned field.
		if fixture.control.verifyHint(fixture.state, syncCommitJSON(t, fixture.signed(t, header)), deadline) {
			t.Fatal("validly signed foreign native state accepted")
		}
	}
	signed := fixture.signed(t, fixture.header)
	signed.Commit.Signatures[3].Signature[0] ^= 1
	if fixture.control.verifyHint(fixture.state, syncCommitJSON(t, signed), deadline) {
		t.Fatal("invalid fourth signature accepted after three-signature quorum")
	}
	one := syncNativeFixture(t, 1)
	if one.control.verifyHint(one.state, syncCommitJSON(t, one.signed(t, one.header)), deadline) {
		t.Fatal("sole validator admitted peer catch-up restart")
	}
	fixture.control.hasPeers = false
	if fixture.control.verifyHint(fixture.state, syncCommitJSON(t, fixture.signed(t, fixture.header)), deadline) {
		t.Fatal("native restart admitted without configured persistent peers")
	}
}

func TestSyncTicketIsPrivateOneShotAndRechecksNativeState(t *testing.T) {
	for _, advance := range []bool{false, true} {
		fixture := syncNativeFixture(t, 4)
		request := fixture.request(t)
		response := fixture.control.evaluate(request, 1000, fixture.now.Add(time.Second))
		if response.Outcome != "ACCEPTED" || response.Code != "LIFECYCLE_TICKET_QUEUED" || !response.TransitionPending {
			t.Fatal("verified native hint did not queue one lifecycle ticket")
		}
		if fixture.control.evaluate(request, 1000, fixture.now.Add(time.Second)).Outcome != "BUSY" {
			t.Fatal("concurrent pending request accepted")
		}
		ticket := <-fixture.control.tickets
		want := "ACCEPTED"
		if advance {
			fixture.state.LastBlockHeight++
			want = "ALREADY_ADVANCED"
		}
		if ticket.claim() != want || ticket.claim() != "REFUSED" {
			t.Fatal("ticket state recheck or single-use property failed")
		}
		if fixture.control.stopping == advance {
			t.Fatal("stale ticket changed native stopping state")
		}
	}
}

func TestSyncIdentityDeadlineAndAlreadySyncingNeverQueue(t *testing.T) {
	for _, variant := range []string{"uid", "context", "session", "deadline", "history", "syncing", "ahead", "behind", "proof", "expires", "closed"} {
		t.Run(variant, func(t *testing.T) {
			fixture := syncNativeFixture(t, 4)
			request, uid, deadline := fixture.request(t), uint32(1000), fixture.now.Add(time.Second)
			switch variant {
			case "uid":
				uid++
			case "context":
				request.Context.NodeID = strings.Repeat("99", 20)
			case "session":
				request.SessionNonce = strings.Repeat("99", 32)
			case "deadline":
				deadline = fixture.now
			case "history":
				fixture.healthy = false
			case "syncing":
				fixture.syncing = true
			case "ahead":
				request.ExpectedHeight++
			case "behind":
				request.ExpectedHeight--
			case "proof":
				request.CommitResponse = []byte(`{}`)
			case "closed":
				fixture.control.closed.Store(true)
			case "expires":
				// The native verifier is synchronous. Move the clock forward
				// at its post-verification deadline check: no late ticket.
				reads := 0
				fixture.control.now = func() time.Time {
					reads++
					if reads >= 5 {
						return deadline
					}
					return fixture.now
				}
			}
			response := fixture.control.evaluate(request, uid, deadline)
			if response.Outcome == "ACCEPTED" || len(fixture.control.tickets) != 0 || fixture.control.pending != nil || fixture.control.stopping {
				t.Fatal("refused native request changed lifecycle state")
			}
			if (variant == "expires" || variant == "deadline") && response.Code != "DEADLINE" {
				t.Fatal("deadline failure lost its fixed diagnostic")
			}
		})
	}
}

func TestSyncTicketExpiresAndRetainsCooldown(t *testing.T) {
	fixture := syncNativeFixture(t, 4)
	request := fixture.request(t)
	if fixture.control.evaluate(request, 1000, fixture.now.Add(time.Second)).Outcome != "ACCEPTED" {
		t.Fatal("initial native hint refused")
	}
	ticket := <-fixture.control.tickets
	fixture.now = ticket.expires
	if ticket.claim() != "REFUSED" || fixture.control.stopping {
		t.Fatal("expired ticket authorized shutdown")
	}
	request.RequestID = strings.Repeat("77", 16)
	if response := fixture.control.evaluate(request, 1000, fixture.now.Add(time.Second)); response.Outcome != "BUSY" || response.Code != "REPLAY_OR_COOLDOWN" {
		t.Fatal("expired ticket bypassed cooldown")
	}
}

func syncStatusFixture(fixture *syncTestNative) syncRequest {
	return syncRequest{Context: fixture.control.context, Command: "status", RequestID: strings.Repeat("99", 16), SessionNonce: fixture.control.nonce}
}

func TestSyncStatusBarrierRefusesLateCatchAndPreservesQueuedTicket(t *testing.T) {
	for _, catchFirst := range []bool{false, true} {
		fixture := syncNativeFixture(t, 4)
		request := fixture.request(t) // successful epoch1 status
		deadline := fixture.now.Add(time.Second)
		if catchFirst && fixture.control.evaluate(request, 1000, deadline).Outcome != "ACCEPTED" {
			t.Fatal("pre-barrier valid catch refused")
		}
		barrier := fixture.control.evaluate(syncStatusFixture(fixture), 1000, deadline)
		if barrier.Outcome != "STATUS" || barrier.ControlEpoch != "2" || barrier.TransitionPending != catchFirst {
			t.Fatal("status barrier lost epoch or existing transition visibility")
		}
		late := fixture.control.evaluate(request, 1000, deadline)
		if late.Outcome != "REFUSED" || late.Code != "CONTROL_EPOCH_STALE" || late.ControlEpoch != "2" {
			t.Fatal("late earlier-epoch catch passed a successful status barrier")
		}
		if catchFirst {
			if len(fixture.control.tickets) != 1 || (<-fixture.control.tickets).claim() != "ACCEPTED" {
				t.Fatal("status epoch advance invalidated an already accepted private ticket")
			}
		} else if len(fixture.control.tickets) != 0 || fixture.control.pending != nil {
			t.Fatal("overtaken late catch queued a lifecycle ticket")
		}
	}
}

func TestSyncCanceledTicketHasHealthySameSessionBarrier(t *testing.T) {
	fixture := syncNativeFixture(t, 4)
	request := fixture.request(t)
	deadline := fixture.now.Add(time.Second)
	if fixture.control.evaluate(request, 1000, deadline).Outcome != "ACCEPTED" {
		t.Fatal("valid catch refused before cancellation test")
	}
	fixture.state.LastBlockHeight++
	if (<-fixture.control.tickets).claim() != "ALREADY_ADVANCED" {
		t.Fatal("advanced state did not safely cancel ticket")
	}
	status := fixture.control.evaluate(syncStatusFixture(fixture), 1000, deadline)
	if status.Outcome != "STATUS" || status.Code != "OK" || status.TransitionPending || status.BlockSync ||
		status.ControlEpoch != "2" || status.SessionNonce != request.SessionNonce || status.NativeHeight != "8" {
		t.Fatal("canceled ticket prevented definite healthy same-session recovery")
	}
	if late := fixture.control.evaluate(request, 1000, deadline); late.Outcome != "REFUSED" || late.Code != "CONTROL_EPOCH_STALE" {
		t.Fatal("canceled ticket retry bypassed the status barrier")
	}
}

func TestSyncEpochZeroWrongAndExhaustionFailClosed(t *testing.T) {
	for _, value := range []uint64{0, 2, math.MaxUint64} {
		fixture := syncNativeFixture(t, 4)
		request := fixture.request(t)
		request.ExpectedControlEpoch = value
		response := fixture.control.evaluate(request, 1000, fixture.now.Add(time.Second))
		if response.Outcome != "REFUSED" || response.Code != "CONTROL_EPOCH_STALE" || response.ControlEpoch != "1" || len(fixture.control.tickets) != 0 {
			t.Fatal("zero or wrong epoch authorized a transition")
		}
	}
	fixture := syncNativeFixture(t, 4)
	fixture.control.epoch.Store(math.MaxUint64 - 1) // bounded exhaustion fixture only
	status := syncStatusFixture(fixture)
	maximum := strconv.FormatUint(math.MaxUint64, 10)
	first := fixture.control.evaluate(status, 1000, fixture.now.Add(time.Second))
	if first.Outcome != "STATUS" || first.ControlEpoch != maximum {
		t.Fatal("last representable status barrier was not exact")
	}
	for i := 0; i < 2; i++ {
		refused := fixture.control.evaluate(status, 1000, fixture.now.Add(time.Second))
		if refused.Outcome != "REFUSED" || refused.Code != "CONTROL_EPOCH_EXHAUSTED" || refused.ControlEpoch != maximum || fixture.control.epoch.Load() != math.MaxUint64 {
			t.Fatal("exhausted epoch wrapped or reported a successful barrier")
		}
	}
}
