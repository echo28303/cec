package main

// These are component fixtures with fresh in-memory Ed25519 keys and native
// signed-header verification. They do not start a native engine or establish
// that checkpoint synchronization or CEC payment validation has succeeded.

import (
	"bytes"
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"testing"
	"time"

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
