package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	cfg "github.com/cometbft/cometbft/config"
	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/libs/log"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/cometbft/cometbft/types"
)

func TestOperationalEntryAuthorityAndRole(t *testing.T) {
	old := strings.Repeat("01", 32)
	a := strings.Repeat("02", 32)
	b := strings.Repeat("03", 32)
	held := strings.Repeat("04", 32)
	next := strings.Repeat("05", 32)
	keys := operationalKeys{
		original: map[string]bool{old: true, a: true, b: true, held: true},
		old:      old, next: next, effective: 7,
	}
	before := []operationalPower{{old, 1}, {a, 1}, {b, 1}, {held, 1}}
	after := []operationalPower{{a, 1}, {b, 1}, {held, 1}, {next, 1}}
	if _, err := keys.set(before, 6); err != nil {
		t.Fatal(err)
	}
	if _, err := keys.set(after, 6); err == nil {
		t.Fatal("pre-E successor in native set")
	}
	if _, err := keys.set(before, 7); err == nil {
		t.Fatal("old key retained at E")
	}
	set, err := keys.set(after, 7)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := hex.DecodeString(next)
	index := int32(-1)
	for i, member := range set.Validators {
		if bytes.Equal(member.PubKey.Bytes(), key) {
			index = int32(i)
		}
	}
	if index < 0 {
		t.Fatal("successor missing at E")
	}
	vote := &cmtproto.Vote{Height: 7, ValidatorIndex: index, Type: cmtproto.PrevoteType}
	if !operationalRequestRole(vote, 6, index) ||
		operationalRequestRole(vote, 5, index) ||
		operationalRequestRole(vote, 7, index) ||
		operationalRequestRole(vote, 6, (index+1)%4) {
		t.Fatal("native request not bound to exact parent and current index")
	}
	if operationalRequestRole(&cmtproto.Proposal{Height: 7, Round: 2, PolRound: 2}, 6, index) ||
		!operationalRequestRole(&cmtproto.Proposal{Height: 7, Round: 2, PolRound: 1}, 6, index) {
		t.Fatal("proposal round shape not enforced")
	}
}

func TestOperationalEntryStrictParentCommit(t *testing.T) {
	fixture := syncNativeFixture(t, 4)
	signed := fixture.signed(t, fixture.header)
	block := &types.Block{Header: *signed.Header}
	id := signed.Commit.BlockID
	set := fixture.state.Validators
	if err := operationalVerifyCommit(block, set, id, signed.Commit); err != nil {
		t.Fatal(err)
	}
	if operationalVerifyCommit(block, set, id, nil) == nil {
		t.Fatal("missing parent proof accepted")
	}
	wrongID := id
	wrongID.PartSetHeader.Hash = bytes.Repeat([]byte{9}, 32)
	if operationalVerifyCommit(block, set, wrongID, signed.Commit) == nil {
		t.Fatal("parent proof accepted a different part-set")
	}
	// The first three signatures still have strict quorum. The fourth
	// included signature must also be valid.
	last := &signed.Commit.Signatures[len(signed.Commit.Signatures)-1]
	last.Signature = append([]byte(nil), last.Signature...)
	last.Signature[0] ^= 1
	if operationalVerifyCommit(block, set, id, signed.Commit) == nil {
		t.Fatal("invalid included signature after quorum accepted")
	}
}

func TestOperationalEntryExactFloorAndClosedStartup(t *testing.T) {
	floor := operationalFloor{Height: 6, PartSetTotal: 1, BlockHashHex: strings.Repeat("10", 32),
		PartSetHashHex: strings.Repeat("20", 32), AppHashHex: strings.Repeat("30", 32),
		NextValidatorsHashHex: strings.Repeat("40", 32)}
	raw, err := json.Marshal(floor)
	if err != nil {
		t.Fatal(err)
	}
	if actual, err := decodeOperationalFloor(string(raw)); err != nil || actual != floor {
		t.Fatal("valid exact floor refused", err)
	}
	if _, err := decodeOperationalFloor(strings.Replace(string(raw), `"height":6`, `"height":6,"height":5`, 1)); err == nil {
		t.Fatal("duplicate floor field accepted")
	}
	g := &guard{operational: &operationalAuthority{}}
	if err := g.terminalRequest(6, bytes.Repeat([]byte{1}, 32)); err == nil {
		t.Fatal("pre-RPC FinalizeBlock replay accepted")
	}
}

func TestOperationalEntryUsedSuccessorRestart(t *testing.T) {
	id, original, auth := rotationCustodyFixture(t)
	open := func(unbound bool) *guard {
		t.Helper()
		g, err := openGuard(id.Home, id.GuardDirectory, unbound)
		if err != nil {
			t.Fatal("open successor custody", err)
		}
		g.operational = &operationalAuthority{logger: log.NewNopLogger()}
		t.Cleanup(func() { g.Close() })
		return g
	}
	g := open(true)
	pop, err := retainRotationPossession(g, original, operationalProjection{}, auth)
	if err != nil {
		t.Fatal(err)
	}
	// The joined view coordinates are DATA. The native signatures, FilePV
	// state and journal reopening below are genuine. The native P7 case
	// separately exercises the managed-store/ABCI join before startup.
	h, e := int64(5), int64(7)
	receipt := operationalRotation{RequestHex: pop.RequestHex, IDHex: pop.IDHex,
		AcceptedHeight: 2, EmittedHeight: &h}
	projection := operationalProjection{Height: 6, Rotation: &receipt}
	if _, err := retainRotationBinding(g, original, projection); err != nil {
		t.Fatal(err)
	}
	floor := operationalFloor{Height: 6, PartSetTotal: 1, BlockHashHex: strings.Repeat("10", 32),
		PartSetHashHex: strings.Repeat("20", 32), AppHashHex: strings.Repeat("30", 32),
		NextValidatorsHashHex: strings.Repeat("40", 32)}
	pub, _ := hex.DecodeString(id.PublicKey)
	before := operationalView{projection: projection, floor: floor}
	before.state.Validators = types.NewValidatorSet([]*types.Validator{types.NewValidator(ed25519.PubKey(pub), 1)})
	after := before
	after.floor.Height = e
	after.floor.BlockHashHex = strings.Repeat("50", 32)
	after.projection.Height = e
	effective := receipt
	effective.EffectiveHeight = &e
	after.projection.Rotation = &effective
	install := func(g *guard, view *operationalView, supplied operationalFloor) error {
		t.Helper()
		raw, err := json.Marshal(supplied)
		if err != nil {
			t.Fatal(err)
		}
		return g.installSuccessorFloor(view, string(raw))
	}
	if err := install(g, &before, before.floor); err != nil {
		t.Fatal("pristine E-1 refused", err)
	}
	if err := install(g, &after, after.floor); err == nil {
		t.Fatal("binding and effective receipt promoted an unsigned key")
	}
	_, statePath, _ := nativePaths(id.Home)
	write := func(kind string, value interface{}) uint64 {
		t.Helper()
		seq, err := g.journal.append(kind, value, "component")
		if err != nil {
			t.Fatal(err)
		}
		return seq
	}
	reopen := func() {
		t.Helper()
		if err := g.Close(); err != nil {
			t.Fatal(err)
		}
		g = open(false)
	}
	authority := operationalAuthorityRecord{Floor: before.floor, RequestIdentity: receipt.IDHex,
		KeyHex: id.PublicKey, PreviousAppHashHex: strings.Repeat("60", 32),
		ParentSetHashHex: strings.Repeat("70", 32), FutureSetHashHex: strings.Repeat("80", 32)}
	for i, f := range []operationalFloor{before.floor, after.floor} {
		authority.Floor = f
		sequence := write("OPERATIONAL_AUTHORITY", authority)
		reopen()
		if i == 0 && install(g, &after, after.floor) == nil {
			t.Fatal("authority without a completed decision promoted an unsigned key")
		}
		vote := voteFor(g, f.Height+1, cmtproto.PrecommitType, true)
		vote.ValidatorIndex = authority.ValidatorIndex
		request, err := vote.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		in := intent{Kind: "vote", Request: hex.EncodeToString(request),
			PreviousStateSHA256: sha(g.expectedState), AuthoritySequence: sequence}
		intentSequence := write("PREPARE", in)
		if err := g.pv.SignVote(g.bound.ChainID, vote); err != nil {
			t.Fatal(err)
		}
		response, err := vote.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		state, err := readFile(statePath, true, maxPrivateFile)
		if err != nil {
			t.Fatal(err)
		}
		if err := syncNative(statePath, state, g.disk); err != nil {
			t.Fatal(err)
		}
		write("COMMIT", result{IntentSequence: intentSequence,
			Response: hex.EncodeToString(response), NativeState: hex.EncodeToString(state)})
		reopen()
		if i == 0 && install(g, &before, before.floor) != nil {
			t.Fatal("used E-1 reopen refused")
		}
	}
	if err := install(g, &after, after.floor); err != nil || !g.operational.restarted {
		t.Fatal("post-entry startup refused replayed native decisions including L=F+1", err)
	}
	if err := install(g, &after, before.floor); err == nil {
		t.Fatal("stale first-entry floor allowed")
	}
	wrongPart := after.floor
	wrongPart.PartSetHashHex = before.floor.BlockHashHex
	if err := install(g, &after, wrongPart); err == nil {
		t.Fatal("wrong part-set allowed")
	}
	effective.AcceptedOperation++
	if err := install(g, &after, after.floor); err == nil {
		t.Fatal("changed receipt coordinates allowed")
	}
	effective.AcceptedOperation--
	if err := os.WriteFile(statePath, append(bytes.Clone(g.expectedState), '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	if err := install(g, &after, after.floor); err == nil {
		t.Fatal("FilePV bytes changed after journal replay")
	}
}

func TestOperationalEntryStatusOnly(t *testing.T) {
	f := syncNativeFixture(t, 4)
	f.control.operational = true
	request := syncRequest{Context: f.control.context, Command: "status", RequestID: strings.Repeat("88", 16)}
	status := f.control.evaluate(request, f.control.ownerUID, f.now.Add(time.Second))
	if status.Outcome != "STATUS" || status.ControlEpoch != "1" {
		t.Fatal("operational STATUS did not preserve epoch barrier")
	}
	request.Command = "catch_up_once"
	request.ExpectedControlEpoch = 1
	request.SessionNonce = f.control.nonce
	restart := f.control.evaluate(request, f.control.ownerUID, f.now.Add(time.Second))
	if restart.Outcome != "REFUSED" || restart.Code != "OPERATIONAL_ENTRY_STATUS_ONLY" || len(f.control.tickets) != 0 {
		t.Fatal("operational STATUS lane authorized a sync restart")
	}
}

func TestOperationalEntryPinnedCadence(t *testing.T) {
	c := cfg.DefaultConfig()
	c.Consensus.TimeoutCommit = 12 * time.Second
	c.Consensus.CreateEmptyBlocks = true
	c.Consensus.CreateEmptyBlocksInterval = 12 * time.Second
	c.Consensus.SkipTimeoutCommit = false
	if err := checkOperationalConfig(c); err != nil {
		t.Fatal(err)
	}
	c.Consensus.CreateEmptyBlocks = false
	if checkOperationalConfig(c) == nil {
		t.Fatal("disabled empty blocks accepted")
	}
	c.Consensus.CreateEmptyBlocks = true
	c.Consensus.CreateEmptyBlocksInterval = time.Second
	if checkOperationalConfig(c) == nil {
		t.Fatal("crossed empty block cadence accepted")
	}
}
