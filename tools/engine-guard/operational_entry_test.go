package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	cfg "github.com/cometbft/cometbft/config"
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
