package main

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/cometbft/cometbft/types"
)

func TestA8StoppedExactDispatch(t *testing.T) {
	pins := s12TestArgs()
	pins[slices.Index(pins, "--profile-hash")+1] = a8Profile
	base := append([]string{"--a8-live-membership"}, pins...)
	base = append(base, "--a8-authorization-sha256", strings.Repeat("11", 32), "--a8-source-commit", strings.Repeat("22", 20))
	joined := append(slices.Clone(base), "--a8-first-signature-height", "3")
	for _, request := range []struct {
		args []string
		want int64
	}{{base, 0}, {joined, 3}} {
		options, err := s12Parse(request.args)
		if err != nil || !options.a8() || options.a7() || options.Profile != a8Profile || options.A8FirstSignatureHeight != request.want {
			t.Fatal("valid A8 stopped selection refused", err)
		}
	}
	for _, mutation := range []struct {
		argument string
		value    string
		offset   int
	}{
		{"--a8-live-membership", "--a7-live-local", 0},
		{"--a8-authorization-sha256", "--a7-authorization-sha256", 0},
		{"--a8-source-commit", "--effective-rotation-id", 0},
		{"--a8-first-signature-height", "4", 1},
		{"--a8-first-signature-height", "1", 1},
		{"--profile-hash", a7Profile, 1},
	} {
		bad := slices.Clone(joined)
		bad[slices.Index(bad, mutation.argument)+mutation.offset] = mutation.value
		if _, err := s12Parse(bad); err == nil {
			t.Fatalf("crossed A8 option %s accepted", mutation.argument)
		}
	}
}

func TestA8StoppedPrecommitRequiresExactGuardVote(t *testing.T) {
	key := ed25519.GenPrivKey()
	vote := &types.Vote{
		Type: cmtproto.PrecommitType, Height: 12, Round: 1,
		BlockID:   types.BlockID{Hash: bytes.Repeat([]byte{1}, 32), PartSetHeader: types.PartSetHeader{Total: 2, Hash: bytes.Repeat([]byte{2}, 32)}},
		Timestamp: time.Unix(123, 456).UTC(), ValidatorAddress: key.PubKey().Address(), ValidatorIndex: 4,
	}
	raw := vote.ToProto()
	var err error
	vote.Signature, err = key.Sign(types.VoteSignBytes("a8-test", raw))
	if err != nil || vote.Verify("a8-test", key.PubKey()) != nil {
		t.Fatal("test precommit signature", err)
	}
	check := a8FirstPrecommit{target: vote}
	if !check.matchesVote(vote.ToProto()) {
		t.Fatal("exact completed Guard precommit refused")
	}
	for _, alter := range []func(*cmtproto.Vote){
		func(v *cmtproto.Vote) { v.Type = cmtproto.PrevoteType },
		func(v *cmtproto.Vote) { v.Height++ },
		func(v *cmtproto.Vote) { v.Round++ },
		func(v *cmtproto.Vote) { v.ValidatorIndex-- },
		func(v *cmtproto.Vote) { v.Timestamp = v.Timestamp.Add(time.Nanosecond) },
		func(v *cmtproto.Vote) { v.BlockID.PartSetHeader.Total++ },
		func(v *cmtproto.Vote) { v.BlockID.PartSetHeader.Hash = bytes.Repeat([]byte{3}, 32) },
		func(v *cmtproto.Vote) { v.Signature = bytes.Repeat([]byte{4}, 64) },
	} {
		crossed := vote.ToProto()
		alter(crossed)
		if check.matchesVote(crossed) {
			t.Fatal("changed Guard precommit accepted")
		}
	}
}
