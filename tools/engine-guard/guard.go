package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"github.com/cometbft/cometbft/crypto"
	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/privval"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/cometbft/cometbft/types"
)

type guard struct {
	mu                sync.Mutex
	id                identity
	bound             *binding
	journal           *journal
	pv                *privval.FilePV // never exposed to the native node or callers
	keyLock           *os.File
	directoryLock     *os.File
	slotLease         *os.File
	rotationIntent    *rotationCustodyIntent
	rotationResult    *rotationCustodyResult
	successor         *rotationSuccessorBinding
	operational       *operationalAuthority
	authority         *operationalAuthorityRecord
	authoritySequence uint64
	operationalRetry  *operationalRetry
	expectedState     []byte
	pending           *intent
	pendingSequence   uint64
	genesisPopIntent  *genesisPopRequest
	genesisPopResult  *genesisPopResult
	terminalFence     *terminalFence
	terminalProfile   bool
	disk              diskOps
	halted            bool
	closed            bool
}

var _ types.PrivValidator = (*guard)(nil)

func nativePaths(home string) (string, string, string) {
	return filepath.Join(home, "config", "priv_validator_key.json"), filepath.Join(home, "data", "priv_validator_state.json"), filepath.Join(home, "config", "node_key.json")
}

func openGuard(home, directory string, permitUnbound bool) (*guard, error) {
	for _, p := range []string{home, filepath.Join(home, "config"), filepath.Join(home, "data"), directory} {
		if err := privateDir(p); err != nil {
			return nil, err
		}
	}
	if directory == home || stringsWithin(home, directory) || stringsWithin(directory, home) {
		return nil, errors.New("guard and native home must be separate directories")
	}
	g := &guard{disk: osDisk{}}
	success := false
	defer func() {
		if !success {
			g.Close()
		}
	}()
	var err error
	g.directoryLock, err = openRegular(filepath.Join(directory, "owner.lock"), syscall.O_RDWR, true, 1)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(g.directoryLock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, errors.New("guard already owned")
	}
	keyPath, statePath, nodePath := nativePaths(home)
	g.keyLock, err = openRegular(keyPath, syscall.O_RDONLY, true, maxPrivateFile)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(g.keyLock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, errors.New("native key already owned")
	}
	limit := int64(maxJournal)
	if syntheticCustodyPaths(home, directory, s01Namespace) || syntheticCustodyPaths(home, directory, s02Namespace) {
		// The frame reader retains its legacy bound until it verifies the
		// exact synthetic candidate BIND.
		limit = math.MaxInt64
	}
	jf, err := openRegular(filepath.Join(directory, "journal.bin"), syscall.O_RDWR|syscall.O_APPEND, true, limit)
	if err != nil {
		return nil, err
	}
	g.journal = newJournal(jf, g.disk)
	if err = g.journal.read(g.acceptRecord); err != nil {
		return nil, err
	}
	if g.id.Home != home || g.id.GuardDirectory != directory || !validGuardIdentity(g.id) {
		return nil, errors.New("guard identity binding mismatch")
	}
	if g.pending != nil {
		return nil, errors.New("incomplete private intent: signing disabled")
	}
	if g.rotationIntent != nil && g.rotationResult == nil {
		return nil, errors.New("incomplete rotation possession intent: signing disabled")
	}
	if g.genesisPopIntent != nil && g.genesisPopResult == nil {
		return nil, errors.New("incomplete genesis possession intent: signing disabled")
	}
	if g.bound == nil && !permitUnbound {
		return nil, errors.New("unbound native identity")
	}
	keyRaw, err := readFile(keyPath, true, maxPrivateFile)
	if err != nil {
		return nil, err
	}
	defer clear(keyRaw)
	pub, err := keyPublic(keyRaw, false)
	if err != nil || sha(keyRaw) != g.id.KeySHA256 || hex.EncodeToString(pub) != g.id.PublicKey {
		return nil, errors.New("native key/guard mismatch")
	}
	if g.id.CustodyRole == "" {
		nodeRaw, err := readFile(nodePath, true, maxPrivateFile)
		if err != nil {
			return nil, err
		}
		defer clear(nodeRaw)
		nodePub, err := keyPublic(nodeRaw, true)
		nodeHash := sha256.Sum256(nodePub)
		if err != nil || sha(nodeRaw) != g.id.NodeKeySHA256 || hex.EncodeToString(nodeHash[:20]) != g.id.NodeID {
			return nil, errors.New("native node identity mismatch")
		}
	} else if _, err := os.Lstat(nodePath); !os.IsNotExist(err) {
		return nil, errors.New("successor custody cannot carry transport authority")
	}

	actual, err := readFile(statePath, true, maxPrivateFile)
	if err != nil || !bytes.Equal(actual, g.expectedState) {
		return nil, errors.New("native state and retained guard disagree")
	}
	// FilePV is reached only after strict bounded validation and retained continuity.
	// Its key/state paths remain private and its unmodified sign methods own HRS.
	g.pv = privval.LoadFilePV(keyPath, statePath)
	loadedPub, err := g.pv.GetPubKey()
	if err != nil || !bytes.Equal(loadedPub.Bytes(), pub) {
		return nil, errors.New("native loaded identity mismatch")
	}
	if err = sameNamedFile(g.keyLock); err != nil {
		return nil, err
	}
	if err = g.currentState(); err != nil {
		return nil, err
	}
	success = true
	return g, nil
}

func stringsWithin(parent, child string) bool {
	r, err := filepath.Rel(parent, child)
	return err == nil && r != "." && r != ".." && len(r) > 0 && r[:1] != "/" && !(len(r) > 3 && r[:3] == "../")
}

func validGuardIdentity(id identity) bool {
	if id.Schema != journalSchema || !lowerHex(id.Nonce, 32) || !lowerHex(id.PublicKey, 32) || !lowerHex(id.KeySHA256, 32) {
		return false
	}
	switch id.CustodyRole {
	case "":
		return lowerHex(id.NodeID, 20) && lowerHex(id.NodeKeySHA256, 32)
	case rotationCustodyRole:
		return id.NodeID == "" && id.NodeKeySHA256 == ""
	default:
		return false
	}
}

func (g *guard) acceptRecord(r record) error {
	switch r.Kind {
	case "CREATE":
		if r.Sequence != 1 || g.id.Schema != "" {
			return errors.New("duplicate/misplaced identity")
		}
		if err := strictJSON(r.Data, &g.id); err != nil {
			return err
		}
		if !validGuardIdentity(g.id) {
			return errors.New("invalid retained identity")
		}
		initial, err := hex.DecodeString(g.id.InitialState)
		if err != nil || hex.EncodeToString(initial) != g.id.InitialState || len(initial) > maxPrivateFile {
			return errors.New("initial state encoding")
		}
		_, h, _, _, err := stateFields(initial)
		if err != nil || h != 0 {
			return errors.New("fresh guard requires pristine native state")
		}
		g.expectedState = initial
	case "BIND":
		if !((r.Sequence == 2 && g.genesisPopIntent == nil && g.genesisPopResult == nil) ||
			(r.Sequence == 4 && g.genesisPopIntent != nil && g.genesisPopResult != nil)) || g.bound != nil || g.id.Schema == "" || g.id.CustodyRole != "" {
			return errors.New("duplicate/misplaced binding")
		}
		var b binding
		if err := strictJSON(r.Data, &b); err != nil {
			return err
		}
		if !lowerHex(b.RunID, 16) || !lowerHex(b.CECConfigHash, 32) || !lowerHex(b.GenesisSHA256, 32) || !lowerHex(b.NativeConfigSHA256, 32) || b.ChainID == "" || len(b.ChainID) > 50 || (b.ValidatorIndex < 0 && !(b.ValidatorIndex == -1 && b.Operational && g.genesisPopIntent != nil && g.genesisPopIntent.Schema == continuityLivePopSchema && g.genesisPopResult != nil)) || b.ValidatorIndex >= 1024 {
			return errors.New("invalid bound context")
		}
		if (b.Operational && (b.LeaseInode == 0 || g.genesisPopIntent == nil || !operationalPossession(g.genesisPopIntent.Schema))) ||
			(!b.Operational && (b.LeaseDevice != 0 || b.LeaseInode != 0 ||
				(g.genesisPopIntent != nil && operationalPossession(g.genesisPopIntent.Schema)))) {
			return errors.New("invalid operational original binding")
		}
		// A7 uses a distinct genesis PoP and a durable independently selected permit pin.
		a7Genesis := g.genesisPopIntent != nil && g.genesisPopIntent.Schema == a7GenesisPopSchema
		a8Genesis := g.genesisPopIntent != nil && g.genesisPopIntent.Schema == a8GenesisPopSchema
		s01Genesis := g.genesisPopIntent != nil && g.genesisPopIntent.Schema == s01GenesisPopSchema
		s02Genesis := g.genesisPopIntent != nil && g.genesisPopIntent.Schema == s02GenesisPopSchema
		a8Member := b.ValidatorIndex == -1 && g.genesisPopIntent != nil && g.genesisPopIntent.Schema == continuityLivePopSchema
		switch {
		case s01Genesis || b.S01ProfileHex != "":
			if b.S01ProfileHex != s01Profile || b.S02ProfileHex != "" || !nonzeroRotationID(b.A8AuthorizationSHA256) || !b.Operational ||
				!(s01Genesis && b.ValidatorIndex >= 0 || a8Member) || !syntheticCustodyPaths(g.id.Home, g.id.GuardDirectory, s01Namespace) {
				return errors.New("invalid S01 native binding")
			}
		case s02Genesis || b.S02ProfileHex != "":
			if b.S02ProfileHex != s02Profile || !nonzeroRotationID(b.A8AuthorizationSHA256) || !b.Operational ||
				!(s02Genesis && b.ValidatorIndex >= 0 || a8Member) || !syntheticCustodyPaths(g.id.Home, g.id.GuardDirectory, s02Namespace) {
				return errors.New("invalid S02 native binding")
			}
		case a8Genesis || b.A8AuthorizationSHA256 != "":
			if !b.Operational || !nonzeroRotationID(b.A8AuthorizationSHA256) ||
				!(a8Genesis && b.ValidatorIndex >= 0 || a8Member) {
				return errors.New("invalid A8 native binding")
			}
		}
		if (b.A7AuthorizationSHA256 != "") != a7Genesis ||
			(a7Genesis && (!b.Operational || !nonzeroRotationID(b.A7AuthorizationSHA256))) {
			return errors.New("invalid A7 native binding")
		}
		g.bound = &b
		if (b.S01ProfileHex == s01Profile || b.S02ProfileHex == s02Profile) && g.journal != nil {
			g.journal.growing = true
		}
	case "ROTATION_POP_INTENT", "ROTATION_POP_RESULT", "SUCCESSOR_BIND":
		return g.acceptRotationCustodyRecord(r)
	case "OPERATIONAL_AUTHORITY":
		return g.acceptOperationalAuthority(r)
	case "GENESIS_POP_INTENT", "GENESIS_POP_RESULT":
		return g.acceptGenesisPop(r)
	case "TERMINAL_FENCE":
		if g.terminalFence != nil {
			return errors.New("duplicate terminal completion fence")
		}
		var fence terminalFence
		if err := strictJSON(r.Data, &fence); err != nil {
			return err
		}
		if err := g.validateTerminalFence(fence); err != nil {
			return err
		}
		g.terminalFence = &fence
	case "PREPARE":
		if g.bound == nil || g.pending != nil || g.terminalFence != nil {
			return errors.New("unexpected private intent")
		}
		var in intent
		if err := strictJSON(r.Data, &in); err != nil {
			return err
		}
		if in.PreviousStateSHA256 != sha(g.expectedState) {
			return errors.New("intent previous state mismatch")
		}
		request, err := g.decodeRequest(in.Kind, in.Request)
		if err != nil {
			return err
		}
		if g.bound.Operational {
			if g.authority == nil || in.AuthoritySequence != g.authoritySequence ||
				!operationalRequestRole(request, g.authority.Floor.Height, g.authority.ValidatorIndex) {
				return errors.New("private intent lacks its retained operational authority")
			}
		} else if in.AuthoritySequence != 0 {
			return errors.New("operational private intent outside matching profile")
		}
		g.pending = &in
		g.pendingSequence = r.Sequence
	case "COMMIT":
		if g.pending == nil {
			return errors.New("result without intent")
		}
		var out result
		if err := strictJSON(r.Data, &out); err != nil {
			return err
		}
		if out.IntentSequence != g.pendingSequence {
			return errors.New("result intent mismatch")
		}
		state, err := hex.DecodeString(out.NativeState)
		if err != nil || hex.EncodeToString(state) != out.NativeState || len(state) > maxPrivateFile {
			return errors.New("result state encoding")
		}
		if err = g.verifyResult(*g.pending, out.Response, state); err != nil {
			return err
		}
		if g.bound.Operational {
			g.rememberOperationalCommit(*g.pending, out.Response)
		}
		g.expectedState = state
		g.pending = nil
		g.pendingSequence = 0
	case "REJECT":
		if g.pending == nil {
			return errors.New("rejection without intent")
		}
		var reject rejection
		if err := strictJSON(r.Data, &reject); err != nil {
			return err
		}
		if reject.IntentSequence != g.pendingSequence || reject.StateSHA256 != sha(g.expectedState) {
			return errors.New("rejection state mismatch")
		}
		g.pending = nil
		g.pendingSequence = 0
	default:
		return errors.New("unknown journal record")
	}
	return nil
}

func (g *guard) currentState() error {
	if g.bound != nil && g.bound.Operational {
		if err := sameNamedFile(g.directoryLock); err != nil {
			return err
		}
	}
	if err := sameNamedFile(g.keyLock); err != nil {
		return err
	}
	keyPath, statePath, _ := nativePaths(g.id.Home)
	key, err := readFile(keyPath, true, maxPrivateFile)
	if err != nil {
		return err
	}
	match := sha(key) == g.id.KeySHA256
	clear(key)
	if !match {
		return errors.New("native key changed")
	}
	state, err := readFile(statePath, true, maxPrivateFile)
	if err != nil || !bytes.Equal(state, g.expectedState) {
		return errors.New("native state changed outside guarded signing")
	}
	return sameNamedFile(g.journal.file)
}

func (g *guard) GetPubKey() (crypto.PubKey, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || g.bound == nil {
		return nil, errors.New("guard unavailable")
	}
	b, err := hex.DecodeString(g.id.PublicKey)
	if err != nil {
		return nil, errors.New("guard public key")
	}
	return ed25519.PubKey(b), nil
}

// The native index is a presentation position which may change when fixed P3
// keys are reweighted. It is not part of VoteSignBytes. The adjacent address
// check authenticates the signing identity; the H/R/S journal still fences
// conflicting signed bytes. Other profiles retain the original exact index.
func (g *guard) validVoteIndex(index int32) bool {
	if g.bound != nil && g.bound.Operational {
		// Decoding only bounds shape. Fresh signing and replay of PREPARE
		// each check the exact index from their own height's authority.
		maximum := int32(4)
		if g.genesisPopIntent != nil && (g.genesisPopIntent.Schema == continuityLivePopSchema || g.genesisPopIntent.Schema == continuityGenesisPopSchema || g.genesisPopIntent.Schema == a7GenesisPopSchema || g.genesisPopIntent.Schema == a8GenesisPopSchema || g.genesisPopIntent.Schema == s01GenesisPopSchema || g.genesisPopIntent.Schema == s02GenesisPopSchema) {
			maximum = 32
		}
		return index >= 0 && index < maximum
	}
	if g.genesisPopIntent != nil && g.genesisPopResult != nil && (g.genesisPopIntent.Schema == "cec-dpos-s05-p3-genesis-pop-v1" || g.genesisPopIntent.Schema == "cec-dpos-s05-p5-genesis-pop-v1" || g.genesisPopIntent.Schema == "cec-nam-s10-genesis-pop-v1" || g.genesisPopIntent.Schema == "cec-nam-s12-genesis-pop-v1" || g.genesisPopIntent.Schema == "cec-dpos-s06-genesis-pop-v1" || g.genesisPopIntent.Schema == "cec-swaps-s04-genesis-pop-v1" || g.genesisPopIntent.Schema == "cec-s07-h01-genesis-pop-v1" || g.genesisPopIntent.Schema == "cec-swaps-s05-genesis-pop-v1" || g.genesisPopIntent.Schema == "cec-swaps-s06-genesis-pop-v1" || g.genesisPopIntent.Schema == "cec-swaps-s18-genesis-pop-v1" || g.genesisPopIntent.Schema == "cec-swaps-s09-genesis-pop-v1" || g.genesisPopIntent.Schema == "cec-swaps-s08-genesis-pop-v1" || g.genesisPopIntent.Schema == "cec-swaps-s07-genesis-pop-v1") {
		return index >= 0 && index < 4
	}
	return g.bound != nil && index == g.bound.ValidatorIndex
}

func (g *guard) decodeRequest(kind, encoded string) (interface{}, error) {
	if len(encoded) > 2*maxRequest {
		return nil, errors.New("native request bound")
	}
	raw, err := hex.DecodeString(encoded)
	if err != nil || len(raw) == 0 || hex.EncodeToString(raw) != encoded {
		return nil, errors.New("native request encoding")
	}
	pub, err := hex.DecodeString(g.id.PublicKey)
	if err != nil || g.bound == nil {
		return nil, errors.New("missing request context")
	}
	switch kind {
	case "vote":
		var v cmtproto.Vote
		if err = v.Unmarshal(raw); err != nil {
			return nil, errors.New("native vote encoding")
		}
		canonical, _ := v.Marshal()
		block, err := types.BlockIDFromProto(&v.BlockID)
		if err != nil || !bytes.Equal(raw, canonical) || (v.Type != cmtproto.PrevoteType && v.Type != cmtproto.PrecommitType) || v.Height < 1 || v.Round < 0 || !g.validVoteIndex(v.ValidatorIndex) || !bytes.Equal(v.ValidatorAddress, ed25519.PubKey(pub).Address()) || len(v.Signature) > 64 || len(v.ExtensionSignature) > 64 || len(v.Extension) > 0 || (!block.IsZero() && !block.IsComplete()) {
			return nil, errors.New("native vote context/shape")
		}
		return &v, nil
	case "proposal":
		var p cmtproto.Proposal
		if err = p.Unmarshal(raw); err != nil {
			return nil, errors.New("native proposal encoding")
		}
		canonical, _ := p.Marshal()
		block, err := types.BlockIDFromProto(&p.BlockID)
		if err != nil || !bytes.Equal(raw, canonical) || p.Type != cmtproto.ProposalType || p.Height < 1 || p.Round < 0 || p.PolRound < -1 || len(p.Signature) > 64 || !block.IsComplete() {
			return nil, errors.New("native proposal context/shape")
		}
		return &p, nil
	default:
		return nil, errors.New("unsupported native request kind")
	}
}

func (g *guard) verifyResult(in intent, encoded string, stateRaw []byte) error {
	request, err := g.decodeRequest(in.Kind, in.Request)
	if err != nil {
		return err
	}
	response, err := g.decodeRequest(in.Kind, encoded)
	if err != nil {
		return err
	}
	s, h, stateSig, stateBytes, err := stateFields(stateRaw)
	if err != nil {
		return err
	}
	pubRaw, _ := hex.DecodeString(g.id.PublicKey)
	pub := ed25519.PubKey(pubRaw)
	var signBytes, signature []byte
	var height int64
	var round int32
	var step int8
	switch v := response.(type) {
	case *cmtproto.Vote:
		req := request.(*cmtproto.Vote)
		signBytes = types.VoteSignBytes(g.bound.ChainID, v)
		signature = v.Signature
		height = v.Height
		round = v.Round
		if v.Type == cmtproto.PrevoteType {
			step = 2
		} else {
			step = 3
		}
		if v.Type == cmtproto.PrecommitType && !types.ProtoBlockIDIsNil(&v.BlockID) {
			if len(v.ExtensionSignature) != 64 || !pub.VerifySignature(types.VoteExtensionSignBytes(g.bound.ChainID, v), v.ExtensionSignature) {
				return errors.New("native extension signature mismatch")
			}
		} else if len(v.ExtensionSignature) != 0 {
			return errors.New("unexpected native extension signature")
		}
		// Timestamp-only native reuse is permitted; every other unsigned field
		// must still be the retained request. Signature fields are native outputs.
		v.Timestamp = req.Timestamp
		v.Signature = nil
		v.ExtensionSignature = nil
		req.Signature = nil
		req.ExtensionSignature = nil
		a, _ := v.Marshal()
		b, _ := req.Marshal()
		if !bytes.Equal(a, b) {
			return errors.New("native vote output changed request")
		}
	case *cmtproto.Proposal:
		req := request.(*cmtproto.Proposal)
		signBytes = types.ProposalSignBytes(g.bound.ChainID, v)
		signature = v.Signature
		height = v.Height
		round = v.Round
		step = 1
		v.Timestamp = req.Timestamp
		v.Signature = nil
		req.Signature = nil
		a, _ := v.Marshal()
		b, _ := req.Marshal()
		if !bytes.Equal(a, b) {
			return errors.New("native proposal output changed request")
		}
	default:
		return errors.New("native response type")
	}
	if h != height || s.Round != round || s.Step != step || !bytes.Equal(stateSig, signature) || !bytes.Equal(stateBytes, signBytes) || !pub.VerifySignature(signBytes, signature) {
		return errors.New("native signed result/state mismatch")
	}
	previous, previousHeight, previousSig, previousBytes, err := stateFields(g.expectedState)
	if err != nil {
		return err
	}
	previousNative := privval.FilePVLastSignState{Height: previousHeight, Round: previous.Round, Step: previous.Step, Signature: previousSig, SignBytes: previousBytes}
	same, err := previousNative.CheckHRS(height, round, step)
	if err != nil || (same && !bytes.Equal(g.expectedState, stateRaw)) {
		return errors.New("native result violates retained HRS continuity")
	}
	return nil
}

func (g *guard) sign(chain, kind string, raw []byte) (out []byte, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || g.halted || g.terminalFence != nil || g.bound == nil || g.pending != nil {
		return nil, errors.New("native signing disabled")
	}
	if chain != g.bound.ChainID || len(raw) > maxRequest {
		return nil, errors.New("native signing context/bound")
	}
	encoded := hex.EncodeToString(raw)
	request, err := g.decodeRequest(kind, encoded)
	if err != nil {
		return nil, err
	}
	if err = g.currentState(); err != nil {
		g.halted = true
		return nil, err
	}
	// FilePV can panic on an IO failure. No delegated object aliases the caller.
	// Preserve the pending record and disable this instance on every such path.
	defer func() {
		if recover() != nil {
			g.halted = true
			out = nil
			err = errors.New("native delegated failure; signing disabled")
		}
	}()
	in := intent{Kind: kind, Request: encoded, PreviousStateSHA256: sha(g.expectedState)}
	if g.bound.Operational {
		retry, gateErr := g.operationalRequest(kind, encoded, request)
		if gateErr != nil || retry != nil {
			return retry, gateErr
		}
		in.AuthoritySequence = g.authoritySequence
	}
	sequence, err := g.journal.append("PREPARE", in, "intent")
	if err != nil {
		g.halted = true
		return nil, err
	}
	g.pending = &in
	g.pendingSequence = sequence
	if err = g.disk.barrier("before_native_sign"); err != nil {
		g.halted = true
		return nil, err
	}
	switch v := request.(type) {
	case *cmtproto.Vote:
		err = g.pv.SignVote(chain, v)
	case *cmtproto.Proposal:
		err = g.pv.SignProposal(chain, v)
	}
	if err != nil {
		if check := g.currentState(); check != nil {
			g.halted = true
			return nil, check
		}
		if _, writeErr := g.journal.append("REJECT", rejection{IntentSequence: sequence, StateSHA256: sha(g.expectedState)}, "reject"); writeErr != nil {
			g.halted = true
			return nil, writeErr
		}
		g.pending = nil
		g.pendingSequence = 0
		return nil, errors.New("native signer rejected request")
	}
	if err = g.disk.barrier("after_native_sign"); err != nil {
		g.halted = true
		return nil, err
	}
	switch v := request.(type) {
	case *cmtproto.Vote:
		out, err = v.Marshal()
	case *cmtproto.Proposal:
		out, err = v.Marshal()
	}
	if err != nil {
		g.halted = true
		return nil, errors.New("native response encoding")
	}
	_, statePath, _ := nativePaths(g.id.Home)
	state, err := readFile(statePath, true, maxPrivateFile)
	if err != nil {
		g.halted = true
		return nil, err
	}
	if err = g.verifyResult(in, hex.EncodeToString(out), state); err != nil {
		g.halted = true
		return nil, err
	}
	if err = syncNative(statePath, state, g.disk); err != nil {
		g.halted = true
		return nil, err
	}
	response := hex.EncodeToString(out)
	commitSequence, err := g.journal.append("COMMIT", result{IntentSequence: sequence, Response: response, NativeState: hex.EncodeToString(state)}, "commit")
	if err != nil {
		g.halted = true
		return nil, err
	}
	if g.bound.Operational {
		firstSuccessor := (g.successor != nil || (g.bound != nil && g.bound.Operational && g.bound.ValidatorIndex == -1)) && g.operationalRetry == nil
		g.rememberOperationalCommit(in, response)
		if firstSuccessor {
			f := g.authority.Floor
			g.operational.logger.Info("CEC_OPERATIONAL_ENTRY_FIRST_SIGN", "kind", kind, "sign_height", f.Height+1,
				"parent_height", f.Height, "parent_block_hash", f.BlockHashHex, "parent_app_hash", g.authority.PreviousAppHashHex,
				"post_app_hash", f.AppHashHex, "next_validators_hash", f.NextValidatorsHashHex,
				"rotation_id", g.authority.RequestIdentity)
		}
		if v, ok := request.(*cmtproto.Vote); ok && g.operational.restarted && v.Type == cmtproto.PrecommitType &&
			!types.ProtoBlockIDIsNil(&v.BlockID) && !bytes.Equal(state, g.expectedState) {
			g.operational.logger.Info("CEC_OPERATIONAL_RESTART_PRECOMMIT", "height", v.Height, "round", v.Round,
				"block_hash", hex.EncodeToString(v.BlockID.Hash), "part_set_total", v.BlockID.PartSetHeader.Total,
				"part_set_hash", hex.EncodeToString(v.BlockID.PartSetHeader.Hash), "rotation_id", g.authority.RequestIdentity,
				"signature_sha256", sha(v.Signature), "journal_sequence", commitSequence)
		}
	}
	g.expectedState = state
	g.pending = nil
	g.pendingSequence = 0
	if err = g.disk.barrier("before_return"); err != nil {
		g.halted = true
		return nil, err
	}
	return out, nil
}

func (g *guard) SignVote(chain string, vote *cmtproto.Vote) error {
	if vote == nil || vote.Size() > maxRequest {
		return errors.New("native vote bound")
	}
	raw, err := vote.Marshal()
	if err != nil {
		return errors.New("native vote encoding")
	}
	out, err := g.sign(chain, "vote", raw)
	if err != nil {
		return err
	}
	var signed cmtproto.Vote
	if err = signed.Unmarshal(out); err != nil {
		return errors.New("native vote result encoding")
	}
	*vote = signed
	return nil
}
func (g *guard) SignProposal(chain string, proposal *cmtproto.Proposal) error {
	if proposal == nil || proposal.Size() > maxRequest {
		return errors.New("native proposal bound")
	}
	raw, err := proposal.Marshal()
	if err != nil {
		return errors.New("native proposal encoding")
	}
	out, err := g.sign(chain, "proposal", raw)
	if err != nil {
		return err
	}
	var signed cmtproto.Proposal
	if err = signed.Unmarshal(out); err != nil {
		return errors.New("native proposal result encoding")
	}
	*proposal = signed
	return nil
}

func (g *guard) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil
	}
	g.closed = true
	var first error
	for _, f := range []*os.File{func() *os.File {
		if g.journal != nil {
			return g.journal.file
		}
		return nil
	}(), g.keyLock, g.directoryLock, g.slotLease} {
		if f != nil {
			if err := f.Close(); err != nil && first == nil {
				first = errors.New("guard close failed")
			}
		}
	}
	return first
}
