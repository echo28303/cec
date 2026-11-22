package main

// This independently testable seam verifies a bounded native synchronization
// hint and issues a private, one-shot lifecycle ticket. It cannot import state,
// sign a vote, toggle a reactor, execute a path, or declare a root accepted.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	cmtjson "github.com/cometbft/cometbft/libs/json"
	"github.com/cometbft/cometbft/node"
	coretypes "github.com/cometbft/cometbft/rpc/core/types"
	sm "github.com/cometbft/cometbft/state"
	"github.com/cometbft/cometbft/types"
)

type syncNativeSnapshot struct {
	State     sm.State
	BlockSync bool
}

type syncSignerObservation struct {
	native  syncNativeSnapshot
	history *syncSigningHistory
	waiting bool
}

// snapshot and healthy are set only by the production constructor below.
// Tests may instantiate this package-private type without starting an engine;
// there is no command, environment switch, or production fake-state route.
type nativeSyncControl struct {
	operationalHeightLimit int64
	mu                     sync.Mutex
	context                syncContext
	ownerUID               uint32
	nonce                  string
	chainID                string
	validatorHash          []byte
	i5Key                  []byte
	p3Keys                 map[string]bool
	s06                    bool
	s07                    bool
	operational            bool
	parameters             types.ConsensusParams
	hasPeers               bool
	snapshot               func() syncNativeSnapshot
	healthy                func() bool
	signerStatus           func() (string, bool, string)
	observeSigner          func() syncSignerObservation
	now                    func() time.Time
	tickets                chan *syncRestartTicket
	pending                *syncRestartTicket
	lastAccepted           time.Time
	lastRequestID          string
	stopping               bool
	closed                 atomic.Bool
	// Incremented only under mu by a successful STATUS. Atomic reads allow
	// the bounded saturated-server reply without waiting on native work.
	epoch atomic.Uint64
}

type syncRestartTicket struct {
	control   *nativeSyncControl
	requestID string
	state     sm.State
	expires   time.Time
	claimed   bool
}

// Called only after the existing guarded provider and native startup succeed.
// The retained guard and frozen native genesis, not the requester, supply all
// authority. ConfigureRPC is called once here, not for every status request.
func newNativeSyncControl(options launchOptions, n *node.Node, g *guard) (*nativeSyncControl, error) {
	if n == nil || g == nil || !n.IsRunning() {
		return nil, errors.New("native sync control startup refused")
	}
	g.mu.Lock()
	if g.closed || g.halted || g.pending != nil || g.bound == nil || g.directoryLock == nil || g.keyLock == nil {
		g.mu.Unlock()
		return nil, errors.New("native sync guard unavailable")
	}
	id, retained := g.id, *g.bound
	possession, result := g.genesisPopIntent, g.genesisPopResult
	operational, successor := g.operational, g.successor
	g.mu.Unlock()
	nodeID := id.NodeID
	var genesis *types.GenesisDoc
	var p3Keys map[string]bool
	var i5Key []byte
	var err error
	if operational != nil {
		genesis = operational.genesis
		if successor != nil {
			nodeID = successor.OriginalNodeID
		}
	} else {
		var expected binding
		genesis, expected, err = validatedGenesis(options.Home, id, options)
		if err != nil || retained != expected {
			return nil, errors.New("native sync frozen context refused")
		}
		p3Keys, err = dposP3SyncKeys(genesis, expected, id, possession, result)
		if err != nil {
			return nil, err
		}
		if p3Keys == nil {
			i5Key, err = dposI5SyncKey(genesis, expected, id, possession, result)
		}
		if err != nil {
			return nil, err
		}
	}
	configuration, err := loadConfiguration(options.Home)
	if err != nil || checkConfiguration(configuration, options.Home) != nil {
		return nil, errors.New("native sync peer configuration refused")
	}
	environment, err := n.ConfigureRPC()
	if err != nil || environment.ConsensusState == nil {
		return nil, errors.New("native sync state access refused")
	}
	validators := make([]*types.Validator, 0, len(genesis.Validators))
	for _, validator := range genesis.Validators {
		validators = append(validators, types.NewValidator(validator.PubKey, validator.Power))
	}
	var nonce [32]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return nil, errors.New("native sync session entropy unavailable")
	}
	control := &nativeSyncControl{
		context:  syncContext{RunID: retained.RunID, CECConfigHash: retained.CECConfigHash, GenesisSHA256: retained.GenesisSHA256, NodeID: nodeID},
		ownerUID: uint32(os.Geteuid()), nonce: hex.EncodeToString(nonce[:]), chainID: genesis.ChainID,
		validatorHash: types.NewValidatorSet(validators).Hash(), i5Key: i5Key, p3Keys: p3Keys, s06: possession != nil && possession.Schema == "cec-dpos-s06-genesis-pop-v1", parameters: *genesis.ConsensusParams,
		hasPeers: strings.TrimSpace(configuration.P2P.PersistentPeers) != "", now: time.Now, tickets: make(chan *syncRestartTicket, 1),
	}
	control.s07 = possession != nil && possession.Schema == "cec-s07-h01-genesis-pop-v1"
	control.snapshot = func() syncNativeSnapshot {
		// A consensus snapshot can lag behind ongoing block sync. Treat either
		// side of the read reporting WaitSync as already syncing; never use
		// that snapshot to authorize another restart or claim latest height.
		before := n.ConsensusReactor().WaitSync()
		state := environment.ConsensusState.GetState()
		after := n.ConsensusReactor().WaitSync()
		return syncNativeSnapshot{State: state, BlockSync: before || after}
	}
	if operational != nil {
		control.operational = true
		control.operationalHeightLimit = operational.maxHeight()
		control.snapshot = func() syncNativeSnapshot {
			// Unlike legacy readiness observations, P6 STATUS certifies a
			// coherent local application/native floor. It still advances
			// the original control epoch in evaluate.
			g.mu.Lock()
			defer g.mu.Unlock()
			if err := g.currentState(); err != nil {
				return syncNativeSnapshot{}
			}
			view, err := g.readOperationalView()
			if err != nil {
				return syncNativeSnapshot{}
			}
			return syncNativeSnapshot{State: view.state, BlockSync: n.ConsensusReactor().WaitSync()}
		}
	}
	if retained.S01ProfileHex == s01Profile && retained.ValidatorIndex >= 0 &&
		operational != nil && operational.a7 != nil && operational.a7.Synthetic &&
		operational.a7.Member == nil && successor == nil {
		control.observeSigner = func() syncSignerObservation {
			g.mu.Lock()
			defer g.mu.Unlock()
			if g.closed || g.halted || g.terminalFence != nil || g.pending != nil ||
				g.bound == nil || *g.bound != retained || !n.IsRunning() || g.currentState() != nil {
				return syncSignerObservation{}
			}
			before := n.ConsensusReactor().WaitSync()
			view, err := g.readOperationalView()
			if !n.IsRunning() {
				return syncSignerObservation{}
			}
			if errors.Is(err, errOperationalHeadJoinPending) {
				return syncSignerObservation{waiting: true}
			}
			if err != nil {
				return syncSignerObservation{}
			}
			observation := syncSignerObservation{native: syncNativeSnapshot{State: view.state, BlockSync: before || n.ConsensusReactor().WaitSync()}}
			_, eligible := operationalSigningIndex(view.state.Validators, g.id.PublicKey)
			if !eligible || operational.a7.check(control.now(), view.floor.Height+1) != nil {
				return observation
			}
			history := g.checkedSigningHistory(view.floor.Height)
			if history == nil {
				return observation
			}
			if observation.native.BlockSync {
				observation.waiting = true
				return observation
			}
			observation.history = history
			return observation
		}
	}
	control.signerStatus = func() (string, bool, string) {
		g.mu.Lock()
		defer g.mu.Unlock()
		_, height, _, _, err := stateFields(g.expectedState)
		if err != nil {
			return "", false, "PRIVATE_STATE_UNAVAILABLE"
		}
		floor := strconv.FormatInt(height, 10)
		if g.closed {
			return floor, false, "STOPPED"
		}
		if g.halted || g.terminalFence != nil {
			return floor, false, "GUARDED"
		}
		if g.pending != nil {
			return floor, false, "PRIVATE_INTENT_PENDING"
		}
		if g.bound == nil || *g.bound != retained {
			return floor, false, "BINDING_UNAVAILABLE"
		}
		return floor, true, "USABLE"
	}
	control.healthy = func() bool {
		g.mu.Lock()
		defer g.mu.Unlock()
		return !g.closed && !g.halted && g.terminalFence == nil && g.pending == nil && g.bound != nil && *g.bound == retained
	}
	return control, nil
}

// Called with g.mu held after the original custody and current native view
// pass their checks. The retained digest is the checksum-chain tip validated
// during the locked reopen and advanced only after durable journal append.
func (g *guard) checkedSigningHistory(nativeHeight int64) *syncSigningHistory {
	state, height, _, _, err := stateFields(g.expectedState)
	if err != nil || nativeHeight < 0 || nativeHeight >= math.MaxInt64 || height > nativeHeight+1 {
		return nil
	}
	journal := g.journal
	if journal == nil || journal.sequence == 0 || journal.size <= 32 || !lowerHex(journal.tip, 32) {
		return nil
	}
	info, err := journal.file.Stat()
	var checksum [32]byte
	if err != nil || info.Size() != journal.size || !journal.matchesStamp(info) {
		return nil
	}
	if _, err = journal.file.ReadAt(checksum[:], journal.size-int64(len(checksum))); err != nil ||
		hex.EncodeToString(checksum[:]) != journal.tip {
		return nil
	}
	return &syncSigningHistory{PublicKeyHex: g.id.PublicKey, Height: state.Height, Round: state.Round, Step: state.Step,
		JournalSequence: strconv.FormatUint(journal.sequence, 10), JournalTipSHA256: journal.tip}
}

// Only the original hash-bound genesis and completed mandatory PoP journal can
// select this operational profile. Native consensus supplies the evolving power;
// the unchanged Rust application verifies each native block against committed
// CEC authority. This selector neither admits money nor supplies a validator set.
func dposI5SyncKey(genesis *types.GenesisDoc, bound binding, id identity, possession *genesisPopRequest, result *genesisPopResult) ([]byte, error) {
	if possession == nil && result == nil {
		return nil, nil // Ordinary NAM retains its exact static genesis hashes.
	}
	refused := errors.New("native sync I5 original context refused")
	if possession == nil || result == nil || genesis == nil || len(genesis.Validators) != 1 ||
		!lowerHex(bound.CECConfigHash, 32) || genesis.ChainID != bound.ChainID ||
		genesis.ChainID != "cec0-"+bound.CECConfigHash[:40] {
		return nil, refused
	}
	var wrapper struct {
		Schema     string `json:"schema_version"`
		Descriptor string `json:"network_descriptor_hex"`
		Genesis    string `json:"nam_genesis_hex"`
		Config     string `json:"config_hash_hex"`
	}
	if strictJSON(genesis.AppState, &wrapper) != nil || wrapper.Schema != "cec-engine-app-state-nam-v1" ||
		wrapper.Config != bound.CECConfigHash || len(wrapper.Descriptor) == 0 || len(wrapper.Descriptor) > 2*1024*1024 ||
		!lowerHex(wrapper.Descriptor, len(wrapper.Descriptor)/2) || len(wrapper.Genesis) == 0 ||
		!lowerHex(wrapper.Genesis, len(wrapper.Genesis)/2) {
		return nil, refused
	}
	raw, err := hex.DecodeString(wrapper.Descriptor)
	if err != nil {
		return nil, refused
	}
	var descriptor struct {
		Schema    string          `json:"schema_version"`
		Genesis   string          `json:"genesis_artifact"`
		Profile   string          `json:"profile_id"`
		Limits    json.RawMessage `json:"consensus_limits"`
		Resources json.RawMessage `json:"resource_policy"`
		Roster    []struct {
			CEC       string `json:"cec_public_key_hex"`
			Consensus string `json:"comet_public_key_hex"`
			Peer      string `json:"transport_peer_id"`
		} `json:"roster"`
		Staking struct {
			Initial   uint64 `json:"initial_height"`
			Minimum   uint64 `json:"protocol_minimum"`
			Trust     uint64 `json:"trust_seconds"`
			Evidence  uint64 `json:"evidence_seconds"`
			Unbonding uint64 `json:"unbonding_seconds"`
			Profile   string `json:"local_profile_hex"`
		} `json:"staking"`
	}
	if strictJSON(raw, &descriptor) != nil || descriptor.Schema != dposI5DescriptorSchema ||
		descriptor.Staking.Initial != 1 || descriptor.Staking.Profile != dposI5Profile ||
		len(descriptor.Roster) != 1 || descriptor.Roster[0].Consensus != id.PublicKey ||
		!lowerHex(descriptor.Genesis, 32) || !lowerHex(descriptor.Profile, 32) {
		return nil, refused
	}
	validator := genesis.Validators[0]
	if validator.PubKey == nil || validator.PubKey.Type() != "ed25519" ||
		hex.EncodeToString(validator.PubKey.Bytes()) != id.PublicKey || result.PublicKey != id.PublicKey ||
		result.Schema != "cec-dpos-i5-genesis-pop-result-v1" || result.Context != possession.Context {
		return nil, refused
	}
	message, err := genesisPopMessage(*possession, id.PublicKey)
	request, _ := json.Marshal(possession)
	signature, decodeErr := hex.DecodeString(result.Signature)
	if err != nil || decodeErr != nil || result.RequestSHA256 != sha(request) ||
		!ed25519.Verify(validator.PubKey.Bytes(), message, signature) {
		return nil, refused
	}
	return append([]byte(nil), validator.PubKey.Bytes()...), nil
}

func (c *nativeSyncControl) validI5Set(set *types.ValidatorSet) bool {
	if len(c.i5Key) != ed25519.PublicKeySize || set == nil || len(set.Validators) != 1 || set.ValidateBasic() != nil {
		return false
	}
	validator := set.Validators[0]
	return validator.PubKey.Type() == "ed25519" && bytes.Equal(validator.PubKey.Bytes(), c.i5Key) &&
		validator.VotingPower > 0 && validator.VotingPower <= types.MaxTotalVotingPower
}

func (c *nativeSyncControl) validState(state sm.State) bool {
	// The operational snapshot is populated only by the joined managed
	// store/projection verifier. This lane never accepts a hint or ticket.
	validAuthority := c.operational
	if c.operational {
		maximum := c.operationalHeightLimit
		if maximum == 0 {
			maximum = operationalMaxHeight
		}
		return state.ChainID == c.chainID && state.InitialHeight == 1 &&
			state.LastBlockHeight >= 0 && state.LastBlockHeight <= maximum &&
			state.Validators != nil && state.NextValidators != nil &&
			reflect.DeepEqual(state.ConsensusParams, c.parameters) && len(state.AppHash) == 32
	}
	if c.p3Keys != nil {
		validAuthority = c.validP3Set(state.Validators) && c.validP3Set(state.NextValidators) && (state.LastBlockHeight == 0 || c.validP3Set(state.LastValidators))
		if c.s06 || c.s07 {
			validAuthority = validAuthority && c.validS06Transition(state.Validators, state.NextValidators) && (state.LastBlockHeight == 0 || c.validS06Transition(state.LastValidators, state.Validators))
		}
	} else if len(c.i5Key) != 0 {
		validAuthority = c.validI5Set(state.Validators) && c.validI5Set(state.NextValidators)
	} else if state.Validators != nil && state.NextValidators != nil {
		validAuthority = bytes.Equal(state.Validators.Hash(), c.validatorHash) && bytes.Equal(state.NextValidators.Hash(), c.validatorHash)
	}
	return state.ChainID == c.chainID && state.InitialHeight == 1 && state.LastBlockHeight >= 0 && state.LastBlockHeight < math.MaxInt64 &&
		state.Validators != nil && state.NextValidators != nil && len(state.Validators.Validators) >= 1 && len(state.Validators.Validators) <= 1024 &&
		validAuthority &&
		reflect.DeepEqual(state.ConsensusParams, c.parameters) && len(state.AppHash) == 32
}

func decodeSyncCommit(raw []byte) (types.SignedHeader, error) {
	var empty types.SignedHeader
	if len(raw) == 0 || len(raw) > syncMaxCommitBytes || !syncUniqueJSON(raw) {
		return empty, syncProtocolError()
	}
	envelope, ok := syncExactObject(bytes.TrimSpace(raw), []string{"jsonrpc", "id", "result"})
	version, validVersion := syncString(envelope["jsonrpc"])
	if !ok || !validVersion || version != "2.0" || len(envelope["id"]) == 0 || len(envelope["id"]) > 66 {
		return empty, syncProtocolError()
	}
	// RPC IDs carry no authority, but require a bounded ordinary JSON-RPC ID.
	var id interface{}
	idDecoder := json.NewDecoder(bytes.NewReader(envelope["id"]))
	idDecoder.UseNumber()
	if idDecoder.Decode(&id) != nil {
		return empty, syncProtocolError()
	}
	switch value := id.(type) {
	case string:
		if len(value) > 64 {
			return empty, syncProtocolError()
		}
	case json.Number:
		if _, err := strconv.ParseInt(string(value), 10, 64); err != nil {
			return empty, syncProtocolError()
		}
	default:
		return empty, syncProtocolError()
	}
	resultFields, ok := syncExactObject(envelope["result"], []string{"signed_header", "canonical"})
	if !ok || (!bytes.Equal(resultFields["canonical"], []byte("true")) && !bytes.Equal(resultFields["canonical"], []byte("false"))) {
		return empty, syncProtocolError()
	}
	if _, ok = syncExactObject(resultFields["signed_header"], []string{"header", "commit"}); !ok {
		return empty, syncProtocolError()
	}
	var result coretypes.ResultCommit
	if err := cmtjson.Unmarshal(envelope["result"], &result); err != nil {
		return empty, syncProtocolError()
	}
	// canonical=false is the native tip's seen commit. Its signatures receive
	// the same full verification, so this RPC routing bit confers no authority.
	return result.SignedHeader, nil
}

func (c *nativeSyncControl) verifyHint(state sm.State, raw []byte, deadline time.Time) bool {
	if !c.now().Before(deadline) || !c.hasPeers || !c.validState(state) || len(state.Validators.Validators) < 2 {
		return false
	}
	hint, err := decodeSyncCommit(raw)
	if err != nil || hint.ValidateBasic(c.chainID) != nil || hint.Height != state.LastBlockHeight+1 {
		return false
	}
	if hint.Version != state.Version.Consensus || !hint.LastBlockID.Equals(state.LastBlockID) ||
		!bytes.Equal(hint.AppHash, state.AppHash) || !bytes.Equal(hint.LastResultsHash, state.LastResultsHash) ||
		!bytes.Equal(hint.ValidatorsHash, state.Validators.Hash()) || !bytes.Equal(hint.NextValidatorsHash, state.NextValidators.Hash()) ||
		!bytes.Equal(hint.ConsensusHash, state.ConsensusParams.Hash()) {
		return false
	}
	// This is the full native verifier: every non-absent signature is checked,
	// not a light verifier that may exit once quorum is reached. No private key
	// or unverified remote validator set participates.
	if !c.now().Before(deadline) {
		return false
	}
	err = state.Validators.VerifyCommit(c.chainID, hint.Commit.BlockID, hint.Height, hint.Commit)
	return err == nil && c.now().Before(deadline)
}

func (c *nativeSyncControl) response(request syncRequest, view syncNativeSnapshot, outcome, code string) syncResponse {
	floor, usable, reason := "", false, "UNAVAILABLE"
	if c.signerStatus != nil && request.Command != syncSignerStatus {
		floor, usable, reason = c.signerStatus()
	}
	if c.closed.Load() || c.stopping {
		usable, reason = false, "STOPPING"
	}
	return syncResponse{
		PrivateSigningHeight: floor, SignerUsable: usable, SignerReason: reason,
		Schema: syncControlSchema, syncContext: c.context, RequestID: request.RequestID, SessionNonce: c.nonce,
		ControlEpoch: strconv.FormatUint(c.epoch.Load(), 10),
		Outcome:      outcome, Code: code, NativeHeight: strconv.FormatInt(view.State.LastBlockHeight, 10),
		BlockIDHash: hex.EncodeToString(view.State.LastBlockID.Hash), AppHash: hex.EncodeToString(view.State.AppHash),
		BlockSync: view.BlockSync, TransitionPending: c.pending != nil || c.stopping,
	}
}

// A single bounded server worker calls evaluate. A blocked upstream GetState
// cannot create an unbounded goroutine set. Its I/O caller has an independent
// two-second deadline; if native state returns after that deadline, no ticket
// is issued. No disk/network/proof worker is held by the Rust caller.
func (c *nativeSyncControl) evaluate(request syncRequest, peerUID uint32, deadline time.Time) syncResponse {
	c.mu.Lock()
	defer c.mu.Unlock()
	view := syncNativeSnapshot{}
	refuse := func(code string) syncResponse { return c.response(request, view, "REFUSED", code) }
	if peerUID != c.ownerUID || request.Context != c.context || (request.SessionNonce != "" && request.SessionNonce != c.nonce) {
		return refuse("IDENTITY_OR_SESSION")
	}
	if c.closed.Load() {
		return c.response(request, view, "BUSY", "STOPPING")
	}
	if c.operational && request.Command != "status" && request.Command != syncSignerStatus {
		return refuse("OPERATIONAL_ENTRY_STATUS_ONLY")
	}
	if c.s07 && request.Command != "status" {
		return refuse("S07_RECOVERY_UNAUTHORIZED")
	}
	if !c.now().Before(deadline) {
		return refuse("DEADLINE")
	}
	if c.stopping {
		return c.response(request, view, "BUSY", "STOPPING")
	}
	if request.Command == syncSignerStatus {
		if c.observeSigner == nil {
			return refuse("COMMAND_OR_SESSION")
		}
		if c.pending != nil {
			return c.response(request, view, "BUSY", "TRANSITION_PENDING")
		}
		observation := c.observeSigner()
		view = observation.native
		if c.closed.Load() {
			return c.response(request, view, "BUSY", "STOPPING")
		}
		if !c.now().Before(deadline) {
			return refuse("DEADLINE")
		}
		if observation.waiting {
			return c.response(request, view, "BUSY", "SIGNER_NOT_READY")
		}
		if observation.history == nil || !c.validState(view.State) {
			response := refuse("NATIVE_HISTORY_UNAVAILABLE")
			response.SignerReason = "GUARDED"
			return response
		}
		response := c.response(request, view, "STATUS", "OK")
		if response.SignerReason == "STOPPING" {
			response.Outcome, response.Code = "BUSY", "STOPPING"
			return response
		}
		response.PrivateSigningHeight = observation.history.Height
		response.SignerUsable = true
		response.SignerReason = "USABLE"
		response.SigningHistory = observation.history
		return response
	}
	if !c.healthy() {
		return refuse("NATIVE_HISTORY_UNAVAILABLE")
	}
	view = c.snapshot()
	if !c.now().Before(deadline) {
		return refuse("DEADLINE")
	}
	if !c.validState(view.State) {
		return refuse("LOCAL_STATE_CONTEXT")
	}
	if request.Command == "status" {
		// STATUS is a definite barrier, not just a snapshot. If it overtakes
		// an earlier socket's unevaluated catch request, that request's epoch
		// can never authorize a later transition. An already queued ticket
		// remains visible and valid; only its normal state recheck can cancel
		// it. A failed/busy status is not a barrier and cannot resume work.
		epoch := c.epoch.Load()
		if epoch == math.MaxUint64 {
			return refuse("CONTROL_EPOCH_EXHAUSTED")
		}
		c.epoch.Store(epoch + 1)
		return c.response(request, view, "STATUS", "OK")
	}
	if request.Command != "catch_up_once" || request.SessionNonce != c.nonce {
		return refuse("COMMAND_OR_SESSION")
	}
	if request.ExpectedControlEpoch == 0 || request.ExpectedControlEpoch != c.epoch.Load() {
		return refuse("CONTROL_EPOCH_STALE")
	}
	if c.pending != nil {
		return c.response(request, view, "BUSY", "TRANSITION_PENDING")
	}
	if view.BlockSync {
		return c.response(request, view, "ALREADY_SYNCING", "NATIVE_BLOCK_SYNC")
	}
	if request.ExpectedHeight < view.State.LastBlockHeight {
		return c.response(request, view, "ALREADY_ADVANCED", "LOCAL_HEIGHT_CHANGED")
	}
	if request.ExpectedHeight > view.State.LastBlockHeight {
		return refuse("EXPECTED_HEIGHT_AHEAD")
	}
	if request.RequestID == c.lastRequestID || (!c.lastAccepted.IsZero() && c.now().Sub(c.lastAccepted) < syncRestartCooldown) {
		return c.response(request, view, "BUSY", "REPLAY_OR_COOLDOWN")
	}
	validHint := c.verifyHint(view.State, request.CommitResponse, deadline)
	if !c.now().Before(deadline) {
		return refuse("DEADLINE")
	}
	if !validHint {
		return refuse("NATIVE_HINT_INVALID")
	}
	// Proof verification may overlap a real commit. Recheck every state field
	// before enqueueing, then check again at ticket consumption below.
	latest := c.snapshot()
	if c.closed.Load() {
		return c.response(request, latest, "BUSY", "STOPPING")
	}
	if !c.now().Before(deadline) {
		return refuse("DEADLINE")
	}
	if latest.BlockSync {
		return c.response(request, latest, "ALREADY_SYNCING", "NATIVE_BLOCK_SYNC")
	}
	if !c.validState(latest.State) {
		return refuse("LOCAL_STATE_CONTEXT")
	}
	if !latest.State.Equals(view.State) {
		return c.response(request, latest, "ALREADY_ADVANCED", "LOCAL_STATE_CHANGED")
	}
	if !c.healthy() {
		return refuse("NATIVE_HISTORY_UNAVAILABLE")
	}
	if c.closed.Load() {
		return c.response(request, latest, "BUSY", "STOPPING")
	}
	if !c.now().Before(deadline) {
		return refuse("DEADLINE")
	}
	accepted := c.now()
	ticket := &syncRestartTicket{control: c, requestID: request.RequestID, state: latest.State, expires: accepted.Add(syncLifecycleTimeout)}
	select {
	case c.tickets <- ticket:
		c.pending, c.lastRequestID, c.lastAccepted = ticket, request.RequestID, accepted
		return c.response(request, latest, "ACCEPTED", "LIFECYCLE_TICKET_QUEUED")
	default:
		return c.response(request, latest, "BUSY", "LIFECYCLE_QUEUE_FULL")
	}
}

// claim is called only by the launcher's serialized signal/lifecycle loop,
// immediately before stopping native consensus. ACCEPTED is authorization to
// begin orderly shutdown, never a synchronization-complete result. The native
// adapter runs a watchdog from ticket.expires, closes the control
// listener, Stop/Wait node, Stop/Wait ProxyApp, close guard, and self-exec only
// after every step succeeds. Any failure exits with histories retained.
func (ticket *syncRestartTicket) claim() string {
	if ticket == nil || ticket.control == nil {
		return "REFUSED"
	}
	c := ticket.control
	c.mu.Lock()
	defer c.mu.Unlock()
	if ticket.claimed || c.pending != ticket || c.stopping || c.closed.Load() {
		return "REFUSED"
	}
	ticket.claimed = true
	defer func() { c.pending = nil }()
	if !c.now().Before(ticket.expires) || !c.healthy() {
		return "REFUSED"
	}
	latest := c.snapshot()
	if !c.now().Before(ticket.expires) || !c.validState(latest.State) {
		return "REFUSED"
	}
	if latest.BlockSync {
		return "ALREADY_SYNCING"
	}
	if !latest.State.Equals(ticket.state) {
		return "ALREADY_ADVANCED"
	}
	c.stopping = true
	return "ACCEPTED"
}
