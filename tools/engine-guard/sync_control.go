package main

// This independently testable seam verifies a bounded native synchronization
// hint and issues a private, one-shot lifecycle ticket. It cannot import state,
// sign a vote, toggle a reactor, execute a path, or declare a root accepted.

import (
	"bytes"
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

// snapshot and healthy are set only by the production constructor below.
// Tests may instantiate this package-private type without starting an engine;
// there is no command, environment switch, or production fake-state route.
type nativeSyncControl struct {
	mu            sync.Mutex
	context       syncContext
	ownerUID      uint32
	nonce         string
	chainID       string
	validatorHash []byte
	parameters    types.ConsensusParams
	hasPeers      bool
	snapshot      func() syncNativeSnapshot
	healthy       func() bool
	now           func() time.Time
	tickets       chan *syncRestartTicket
	pending       *syncRestartTicket
	lastAccepted  time.Time
	lastRequestID string
	stopping      bool
	closed        atomic.Bool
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
	g.mu.Unlock()
	genesis, expected, err := validatedGenesis(options.Home, id, options)
	if err != nil || retained != expected {
		return nil, errors.New("native sync frozen context refused")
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
		context:  syncContext{RunID: expected.RunID, CECConfigHash: expected.CECConfigHash, GenesisSHA256: expected.GenesisSHA256, NodeID: id.NodeID},
		ownerUID: uint32(os.Geteuid()), nonce: hex.EncodeToString(nonce[:]), chainID: genesis.ChainID,
		validatorHash: types.NewValidatorSet(validators).Hash(), parameters: *genesis.ConsensusParams,
		hasPeers: strings.TrimSpace(configuration.P2P.PersistentPeers) != "", now: time.Now, tickets: make(chan *syncRestartTicket, 1),
	}
	control.snapshot = func() syncNativeSnapshot {
		// A consensus snapshot can lag behind ongoing block sync. Treat either
		// side of the read reporting WaitSync as already syncing; never use
		// that snapshot to authorize another restart or claim latest height.
		before := n.ConsensusReactor().WaitSync()
		state := environment.ConsensusState.GetState()
		after := n.ConsensusReactor().WaitSync()
		return syncNativeSnapshot{State: state, BlockSync: before || after}
	}
	control.healthy = func() bool {
		g.mu.Lock()
		defer g.mu.Unlock()
		return !g.closed && !g.halted && g.pending == nil && g.bound != nil && *g.bound == retained
	}
	return control, nil
}

func (c *nativeSyncControl) validState(state sm.State) bool {
	return state.ChainID == c.chainID && state.InitialHeight == 1 && state.LastBlockHeight >= 0 && state.LastBlockHeight < math.MaxInt64 &&
		state.Validators != nil && state.NextValidators != nil && len(state.Validators.Validators) >= 1 && len(state.Validators.Validators) <= 1024 &&
		bytes.Equal(state.Validators.Hash(), c.validatorHash) && bytes.Equal(state.NextValidators.Hash(), c.validatorHash) &&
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
		!bytes.Equal(hint.ValidatorsHash, c.validatorHash) || !bytes.Equal(hint.NextValidatorsHash, c.validatorHash) ||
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
	return syncResponse{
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
	if !c.now().Before(deadline) {
		return refuse("DEADLINE")
	}
	if c.stopping {
		return c.response(request, view, "BUSY", "STOPPING")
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
