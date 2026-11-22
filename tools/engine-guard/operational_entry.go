package main

// The local execution side of operational entry. The projection is produced
// by the pinned CEC writer after durable activation. A verified native
// parent authenticates its prior app hash and next set, while Comet's
// persisted post-state joins the resulting application hash.
import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"time"

	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/libs/log"
	"github.com/cometbft/cometbft/node"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	sm "github.com/cometbft/cometbft/state"
	"github.com/cometbft/cometbft/store"
	"github.com/cometbft/cometbft/types"
)

const continuityProjectionSchema = "cec-native-authority-b03-continuity-v1"
const lifecycleProjectionSchema = "cec-native-authority-b01-lifecycle-v1"
const operationalProjectionSchema = "cec-native-authority-operational-entry-v1"
const operationalMaxHeight = 4096

var errOperationalHeadJoinPending = errors.New("operational native and CEC heads disagree")

type operationalMember struct {
	PoolHex      string `json:"pool_hex"`
	OperatorHex  string `json:"operator_hex"`
	ConsensusHex string `json:"consensus_hex"`
	FinancialHex string `json:"financial_hex"`
}

type operationalPower struct {
	KeyHex string `json:"key_hex"`
	Power  int64  `json:"power"`
}

type operationalRotation struct {
	RequestHex        string `json:"request_hex"`
	IDHex             string `json:"id_hex"`
	AcceptedHeight    int64  `json:"accepted_height"`
	AcceptedOperation uint32 `json:"accepted_operation"`
	EmittedHeight     *int64 `json:"emitted_height"`
	EffectiveHeight   *int64 `json:"effective_height"`
}

type continuityControl struct {
	CandidateHex      string `json:"candidate_hex"`
	AcceptedHeight    int64  `json:"accepted_height"`
	AcceptedOperation uint32 `json:"accepted_operation"`
}
type continuityRegistration struct {
	PoolHex         string `json:"pool_hex"`
	RegistrationHex string `json:"registration_hex"`
}
type continuityFinancial struct {
	PoolHex string `json:"pool_hex"`
	KeyHex  string `json:"key_hex"`
}
type operationalProjection struct {
	ControlCount   *uint64 `json:"control_count,omitempty"`
	ControlRootHex string  `json:"control_root_hex,omitempty"`
	ControlTipHex  string  `json:"control_tip_hex,omitempty"`

	LiveCandidates       []continuityRegistration `json:"live_candidates,omitempty"`
	LiveControls         []continuityControl      `json:"live_controls,omitempty"`
	FinancialMapping     []continuityFinancial    `json:"financial_mapping,omitempty"`
	Schema               string                   `json:"schema"`
	ProfileHex           string                   `json:"profile_hex"`
	ChainID              string                   `json:"chain_id"`
	ConfigHex            string                   `json:"config_hex"`
	EngineGenesisSHA256  string                   `json:"engine_genesis_sha256"`
	NetworkHex           string                   `json:"network_hex"`
	GenesisHex           string                   `json:"genesis_hex"`
	ProofHex             string                   `json:"proof_hex"`
	StateBindingHex      string                   `json:"state_binding_hex"`
	Roster               []operationalMember      `json:"roster"`
	Height               int64                    `json:"height"`
	BlockHashHex         string                   `json:"block_hash_hex"`
	PreviousAppHashHex   string                   `json:"previous_app_hash_hex"`
	AppHashHex           string                   `json:"app_hash_hex"`
	Seconds              int64                    `json:"seconds"`
	Nanos                int32                    `json:"nanos"`
	Previous             []operationalPower       `json:"previous"`
	Current              []operationalPower       `json:"current"`
	Next                 []operationalPower       `json:"next"`
	NextPlusOne          []operationalPower       `json:"next_plus_one"`
	Rotation             *operationalRotation     `json:"rotation"`
	Retirement           *operationalRotation     `json:"retirement,omitempty"`
	EmergencyRemoval     *operationalRotation     `json:"emergency_removal,omitempty"`
	RemovalAfterRotation *operationalRotation     `json:"removal_after_rotation,omitempty"`
	Terminal             bool                     `json:"terminal"`
}

func readOperationalProjection(home string) (operationalProjection, error) {
	var p operationalProjection
	config := filepath.Join(home, "config")
	if err := privateDir(config); err != nil {
		return p, err
	}
	raw, err := readFile(filepath.Join(config, "cec-native-authority.json"), true, 9*1024*1024)
	if err != nil || strictJSON(raw, &p) != nil || !p.hasSelectedProfile() {
		return p, errors.New("operational projection unavailable or wrong profile")
	}
	if p.Schema != continuityProjectionSchema && !retainedLiveProjection(p.Schema) && len(raw) > maxPrivateFile {
		return p, errors.New("legacy operational projection bound")
	}
	if p.Schema == continuityProjectionSchema && (p.Height > 128 || (p.ProfileHex == b08Profile && p.Height > 64)) {
		return p, errors.New("B03 native horizon")
	}
	// Retain explicit presence of nullable fields. This distinguishes an
	// incomplete projection from a legitimate pending receipt.
	var fields map[string]json.RawMessage
	wantFields, _ := json.Marshal(operationalProjection{})
	var want map[string]json.RawMessage
	_ = json.Unmarshal(wantFields, &want)
	if p.Schema == continuityProjectionSchema {
		for _, field := range []string{"live_candidates", "live_controls", "financial_mapping"} {
			want[field] = nil
		}
	}
	if retainedLiveProjection(p.Schema) {
		for _, field := range []string{"live_candidates", "financial_mapping", "control_count", "control_root_hex", "control_tip_hex"} {
			want[field] = nil
		}
		if p.ControlCount == nil || !lowerHex(p.ControlRootHex, 32) || !lowerHex(p.ControlTipHex, 32) ||
			len(p.LiveCandidates) < 4 || len(p.LiveCandidates) > 128 || len(p.FinancialMapping) < 4 || len(p.FinancialMapping) > 32 {
			return p, errors.New("A7 control projection shape")
		}
	}
	if p.Schema == lifecycleProjectionSchema {
		for _, field := range []string{"retirement", "emergency_removal", "removal_after_rotation"} {
			want[field] = nil
		}
	}
	if json.Unmarshal(raw, &fields) != nil || len(fields) != len(want) {
		return p, errors.New("operational projection incomplete")
	}
	for name := range want {
		if _, ok := fields[name]; !ok {
			return p, errors.New("operational projection field missing")
		}
	}
	if p.Height < 0 || (!retainedLiveProjection(p.Schema) && p.Height > operationalMaxHeight) || p.Height > nativeMaxHeight || p.Nanos < 0 || p.Nanos >= 1_000_000_000 ||
		!lowerHex(p.EngineGenesisSHA256, 32) || !lowerHex(p.ConfigHex, 32) || p.ChainID != "cec0-"+p.ConfigHex[:40] ||
		!lowerHex(p.NetworkHex, 32) || !lowerHex(p.GenesisHex, 32) || !lowerHex(p.ProofHex, 32) ||
		!lowerHex(p.StateBindingHex, 32) || !lowerHex(p.AppHashHex, 32) || len(p.Roster) != 4 {
		return p, errors.New("operational projection context")
	}
	if p.Height == 0 {
		if p.BlockHashHex != "" || p.PreviousAppHashHex != "" || p.Seconds != 0 || p.Nanos != 0 ||
			p.Rotation != nil || p.Retirement != nil || p.EmergencyRemoval != nil || p.RemovalAfterRotation != nil || p.Terminal || len(p.Previous) != 0 || len(p.Current) != 0 {
			return p, errors.New("operational genesis projection shape")
		}
	} else if !lowerHex(p.BlockHashHex, 32) || !lowerHex(p.PreviousAppHashHex, 32) || p.Seconds < 0 {
		return p, errors.New("operational committed projection shape")
	}
	return p, nil
}

func retainedLiveProjection(schema string) bool {
	return schema == a7ProjectionSchema || membershipProjection(schema)
}

func membershipProjection(schema string) bool {
	return schema == a8ProjectionSchema || syntheticProjection(schema)
}

func syntheticProjection(schema string) bool {
	return schema == s01ProjectionSchema || schema == s02ProjectionSchema
}

func (p operationalProjection) hasSelectedProfile() bool {
	switch p.Schema {
	case operationalProjectionSchema:
		return p.ProfileHex == operationalProfile
	case lifecycleProjectionSchema:
		return p.ProfileHex == lifecycleProfile
	case continuityProjectionSchema:
		return p.ProfileHex == continuityProfile || p.ProfileHex == b08Profile
	case a7ProjectionSchema:
		return p.ProfileHex == a7Profile
	case a8ProjectionSchema:
		return p.ProfileHex == a8Profile
	case s01ProjectionSchema:
		return p.ProfileHex == s01Profile
	case s02ProjectionSchema:
		return p.ProfileHex == s02Profile
	default:
		return false
	}
}

func (p operationalProjection) matchContext(gen *types.GenesisDoc, d *dposP3DescriptorData, b binding) error {
	if d == nil || gen == nil || !operationalDescriptor(d.Schema) ||
		((d.Schema == operationalDescriptorSchema && (p.Schema != operationalProjectionSchema || d.Staking.Profile != operationalProfile)) ||
			(d.Schema == lifecycleDescriptorSchema && (p.Schema != lifecycleProjectionSchema || d.Staking.Profile != lifecycleProfile))) ||
		p.ConfigHex != b.CECConfigHash || p.EngineGenesisSHA256 != b.GenesisSHA256 || p.ChainID != b.ChainID ||
		p.ChainID != gen.ChainID || (continuityDescriptor(d.Schema) && (p.Schema != continuityProjectionSchema || p.ProfileHex != d.Staking.Profile || (d.Schema == b08DescriptorSchema && d.Staking.Profile != b08Profile) || (d.Schema != b08DescriptorSchema && d.Staking.Profile != continuityProfile))) ||
		((d.Schema == a7DescriptorSchema) != (p.Schema == a7ProjectionSchema)) ||
		(d.Schema == a7DescriptorSchema && (p.ProfileHex != a7Profile || !nonzeroRotationID(b.A7AuthorizationSHA256))) ||
		((d.Schema == a8DescriptorSchema) != (p.Schema == a8ProjectionSchema)) ||
		((d.Schema == s01DescriptorSchema) != (p.Schema == s01ProjectionSchema)) ||
		(d.Schema == s01DescriptorSchema && b.S01ProfileHex != s01Profile) ||
		(d.Schema != s01DescriptorSchema && b.S01ProfileHex != "") ||
		((d.Schema == s02DescriptorSchema) != (p.Schema == s02ProjectionSchema)) ||
		(d.Schema == s02DescriptorSchema && b.S02ProfileHex != s02Profile) ||
		(d.Schema != s02DescriptorSchema && b.S02ProfileHex != "") ||
		(membershipDescriptor(d.Schema) && (p.ProfileHex != d.Staking.Profile || !p.hasSelectedProfile() || !nonzeroRotationID(b.A8AuthorizationSHA256))) ||
		p.GenesisHex != d.Genesis || p.ProofHex != d.Profile || len(p.Roster) != len(d.Roster) {
		return errors.New("operational projection differs from frozen context")
	}
	pools, operators := map[string]bool{}, map[string]bool{}
	for i, m := range p.Roster {
		consensus, cec := d.Roster[i].Consensus, d.Roster[i].CEC
		network, _ := hex.DecodeString(p.NetworkHex)
		operator, _ := hex.DecodeString(m.OperatorHex)
		pool := hex.EncodeToString(namGenesisDigest("NAM/DPoS/stable-pool/v1", network, operator))
		if m.ConsensusHex != consensus || m.FinancialHex != cec || !lowerHex(m.PoolHex, 32) ||
			!lowerHex(m.OperatorHex, 32) || pools[m.PoolHex] || operators[m.OperatorHex] ||
			m.OperatorHex == consensus || m.PoolHex != pool {
			return errors.New("operational projection original slot mapping")
		}
		pools[m.PoolHex], operators[m.OperatorHex] = true, true
	}
	return nil
}

// The checked receipt comes from the pinned application. Validate its
// canonical body and context again when using it to distinguish the only
// admissible non-genesis key. PoP authorization is separately checked in
// the custody lane and by the Rust application.
type operationalKeys struct {
	original                map[string]bool
	old, next               string
	effective               int64
	removedOld, removedNext string
	removalEffective        int64
	continuity              *continuityKeyHistory
}

func (p operationalProjection) keys() (operationalKeys, error) {
	if p.Schema == continuityProjectionSchema {
		return p.continuityKeys()
	}
	keys := operationalKeys{original: make(map[string]bool)}
	for _, m := range p.Roster {
		keys.original[m.ConsensusHex] = true
	}
	r := p.Rotation
	if r == nil {
		return p.lifecycleKeys(keys)
	}
	const bodyLen = 8 + 9*32 + 1 + 8
	if !lowerHex(r.RequestHex, bodyLen+128) || !lowerHex(r.IDHex, 32) ||
		r.AcceptedHeight < 1 || r.AcceptedHeight > p.Height {
		return keys, errors.New("operational rotation receipt shape")
	}
	raw, _ := hex.DecodeString(r.RequestHex)
	for i := 0; i < 9; i++ {
		if bytes.Equal(raw[8+i*32:8+(i+1)*32], make([]byte, 32)) {
			return keys, errors.New("operational rotation zero field")
		}
	}
	if string(raw[:8]) != "CECROT01" || raw[bodyLen-9] != 2 ||
		binary.LittleEndian.Uint64(raw[bodyLen-8:bodyLen]) != 1 ||
		hex.EncodeToString(namGenesisDigest("CEC/DPoS/rotation-request/v1", raw)) != r.IDHex {
		return keys, errors.New("operational rotation receipt encoding")
	}
	for i, want := range []string{p.NetworkHex, p.GenesisHex, p.ConfigHex, p.ProofHex, p.StateBindingHex} {
		if hex.EncodeToString(raw[8+i*32:8+(i+1)*32]) != want {
			return keys, errors.New("operational rotation receipt context")
		}
	}
	pool := hex.EncodeToString(raw[168:200])
	keys.old, keys.next = hex.EncodeToString(raw[200:232]), hex.EncodeToString(raw[232:264])
	var operator []byte
	for _, m := range p.Roster {
		if keys.next == m.OperatorHex || keys.next == m.FinancialHex || keys.next == m.ConsensusHex {
			return keys, errors.New("operational successor role collision")
		}
		if m.PoolHex == pool && m.ConsensusHex == keys.old {
			operator, _ = hex.DecodeString(m.OperatorHex)
		}
	}
	if len(operator) != 32 ||
		!verifyRotationSignature(operator, namGenesisDigest("CEC/DPoS/operator-rotation/v1", raw[:bodyLen]), raw[bodyLen:bodyLen+64]) ||
		!verifyRotationSignature(raw[232:264], namGenesisDigest("CEC/DPoS/rotation-new-key-possession/v1", raw[:bodyLen]), raw[bodyLen+64:]) {
		return keys, errors.New("operational rotation receipt signatures")
	}
	if r.EmittedHeight != nil {
		h := *r.EmittedHeight
		if h < r.AcceptedHeight || h > p.Height || h%5 != 0 {
			return keys, errors.New("operational rotation emission chronology")
		}
		keys.effective = h + 2
	}
	if r.EffectiveHeight != nil && (keys.effective == 0 || *r.EffectiveHeight != keys.effective || keys.effective > p.Height) {
		return keys, errors.New("operational rotation effectiveness chronology")
	}
	return p.lifecycleKeys(keys)
}

func (k operationalKeys) set(rows []operationalPower, height int64) (*types.ValidatorSet, error) {
	maximum := 4
	if k.continuity != nil {
		maximum = 32
	}
	if len(rows) < 1 || len(rows) > maximum {
		return nil, errors.New("operational validator set bound")
	}
	vals := make([]*types.Validator, 0, len(rows))
	var total int64
	previous := ""
	for _, row := range rows {
		eligible := k.original[row.KeyHex]
		if k.continuity != nil {
			eligible = k.continuity.eligible(row.KeyHex, height)
		}
		if k.effective != 0 && height >= k.effective {
			eligible = row.KeyHex == k.next || (eligible && row.KeyHex != k.old)
		}
		if k.removalEffective != 0 && height >= k.removalEffective && (row.KeyHex == k.removedOld || row.KeyHex == k.removedNext) {
			eligible = false
		}
		if !lowerHex(row.KeyHex, 32) || row.KeyHex <= previous || !eligible || row.Power <= 0 ||
			row.Power > types.MaxTotalVotingPower-total {
			return nil, errors.New("operational validator key/power refused")
		}
		key, _ := hex.DecodeString(row.KeyHex)
		vals = append(vals, types.NewValidator(ed25519.PubKey(key), row.Power))
		previous, total = row.KeyHex, total+row.Power
	}
	set := types.NewValidatorSet(vals)
	if err := set.ValidateBasic(); err != nil {
		return nil, errors.New("operational validator set shape")
	}
	return set, nil
}

type operationalFloor struct {
	Height                int64  `json:"height"`
	BlockHashHex          string `json:"block_hash_hex"`
	PartSetTotal          uint32 `json:"part_set_total"`
	PartSetHashHex        string `json:"part_set_hash_hex"`
	AppHashHex            string `json:"app_hash_hex"`
	NextValidatorsHashHex string `json:"next_validators_hash_hex"`
}

func (f operationalFloor) valid() bool {
	if f.Height < 0 || f.Height > (1<<63)-8 || !lowerHex(f.AppHashHex, 32) ||
		!lowerHex(f.NextValidatorsHashHex, 32) {
		return false
	}
	if f.Height == 0 {
		return f.BlockHashHex == "" && f.PartSetHashHex == "" && f.PartSetTotal == 0
	}
	return lowerHex(f.BlockHashHex, 32) && lowerHex(f.PartSetHashHex, 32) && f.PartSetTotal != 0
}

func decodeOperationalFloor(raw string) (operationalFloor, error) {
	var f operationalFloor
	fields := []string{"height", "block_hash_hex", "part_set_total", "part_set_hash_hex", "app_hash_hex", "next_validators_hash_hex"}
	_, exact := syncExactObject([]byte(raw), fields)
	if len(raw) > 1024 || !exact || strictJSON([]byte(raw), &f) != nil || !f.valid() || f.Height == 0 {
		return f, errors.New("operational retained floor refused")
	}
	return f, nil
}

func (f operationalFloor) matchesID(id types.BlockID) bool {
	return f.BlockHashHex == hex.EncodeToString(id.Hash) && f.PartSetHashHex == hex.EncodeToString(id.PartSetHeader.Hash) &&
		f.PartSetTotal == id.PartSetHeader.Total
}

type operationalAuthority struct {
	a7            *a7Authorization
	a7History     *a7CheckedControls
	home          string
	genesis       *types.GenesisDoc
	descriptor    *dposP3DescriptorData
	logger        log.Logger
	state         sm.Store
	blocks        *store.BlockStore
	closedThrough int64
	view          *operationalView
	restarted     bool
}

type operationalView struct {
	a7History  *a7CheckedControls
	projection operationalProjection
	state      sm.State
	floor      operationalFloor
}

func lockIdentity(f *os.File) (uint64, uint64, error) {
	if f == nil || sameNamedFile(f) != nil {
		return 0, 0, errors.New("operational slot lease identity unavailable")
	}
	info, err := f.Stat()
	if err != nil {
		return 0, 0, errors.New("operational slot lease stat failed")
	}
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok || s.Ino == 0 {
		return 0, 0, errors.New("operational slot lease inode unavailable")
	}
	return uint64(s.Dev), s.Ino, nil
}

func (g *guard) installOperationalAuthority(n *node.Node, rawFloor string) error {
	rpc, err := n.ConfigureRPC()
	if err != nil || rpc == nil || rpc.StateStore == nil || n.BlockStore() == nil {
		return errors.New("operational managed stores unavailable")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	a := g.operational
	a.state, a.blocks = rpc.StateStore, n.BlockStore()
	view, err := g.readOperationalView()
	if err != nil {
		return err
	}
	if err = g.refuseExcludedLifecycleStartup(view); err != nil {
		return err
	}
	if g.successor != nil {
		return g.installSuccessorFloor(view, rawFloor)
	}
	if a.a7 != nil && a.a7.Member != nil {
		return g.installA8MemberFloor(view, rawFloor)
	}
	if rawFloor != "" {
		return errors.New("native floor requires selected membership custody")
	}
	return nil
}

// Called under g.mu after the managed-store and application view is verified.
// The caller's floor only asserts equality with that independently joined tip.
func (g *guard) installSuccessorFloor(view *operationalView, rawFloor string) error {
	floor, err := decodeOperationalFloor(rawFloor)
	r := view.projection.Rotation
	if err != nil || floor != view.floor || r == nil || r.EmittedHeight == nil ||
		r.IDHex != g.successor.RequestIdentity || r.AcceptedHeight != int64(g.successor.AcceptedHeight) ||
		r.AcceptedOperation != g.successor.AcceptedOperation || g.rotationResult == nil ||
		r.RequestHex != g.rotationResult.RequestHex {
		return errors.New("operational pre-start retained successor floor mismatch")
	}
	if _, val := view.state.Validators.GetByAddress(g.publicAddress()); val == nil ||
		hex.EncodeToString(val.PubKey.Bytes()) != g.id.PublicKey {
		return errors.New("operational successor missing from next signing set")
	}
	effective := *r.EmittedHeight + 2
	a := g.operational
	if floor.Height == effective-1 && r.EffectiveHeight == nil {
		// Retain E-1 reopen, including after a completed decision at E.
		a.logger.Info("CEC_OPERATIONAL_ENTRY_FLOOR", "height", floor.Height, "block_hash", floor.BlockHashHex,
			"part_set_total", floor.PartSetTotal, "part_set_hash", floor.PartSetHashHex,
			"app_hash", floor.AppHashHex, "next_validators_hash", floor.NextValidatorsHashHex)
		return nil
	}
	if floor.Height < effective || r.EffectiveHeight == nil || *r.EffectiveHeight != effective {
		return errors.New("operational restart requires observed receipt effectiveness")
	}
	// Replay of a verified COMMIT is the proof of prior signing. An authority
	// record and a public commit alone cannot qualify a successor.
	retry := g.operationalRetry
	if retry == nil || retry.firstHeight != effective ||
		!a.extends(retry.floor, floor) {
		return errors.New("operational restart lacks completed native history on this chain")
	}
	state, height, _, _, err := stateFields(g.expectedState)
	if err != nil || height != retry.floor.Height+1 || height > floor.Height+1 || g.currentState() != nil {
		return errors.New("operational restart private signing state disagrees")
	}
	a.restarted = true
	a.logger.Info("CEC_OPERATIONAL_RESTART_FLOOR", "height", floor.Height, "block_hash", floor.BlockHashHex,
		"part_set_total", floor.PartSetTotal, "part_set_hash", floor.PartSetHashHex,
		"app_hash", floor.AppHashHex, "next_validators_hash", floor.NextValidatorsHashHex,
		"rotation_id", r.IDHex, "sign_height", height, "sign_round", state.Round, "sign_step", state.Step,
		"filepv_state_sha256", sha(g.expectedState), "journal_sequence", g.journal.sequence,
		"journal_bytes", g.journal.size, "journal_tip_sha256", g.journal.tip)
	return nil
}

// The checkpoint is independently joined against the retained control stream,
// Comet stores and ABCI results before this function sees it. A private first
// decision can be reopened at that same E-1 while E is still uncommitted.
func (g *guard) installA8MemberFloor(view *operationalView, rawFloor string) error {
	member := g.operational.a7.Member
	if !member.matchesRequest(g.operational.a7.Network, g.genesisPopIntent) || g.genesisPopResult == nil {
		return errors.New("A8 selected custody role differs from retained possession")
	}
	fact, err := member.checkedPossession(view, a8PossessionIdentity(g.genesisPopIntent, g.genesisPopResult))
	if err != nil {
		return err
	}
	retry := g.operationalRetry
	if rawFloor != "" || retry == nil {
		floor, err := decodeOperationalFloor(rawFloor)
		if err != nil || floor != view.floor {
			return errors.New("A8 independently checked native floor mismatch")
		}
	}
	a := g.operational
	firstCommitted := view.a7History.firstNative[member.Key]
	if firstCommitted == 0 {
		if err := g.checkA8FirstFloor(view, fact); err != nil {
			return err
		}
		if retry != nil && (retry.firstHeight != view.floor.Height+1 || retry.floor != view.floor) {
			return errors.New("A8 first entry differs from retained signing floor")
		}
		a.logger.Info("CEC_A8_ENTRY_FLOOR", "height", view.floor.Height, "block_hash", view.floor.BlockHashHex,
			"part_set_total", view.floor.PartSetTotal, "part_set_hash", view.floor.PartSetHashHex,
			"app_hash", view.floor.AppHashHex, "next_validators_hash", view.floor.NextValidatorsHashHex,
			"request_id", fact.identity)
		if member.Action == 8 {
			a.logger.Info("CEC_A8_PREDECESSOR_SIGNING_REFUSED",
				"effective_height", fact.effective, "parent_height", view.floor.Height,
				"parent_block_hash", view.floor.BlockHashHex, "parent_part_set_total", view.floor.PartSetTotal,
				"parent_part_set_hash", view.floor.PartSetHashHex, "predecessor_key", member.Predecessor,
				"successor_key", member.Key, "parent_validators_hash", hex.EncodeToString(view.state.LastValidators.Hash()),
				"effective_validators_hash", view.floor.NextValidatorsHashHex, "request_id", fact.identity)
		}
		return nil
	}
	if retry == nil || retry.firstHeight != firstCommitted || !a.extends(retry.floor, view.floor) {
		return errors.New("A8 restart lacks completed private signing history from first eligibility")
	}
	state, height, _, _, err := stateFields(g.expectedState)
	if err != nil || height != retry.floor.Height+1 || height > view.floor.Height+1 || g.currentState() != nil {
		return errors.New("A8 restart private signing state disagrees")
	}
	a.restarted = true
	a.logger.Info("CEC_OPERATIONAL_RESTART_FLOOR", "height", view.floor.Height, "block_hash", view.floor.BlockHashHex,
		"part_set_total", view.floor.PartSetTotal, "part_set_hash", view.floor.PartSetHashHex,
		"app_hash", view.floor.AppHashHex, "next_validators_hash", view.floor.NextValidatorsHashHex,
		"rotation_id", fact.identity, "sign_height", height, "sign_round", state.Round, "sign_step", state.Step,
		"filepv_state_sha256", sha(g.expectedState), "journal_sequence", g.journal.sequence,
		"journal_bytes", g.journal.size, "journal_tip_sha256", g.journal.tip)
	return nil
}

func (g *guard) checkA8FirstFloor(view *operationalView, fact a8ControlPossession) error {
	member := g.operational.a7.Member
	parent := view.floor.Height
	h := parent + 1
	_, eligible := operationalSigningIndex(view.state.Validators, member.Key)
	store := g.operational.blocks
	if parent == 0 || h < fact.effective || !eligible ||
		view.a7History.firstNative[member.Key] != 0 || store.Height() != parent ||
		store.LoadSeenCommit(h) != nil || store.LoadBlockCommit(h) != nil {
		return errors.New("A8 first signing requires joined E-1 floor and intact unused custody")
	}
	if member.Action == 8 {
		_, previouslyEligible := operationalSigningIndex(view.state.LastValidators, member.Predecessor)
		_, stillEligible := operationalSigningIndex(view.state.Validators, member.Predecessor)
		if h != fact.effective || !previouslyEligible || stillEligible || view.a7History.firstNative[member.Predecessor] == 0 {
			return errors.New("A8 successor floor disagrees with predecessor replacement")
		}
	}
	return nil
}

func (g *guard) publicAddress() []byte {
	pub, _ := hex.DecodeString(g.id.PublicKey)
	return ed25519.PubKey(pub).Address()
}

// Called only with g.mu held. The mutex covers the live finalization barrier
// and all private signature decisions. Never call consensus GetState here.
func (g *guard) readOperationalView() (*operationalView, error) {
	a := g.operational
	if a == nil || a.state == nil || a.blocks == nil || g.closed || g.halted || g.pending != nil || g.terminalFence != nil {
		return nil, errors.New("operational authority unavailable")
	}
	lease := g.directoryLock
	if g.successor != nil {
		lease = g.slotLease
	}
	device, inode, err := lockIdentity(lease)
	if err != nil || device != g.bound.LeaseDevice || inode != g.bound.LeaseInode {
		return nil, errors.New("operational slot lease changed")
	}
	p, err := readOperationalProjection(a.home)
	if err != nil || p.Terminal || p.Height < a.closedThrough {
		return nil, errors.New("operational committed view closed")
	}
	if err = p.matchContext(a.genesis, a.descriptor, *g.bound); err != nil {
		return nil, err
	}
	if a.a7 != nil {
		if p.NetworkHex != a.a7.Network || p.Height > a.a7.Execution.MaxHeight || !a.descriptor.matchA7GenesisRoster(p.Roster) {
			return nil, errors.New("A7 committed projection differs from retained selection")
		}
	}
	st, err := a.state.Load()
	if err != nil || st.ChainID != p.ChainID || st.InitialHeight != 1 ||
		!reflect.DeepEqual(st.ConsensusParams, *a.genesis.ConsensusParams) {
		return nil, errors.New("operational native and CEC heads disagree")
	}
	blockHeight := a.blocks.Height()
	if st.LastBlockHeight != p.Height || blockHeight != p.Height {
		if a.view != nil && (p.Height < a.view.floor.Height || st.LastBlockHeight < a.view.floor.Height || blockHeight < a.view.floor.Height) {
			return nil, errors.New("operational native or CEC head regressed")
		}
		return nil, errOperationalHeadJoinPending
	}
	if p.AppHashHex != hex.EncodeToString(st.AppHash) {
		return nil, errors.New("operational native and CEC heads disagree")
	}
	sameView := a.view != nil && a.view.state.Equals(st) && reflect.DeepEqual(a.view.projection, p)
	if sameView && (a.a7 == nil || a.a7History != nil) {
		return a.view, nil
	}
	view, err := a.verifyView(p, st)
	if err != nil {
		return nil, err
	}
	if a.view != nil && ((!sameView && p.Height <= a.view.floor.Height) || !a.extends(a.view.floor, view.floor)) {
		return nil, errors.New("operational view does not extend prior verified head")
	}
	if g.authority != nil && (a.view == nil || g.authority.Floor.Height > a.view.floor.Height) &&
		!a.extends(g.authority.Floor, view.floor) {
		return nil, errors.New("operational view does not extend retained authority")
	}
	if g.successor != nil {
		r := p.Rotation
		if r == nil || r.IDHex != g.successor.RequestIdentity || r.AcceptedHeight != int64(g.successor.AcceptedHeight) ||
			r.AcceptedOperation != g.successor.AcceptedOperation {
			return nil, errors.New("operational successor receipt changed")
		}
	}
	a.view, a.a7History = view, view.a7History
	return view, nil
}

func (a *operationalAuthority) verifyView(p operationalProjection, st sm.State) (*operationalView, error) {
	var keys operationalKeys
	var checked *a7CheckedControls
	var err error
	if a.a7 != nil {
		previous := a.a7History
		a.a7History = nil
		keys, checked, err = a.a7Keys(p, st, previous)
	} else {
		keys, err = p.keys()
	}
	if err != nil {
		return nil, err
	}
	h := p.Height
	next, err := keys.set(p.Next, h+1)
	if err != nil {
		return nil, err
	}
	later, err := keys.set(p.NextPlusOne, h+2)
	if err != nil {
		return nil, err
	}
	if !operationalEqualSet(next, st.Validators) || !operationalEqualSet(later, st.NextValidators) {
		return nil, errors.New("operational scheduled sets differ from native stores")
	}
	floor := operationalFloor{Height: h, AppHashHex: p.AppHashHex, NextValidatorsHashHex: hex.EncodeToString(next.Hash())}
	if h == 0 {
		genesis := make([]*types.Validator, 0, len(a.genesis.Validators))
		for _, v := range a.genesis.Validators {
			genesis = append(genesis, types.NewValidator(v.PubKey, v.Power))
		}
		if !st.LastBlockID.IsZero() || !operationalEqualSet(next, types.NewValidatorSet(genesis)) || !operationalEqualSet(next, later) ||
			!bytes.Equal(a.genesis.AppHash, st.AppHash) {
			return nil, errors.New("operational genesis base mismatch")
		}
		return &operationalView{a7History: checked, projection: p, state: st, floor: floor}, nil
	}
	current, err := keys.set(p.Current, h)
	if err != nil || !operationalEqualSet(current, st.LastValidators) {
		return nil, errors.New("operational parent current set mismatch")
	}
	block := a.blocks.LoadBlock(h)
	meta := a.blocks.LoadBlockMeta(h)
	if block == nil || meta == nil || block.ValidateBasic() != nil || block.Height != h || block.ChainID != p.ChainID ||
		!block.Time.Equal(time.Unix(p.Seconds, int64(p.Nanos))) || !block.Time.Equal(st.LastBlockTime) ||
		block.Version != st.Version.Consensus || !bytes.Equal(block.ConsensusHash, st.ConsensusParams.Hash()) ||
		hex.EncodeToString(block.AppHash) != p.PreviousAppHashHex ||
		!bytes.Equal(block.ValidatorsHash, current.Hash()) || !bytes.Equal(block.NextValidatorsHash, next.Hash()) ||
		!bytes.Equal(block.Hash(), st.LastBlockID.Hash) || hex.EncodeToString(block.Hash()) != p.BlockHashHex ||
		!current.HasAddress(block.ProposerAddress) || int64(block.Size()) > st.ConsensusParams.Block.MaxBytes {
		return nil, errors.New("operational parent header refused")
	}
	parts, err := block.MakePartSet(types.BlockPartSizeBytes)
	if err != nil || parts == nil {
		return nil, errors.New("operational parent part-set unavailable")
	}
	id := types.BlockID{Hash: block.Hash(), PartSetHeader: parts.Header()}
	if !id.Equals(st.LastBlockID) || !id.Equals(meta.BlockID) {
		return nil, errors.New("operational parent full BlockID mismatch")
	}
	commit := a.blocks.LoadSeenCommit(h)
	if commit == nil {
		commit = a.blocks.LoadBlockCommit(h)
	}
	if err = operationalVerifyCommit(block, current, id, commit); err != nil {
		return nil, err
	}
	response, err := a.state.LoadFinalizeBlockResponse(h)
	if err != nil || response == nil || !bytes.Equal(response.AppHash, st.AppHash) ||
		!bytes.Equal(sm.TxResultsHash(response.TxResults), st.LastResultsHash) {
		return nil, errors.New("operational retained ABCI result mismatch")
	}
	if h > 1 {
		previous, err := keys.set(p.Previous, h-1)
		previousMeta := a.blocks.LoadBlockMeta(h - 1)
		previousResult, resultErr := a.state.LoadFinalizeBlockResponse(h - 1)
		if err != nil || previousMeta == nil || !previousMeta.BlockID.Equals(block.LastBlockID) ||
			previousMeta.Header.ChainID != p.ChainID || previousMeta.Header.Height != h-1 ||
			!block.Time.After(previousMeta.Header.Time) ||
			!bytes.Equal(previousMeta.Header.Hash(), block.LastBlockID.Hash) ||
			!bytes.Equal(previousMeta.Header.ValidatorsHash, previous.Hash()) ||
			!bytes.Equal(previousMeta.Header.NextValidatorsHash, current.Hash()) ||
			block.LastCommit == nil || block.LastCommit.ValidateBasic() != nil ||
			previous.VerifyCommit(p.ChainID, block.LastBlockID, h-1, block.LastCommit) != nil ||
			resultErr != nil || previousResult == nil || !bytes.Equal(previousResult.AppHash, block.AppHash) ||
			!bytes.Equal(sm.TxResultsHash(previousResult.TxResults), block.LastResultsHash) {
			return nil, errors.New("operational parent previous linkage mismatch")
		}
	} else if len(p.Previous) != 0 || !block.LastBlockID.IsZero() || !bytes.Equal(block.AppHash, a.genesis.AppHash) ||
		!block.Time.Equal(a.genesis.GenesisTime) || block.LastCommit == nil || len(block.LastCommit.Signatures) != 0 {
		return nil, errors.New("operational initial native link mismatch")
	}
	floor.BlockHashHex = p.BlockHashHex
	floor.PartSetTotal = id.PartSetHeader.Total
	floor.PartSetHashHex = hex.EncodeToString(id.PartSetHeader.Hash)
	return &operationalView{a7History: checked, projection: p, state: st, floor: floor}, nil
}

func operationalVerifyCommit(block *types.Block, validators *types.ValidatorSet, id types.BlockID, commit *types.Commit) error {
	if commit == nil {
		return errors.New("operational parent commit unavailable")
	}
	signed := types.SignedHeader{Header: &block.Header, Commit: commit}
	if signed.ValidateBasic(block.ChainID) != nil || validators.VerifyCommit(block.ChainID, id, block.Height, commit) != nil {
		return errors.New("operational parent commit invalid")
	}
	return nil
}

func operationalEqualSet(want, got *types.ValidatorSet) bool {
	if want == nil || got == nil || len(want.Validators) != len(got.Validators) || got.ValidateBasic() != nil {
		return false
	}
	for i, v := range want.Validators {
		candidate := got.Validators[i]
		if candidate == nil || candidate.PubKey == nil || candidate.PubKey.Type() != "ed25519" ||
			!bytes.Equal(v.PubKey.Bytes(), candidate.PubKey.Bytes()) ||
			!bytes.Equal(v.Address, candidate.Address) || v.VotingPower != candidate.VotingPower {
			return false
		}
	}
	return true
}

// The checked current head must extend the earlier full BlockID. The
// in-process store and the pinned CEC writer supplied all applied states.
func (a *operationalAuthority) extends(old, next operationalFloor) bool {
	if old.Height > next.Height {
		return false
	}
	if old.Height == next.Height {
		return old == next
	}
	nextMeta := a.blocks.LoadBlockMeta(next.Height)
	if nextMeta == nil || !next.matchesID(nextMeta.BlockID) {
		return false
	}
	parent := nextMeta.Header.LastBlockID
	for h := next.Height - 1; h > old.Height; h-- {
		meta := a.blocks.LoadBlockMeta(h)
		if meta == nil || meta.Header.Height != h || meta.Header.ChainID != a.genesis.ChainID ||
			!meta.BlockID.Equals(parent) || !bytes.Equal(meta.Header.Hash(), parent.Hash) {
			return false
		}
		parent = meta.Header.LastBlockID
	}
	if !old.matchesID(parent) {
		return false
	}
	// The next header's prior AppHash authenticates the recorded post-state.
	meta := a.blocks.LoadBlockMeta(old.Height + 1)
	return meta != nil && hex.EncodeToString(meta.Header.AppHash) == old.AppHashHex &&
		hex.EncodeToString(meta.Header.ValidatorsHash) == old.NextValidatorsHashHex
}

type operationalAuthorityRecord struct {
	Floor              operationalFloor `json:"floor"`
	PreviousAppHashHex string           `json:"previous_app_hash_hex"`
	ParentSetHashHex   string           `json:"parent_set_hash_hex"`
	FutureSetHashHex   string           `json:"future_set_hash_hex"`
	RequestIdentity    string           `json:"rotation_id_hex"`
	KeyHex             string           `json:"key_hex"`
	ValidatorIndex     int32            `json:"validator_index"`
}

func (g *guard) acceptOperationalAuthority(r record) error {
	if g.bound == nil || !g.bound.Operational || g.pending != nil || g.terminalFence != nil {
		return errors.New("operational authority record outside bound signing state")
	}
	var v operationalAuthorityRecord
	if strictJSON(r.Data, &v) != nil || !v.Floor.valid() || (g.bound.A7AuthorizationSHA256 == "" && g.bound.A8AuthorizationSHA256 == "" && v.Floor.Height > operationalMaxHeight) || v.KeyHex != g.id.PublicKey ||
		!g.validVoteIndex(v.ValidatorIndex) || !lowerHex(v.FutureSetHashHex, 32) ||
		(v.Floor.Height != 0 && (!lowerHex(v.PreviousAppHashHex, 32) || !lowerHex(v.ParentSetHashHex, 32))) ||
		(v.Floor.Height == 0 && (v.PreviousAppHashHex != "" || v.ParentSetHashHex != "" || v.RequestIdentity != "")) ||
		(v.RequestIdentity != "" && !lowerHex(v.RequestIdentity, 32)) ||
		(g.successor != nil && v.RequestIdentity != g.successor.RequestIdentity) ||
		(g.authority != nil && (v.Floor.Height <= g.authority.Floor.Height ||
			(g.authority.RequestIdentity != "" && v.RequestIdentity != g.authority.RequestIdentity))) {
		return errors.New("operational authority record shape or order")
	}
	if g.bound.A8AuthorizationSHA256 != "" && g.bound.ValidatorIndex == -1 &&
		(v.Floor.Height == 0 || g.genesisPopIntent == nil || g.genesisPopResult == nil ||
			v.RequestIdentity != a8PossessionIdentity(g.genesisPopIntent, g.genesisPopResult)) {
		return errors.New("A8 authority record differs from retained possession")
	}
	_, last, _, _, err := stateFields(g.expectedState)
	if err != nil || last > v.Floor.Height {
		return errors.New("operational authority regresses private signing state")
	}
	g.authority, g.authoritySequence = &v, r.Sequence
	return nil
}

// The current authenticated signing set controls every fresh request. A
// previous-signature retry is decided separately using exact retained bytes.
func operationalSigningIndex(validators *types.ValidatorSet, key string) (int32, bool) {
	public, err := hex.DecodeString(key)
	if err != nil || len(public) != ed25519.PubKeySize || validators == nil {
		return -1, false
	}
	index, validator := validators.GetByAddress(ed25519.PubKey(public).Address())
	return index, validator != nil && bytes.Equal(validator.PubKey.Bytes(), public)
}

func operationalRequestRole(request interface{}, parent int64, index int32) bool {
	switch v := request.(type) {
	case *cmtproto.Vote:
		return v.Height == parent+1 && v.ValidatorIndex == index && len(v.Signature) == 0 && len(v.ExtensionSignature) == 0
	case *cmtproto.Proposal:
		// The pinned in-process Comet caller owns proposer/round selection.
		return v.Height == parent+1 && v.PolRound < v.Round && len(v.Signature) == 0
	}
	return false
}

type operationalRetry struct {
	kind, request, response string
	floor                   operationalFloor
	firstHeight             int64
}

// Only a verified native COMMIT (replayed or just synced) can populate this.
// The first height is derived from existing records, never stored separately.
func (g *guard) rememberOperationalCommit(in intent, response string) {
	firstHeight := g.authority.Floor.Height + 1
	if g.operationalRetry != nil {
		firstHeight = g.operationalRetry.firstHeight
	}
	g.operationalRetry = &operationalRetry{kind: in.Kind, request: in.Request, response: response,
		floor: g.authority.Floor, firstHeight: firstHeight}
}

func (g *guard) operationalRequest(kind, encoded string, request interface{}) ([]byte, error) {
	v, err := g.readOperationalView()
	if err != nil {
		return nil, err
	}
	if a7 := g.operational.a7; a7 != nil {
		if err := a7.check(time.Now(), v.floor.Height+1); err != nil {
			return nil, err
		}
	}
	index, eligible := operationalSigningIndex(v.state.Validators, g.id.PublicKey)
	if !eligible || !operationalRequestRole(request, v.floor.Height, index) {
		r := g.operationalRetry
		// Only the latest committed response is retained. The exact previous
		// request, including timestamp, must extend to this joined chain view.
		if r == nil || r.kind != kind || r.request != encoded || r.floor.Height >= v.floor.Height ||
			!g.operational.extends(r.floor, v.floor) {
			return nil, errors.New("operational signing height/role refused")
		}
		return hex.DecodeString(r.response)
	}
	if g.bound.ValidatorIndex == -1 && g.successor == nil && g.operationalRetry == nil {
		a := g.operational
		if a.a7 != nil && a.a7.Member != nil {
			fact, err := a.a7.Member.checkedPossession(v, a8PossessionIdentity(g.genesisPopIntent, g.genesisPopResult))
			if err != nil {
				return nil, err
			}
			if err := g.checkA8FirstFloor(v, fact); err != nil {
				return nil, err
			}
		} else {
			h := v.floor.Height + 1
			_, previous := v.state.LastValidators.GetByAddress(g.publicAddress())
			if previous != nil || a.blocks.Height() != h-1 || a.blocks.LoadSeenCommit(h) != nil || a.blocks.LoadBlockCommit(h) != nil {
				return nil, errors.New("B03 first signing requires joined E-1 floor and intact unused custody")
			}
		}
	}
	if g.successor != nil && g.operationalRetry == nil {
		h := v.floor.Height + 1
		r := v.projection.Rotation
		if r == nil || r.EmittedHeight == nil || h != *r.EmittedHeight+2 ||
			g.operational.blocks.Height() != h-1 || g.operational.blocks.LoadSeenCommit(h) != nil ||
			g.operational.blocks.LoadBlockCommit(h) != nil {
			return nil, errors.New("first successor signing requires its verified pre-E floor")
		}
	}
	record := operationalAuthorityRecord{Floor: v.floor, KeyHex: g.id.PublicKey, ValidatorIndex: index,
		PreviousAppHashHex: v.projection.PreviousAppHashHex, FutureSetHashHex: hex.EncodeToString(v.state.NextValidators.Hash())}
	if v.floor.Height != 0 {
		record.ParentSetHashHex = hex.EncodeToString(v.state.LastValidators.Hash())
	}
	if g.genesisPopIntent != nil && g.genesisPopResult != nil && g.genesisPopIntent.Schema == continuityLivePopSchema {
		body, _ := hex.DecodeString(g.genesisPopIntent.ContinuityHex)
		pop, _ := hex.DecodeString(g.genesisPopResult.Signature)
		record.RequestIdentity = hex.EncodeToString(continuityDigest("CEC/DPoS/live-control-request/v1", append(body, pop...)))
	} else if r := v.projection.Rotation; r != nil {
		record.RequestIdentity = r.IDHex
	}

	if g.authority != nil && *g.authority == record {
		return nil, nil
	}
	// The durable authority fact precedes any native PREPARE under it.
	sequence, err := g.journal.append("OPERATIONAL_AUTHORITY", record, "operational_authority")
	if err != nil {
		g.halted = true
		return nil, err
	}
	g.authority, g.authoritySequence = &record, sequence
	return nil, nil
}
