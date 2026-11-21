package main

// The B03 projection is issued only by the durable application writer. This
// independent fold authenticates administration and possession again; it does
// not verify monetary proofs or replace the native/application head join.
import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"

	"github.com/cometbft/cometbft/types"
)

type continuityEvent struct {
	height          int64
	key             string
	paused, retired bool
}
type continuityPool struct {
	operator, key string
	originKey     string
	origin        []byte
	sequence      uint64
	retired       bool
	events        []continuityEvent
}
type continuityKeyHistory struct{ pools map[string]*continuityPool }

func (h *continuityKeyHistory) eligible(key string, height int64) bool {
	for _, p := range h.pools {
		index := sort.Search(len(p.events), func(i int) bool { return p.events[i].height > height })
		if index != 0 {
			selected := p.events[index-1]
			if selected.key == key && !selected.paused && !selected.retired {
				return true
			}
		}
	}
	return false
}
func continuityDigest(domain string, parts ...[]byte) []byte {
	h := sha256.New()
	_ = binary.Write(h, binary.LittleEndian, uint64(len(domain)))
	h.Write([]byte(domain))
	for _, p := range parts {
		_ = binary.Write(h, binary.LittleEndian, uint64(len(p)))
		h.Write(p)
	}
	return h.Sum(nil)
}

// Candidate's signed body and raw proof are retained exactly. No interpretation
// of a financial owner field as a signing key occurs here.
func continuityCandidate(raw []byte) (statement, message, signature []byte, err error) {
	fail := func() ([]byte, []byte, []byte, error) {
		return nil, nil, nil, errors.New("B03 canonical administration candidate")
	}
	if len(raw) > 67000 || len(raw) < 4+1+128+32+2+8+4+4+64 || string(raw[:4]) != "NAM2" || raw[4] != 10 {
		return fail()
	}
	offset := 5 + 128 + 32
	n := int(raw[offset])
	offset++
	if n > 3 || len(raw) < offset+n*32+1 {
		return fail()
	}
	offset += n * 32
	n = int(raw[offset])
	offset++
	if n > 7 || len(raw) < offset+n*32+8+4 {
		return fail()
	}
	offset += n*32 + 8
	length := int(binary.LittleEndian.Uint32(raw[offset:]))
	offset += 4
	if length < 273 || length > 4096 || len(raw) < offset+length+4+64 {
		return fail()
	}
	statement = raw[offset : offset+length]
	offset += length
	body := raw[:offset]
	proofLen := int(binary.LittleEndian.Uint32(raw[offset:]))
	offset += 4
	if proofLen > 65536 || len(raw) != offset+proofLen+64 {
		return fail()
	}
	if !bytes.Equal(statement[168:200], continuityDigest("NAM/context", raw[5:133])) {
		return fail()
	}
	return statement, continuityDigest("NAM/authorization", body, raw[offset:offset+proofLen]), raw[offset+proofLen:], nil
}

var errContinuityHistory = errors.New("authenticated authority history refused")

type a8ControlPossession struct {
	identity  string
	pool      string
	action    byte
	preceding string
	effective int64
}

type continuityFold struct {
	keys              operationalKeys
	used, roles       map[string]bool
	mapping           []continuityFinancial
	enrolled          map[string]bool
	previousHeight    int64
	previousOperation uint32
	a8Possessions     map[string]a8ControlPossession
	synthetic         *syntheticMembership
	syntheticPool     string
}

func newContinuityFold(p operationalProjection, selection *syntheticMembership) (*continuityFold, error) {
	if syntheticProjection(p.Schema) != (selection != nil) {
		return nil, errContinuityHistory
	}
	k := operationalKeys{original: map[string]bool{}, continuity: &continuityKeyHistory{pools: map[string]*continuityPool{}}}
	used, roles, enrolled := map[string]bool{}, map[string]bool{}, map[string]bool{}
	var mapping []continuityFinancial
	for _, m := range p.Roster {
		if !nonzeroRotationID(m.PoolHex) || !nonzeroRotationID(m.OperatorHex) || !nonzeroRotationID(m.ConsensusHex) || !nonzeroRotationID(m.FinancialHex) || m.OperatorHex == m.FinancialHex || m.OperatorHex == m.ConsensusHex || m.FinancialHex == m.ConsensusHex || used[m.ConsensusHex] || roles[m.OperatorHex] || roles[m.FinancialHex] {
			return nil, errContinuityHistory
		}
		pool := m.PoolHex
		k.continuity.pools[pool] = &continuityPool{operator: m.OperatorHex, key: m.ConsensusHex, originKey: m.ConsensusHex, events: []continuityEvent{{height: 1, key: m.ConsensusHex}}}
		mapping = append(mapping, continuityFinancial{m.PoolHex, m.FinancialHex})
		enrolled[m.PoolHex] = true
		used[m.ConsensusHex] = true
		roles[m.OperatorHex] = true
		roles[m.FinancialHex] = true
	}
	for key := range roles {
		if used[key] {
			return nil, errContinuityHistory
		}
	}
	fold := &continuityFold{keys: k, used: used, roles: roles, mapping: mapping, enrolled: enrolled}
	if membershipProjection(p.Schema) {
		fold.a8Possessions = map[string]a8ControlPossession{}
	}
	if selection != nil {
		fold.synthetic, fold.syntheticPool = selection, selection.pool(p.NetworkHex)
	}
	return fold, nil
}

func (f *continuityFold) apply(p operationalProjection, c continuityControl, raw []byte, live bool) error {
	if c.AcceptedHeight < 1 || c.AcceptedHeight > p.Height || c.AcceptedHeight > (1<<63)-8 ||
		c.AcceptedHeight < f.previousHeight || (c.AcceptedHeight == f.previousHeight && c.AcceptedOperation <= f.previousOperation) {
		return errContinuityHistory
	}
	decode, verify := continuityCandidate, verifyRotationSignature
	if live {
		decode, verify = decodeNAM3AdministrativeCandidate, verifyNAM3AdministrativeSignature
	}
	r, msg, sig, e := decode(raw)
	if e != nil {
		return errContinuityHistory
	}
	k, used, roles, mapping, enrolled := f.keys, f.used, f.roles, f.mapping, f.enrolled
	if string(r[:8]) != "CECLIVE2" && string(r[:8]) != "CECLIVE3" {
		return errContinuityHistory
	}
	for i, want := range []string{p.NetworkHex, p.GenesisHex, p.ConfigHex, p.ProofHex, p.StateBindingHex} {
		if hex.EncodeToString(r[8+i*32:40+i*32]) != want {
			return errContinuityHistory
		}
	}
	pool := hex.EncodeToString(r[200:232])
	sequence := binary.LittleEndian.Uint64(r[264:272])
	action := r[272]
	row := k.continuity.pools[pool]
	if action == 1 {
		if row != nil || sequence != 1 || string(r[:8]) != "CECLIVE2" || len(r) < 273+190+64 {
			return errContinuityHistory
		}
		reg := r[273 : len(r)-64]
		metadata := int(binary.LittleEndian.Uint32(reg[184:188]))
		if metadata > 256 || len(reg) != 190+metadata || !bytes.Equal(reg[:32], r[200:232]) || !bytes.Equal(reg[len(reg)-2:], []byte{0, 0}) {
			return errContinuityHistory
		}
		op, key := hex.EncodeToString(reg[32:64]), hex.EncodeToString(reg[64:96])
		if f.synthetic != nil && (pool != f.syntheticPool || op != f.synthetic.Operator || key != f.synthetic.Entrant) {
			return errContinuityHistory
		}
		network, _ := hex.DecodeString(p.NetworkHex)
		if pool != hex.EncodeToString(continuityDigest("NAM/DPoS/stable-pool/v1", network, reg[32:64])) || used[key] || roles[key] || roles[op] || used[op] || op == key {
			return errContinuityHistory
		}
		if !verify(reg[64:96], continuityDigest("CEC/DPoS/live-registration-possession/NOT-A-VOTE/v1", r[:len(r)-64]), r[len(r)-64:]) {
			return errContinuityHistory
		}
		row = &continuityPool{operator: op, key: key, originKey: key, origin: append([]byte{}, reg...)}

	} else if row == nil || row.sequence == ^uint64(0) || sequence != row.sequence+1 {
		return errContinuityHistory
	}
	op, _ := hex.DecodeString(row.operator)
	if !verify(op, msg, sig) {
		return errContinuityHistory
	}
	expectedTag := "CECLIVE2"
	if action >= 7 {
		expectedTag = "CECLIVE3"
	}
	if string(r[:8]) != expectedTag {
		return errContinuityHistory
	}
	event := continuityEvent{height: ((c.AcceptedHeight+4)/5)*5 + 2, key: row.key}
	if len(row.events) > 0 {
		last := row.events[len(row.events)-1]
		event.paused = last.paused
		event.retired = last.retired
	}
	switch action {
	case 1:
		k.continuity.pools[pool] = row
		used[row.key] = true
		roles[row.operator] = true
	case 2:
		if len(r) < 277 || int(binary.LittleEndian.Uint32(r[273:])) != len(r)-277 {
			return errContinuityHistory
		}
	case 3:
		if len(r) != 273 {
			return errContinuityHistory
		}
		event.paused = true
	case 4:
		if len(r) != 273 {
			return errContinuityHistory
		}
		event.paused = false
	case 5:
		if len(r) != 281 || binary.LittleEndian.Uint64(r[273:]) == 0 {
			return errContinuityHistory
		}
	case 6:
		if len(r) != 281 {
			return errContinuityHistory
		}
	case 7:
		if len(r) != 369 {
			return errContinuityHistory
		}
		key := hex.EncodeToString(r[273:305])
		if f.synthetic != nil && (pool != f.syntheticPool || key != f.synthetic.Financial) {
			return errContinuityHistory
		}
		if used[key] || roles[key] || enrolled[pool] || row.retired || len(mapping) >= 32 {
			return errContinuityHistory
		}
		if !verify(r[273:305], continuityDigest("CEC/DPoS/financial-enrollment-possession/NOT-A-VOTE/v1", r[:305]), r[305:]) {
			return errContinuityHistory
		}
		roles[key] = true
		f.mapping = append(f.mapping, continuityFinancial{pool, key})
		enrolled[pool] = true
	case 8:
		if len(r) != 401 || row.retired || hex.EncodeToString(r[273:305]) != row.key {
			return errContinuityHistory
		}
		key := hex.EncodeToString(r[305:337])
		if f.synthetic != nil && (pool != f.syntheticPool || row.key != f.synthetic.Entrant || key != f.synthetic.Successor) {
			return errContinuityHistory
		}
		if used[key] || roles[key] {
			return errContinuityHistory
		}
		if !verify(r[305:337], continuityDigest("CEC/DPoS/continuity-consensus-possession/NOT-A-VOTE/v1", r[:337]), r[337:]) {
			return errContinuityHistory
		}
		used[key] = true
		row.key = key
		event.key = key
	case 9:
		if len(r) != 273 || row.retired {
			return errContinuityHistory
		}
		row.retired = true
		event.retired = true
	default:
		return errContinuityHistory
	}
	if f.a8Possessions != nil && (action == 1 || action == 8) {
		var preceding string
		if action == 8 {
			preceding = hex.EncodeToString(r[273:305])
		}
		f.a8Possessions[row.key] = a8ControlPossession{
			identity: hex.EncodeToString(continuityDigest("CEC/DPoS/live-control-request/v1", r)),
			pool:     pool, action: action, preceding: preceding, effective: event.height,
		}
	}
	row.sequence = sequence
	if action == 1 || action == 3 || action == 4 || action == 8 || action == 9 {
		row.events = append(row.events, event)
	}
	f.previousHeight, f.previousOperation = c.AcceptedHeight, c.AcceptedOperation
	return nil
}

func (f *continuityFold) matchProjection(p operationalProjection) error {
	k, mapping := f.keys, f.mapping
	if len(mapping) != len(p.FinancialMapping) {
		return errContinuityHistory
	}
	for i, want := range mapping {
		if p.FinancialMapping[i] != want {
			return errContinuityHistory
		}
	}
	if len(k.continuity.pools) != len(p.LiveCandidates) {
		return errContinuityHistory
	}
	seenCandidates := map[string]bool{}
	for _, m := range p.LiveCandidates {
		row := k.continuity.pools[m.PoolHex]
		r, e := hex.DecodeString(m.RegistrationHex)
		if e != nil || len(r) < 190 || row == nil || seenCandidates[m.PoolHex] || hex.EncodeToString(r) != m.RegistrationHex || hex.EncodeToString(r[:32]) != m.PoolHex || hex.EncodeToString(r[32:64]) != row.operator || hex.EncodeToString(r[64:96]) != row.originKey || (row.origin != nil && !bytes.Equal(row.origin, r)) {
			return errContinuityHistory
		}
		seenCandidates[m.PoolHex] = true
	}
	return nil
}

func (p operationalProjection) continuityKeys() (operationalKeys, error) {
	if (p.ProfileHex != continuityProfile && p.ProfileHex != b08Profile) || len(p.LiveControls) > 64 ||
		len(p.LiveCandidates) < 4 || len(p.LiveCandidates) > 128 || len(p.FinancialMapping) < 4 || len(p.FinancialMapping) > 32 {
		return operationalKeys{}, errContinuityHistory
	}
	fold, err := newContinuityFold(p, nil)
	if err != nil {
		return operationalKeys{}, err
	}
	for _, control := range p.LiveControls {
		raw, err := hex.DecodeString(control.CandidateHex)
		if err != nil || hex.EncodeToString(raw) != control.CandidateHex || fold.apply(p, control, raw, false) != nil {
			return operationalKeys{}, errContinuityHistory
		}
	}
	if len(fold.used) > 192 || fold.matchProjection(p) != nil {
		return operationalKeys{}, errContinuityHistory
	}
	return fold.keys, nil
}

const continuityLivePopSchema = "cec-dpos-b03-live-key-possession-v1"

// This is an explicit, one-use non-voting custody operation. Its exact intent
// and result use the existing durable private journal; no public history can
// reconstruct a missing result or permit another request with the same key.
func continuityPossessionMessage(r genesisPopRequest, public string) ([]byte, error) {
	fail := func() ([]byte, error) { return nil, errors.New("B03 live key possession refused") }
	raw, e := hex.DecodeString(r.ContinuityHex)
	if e != nil || hex.EncodeToString(raw) != r.ContinuityHex || len(raw) < 273 || len(raw) > 4096 || !nonzeroRotationID(public) || r.Registration.Consensus != public {
		return fail()
	}
	for i := 0; i < 8; i++ {
		if bytes.Equal(raw[8+i*32:40+i*32], make([]byte, 32)) {
			return fail()
		}
	}
	if binary.LittleEndian.Uint64(raw[264:272]) == 0 || hex.EncodeToString(raw[168:200]) != r.Context || hex.EncodeToString(raw[200:232]) != r.Registration.Pool {
		return fail()
	}
	op, e := hex.DecodeString(r.Registration.Operator)
	if e != nil || !nonzeroRotationID(r.Registration.Operator) || r.Registration.Operator == public {
		return fail()
	}
	if hex.EncodeToString(continuityDigest("NAM/DPoS/stable-pool/v1", raw[8:40], op)) != r.Registration.Pool {
		return fail()
	}
	var domain string
	switch raw[272] {
	case 1:
		if string(raw[:8]) != "CECLIVE2" || len(raw) < 463 || binary.LittleEndian.Uint64(raw[264:272]) != 1 {
			return fail()
		}
		reg := raw[273:]
		metadata := int(binary.LittleEndian.Uint32(reg[184:188]))
		if metadata > 256 || len(reg) != 190+metadata || !bytes.Equal(reg[:32], raw[200:232]) || hex.EncodeToString(reg[32:64]) != r.Registration.Operator || hex.EncodeToString(reg[64:96]) != public || !bytes.Equal(reg[len(reg)-2:], []byte{0, 0}) {
			return fail()
		}
		domain = "CEC/DPoS/live-registration-possession/NOT-A-VOTE/v1"
	case 8:
		if string(raw[:8]) != "CECLIVE3" || len(raw) != 337 || hex.EncodeToString(raw[305:337]) != public || bytes.Equal(raw[273:305], raw[305:337]) {
			return fail()
		}
		domain = "CEC/DPoS/continuity-consensus-possession/NOT-A-VOTE/v1"
	default:
		return fail()
	}
	return continuityDigest(domain, raw), nil
}

func retainedLivePossession(d *dposP3DescriptorData, b binding, id identity, pop *genesisPopRequest, result *genesisPopResult) (string, error) {
	refused := errors.New("A8 non-genesis retained custody possession refused")
	if !nonzeroRotationID(b.A8AuthorizationSHA256) || b.ValidatorIndex != -1 ||
		pop == nil || result == nil || pop.Schema != continuityLivePopSchema ||
		result.Schema != genesisPopResultSchema(pop.Schema) ||
		result.PublicKey != id.PublicKey || result.Context != pop.Context {
		return "", refused
	}
	message, err := genesisPopMessage(*pop, id.PublicKey)
	raw, _ := hex.DecodeString(pop.ContinuityHex)
	public, _ := hex.DecodeString(id.PublicKey)
	signature, _ := hex.DecodeString(result.Signature)
	request, _ := json.Marshal(pop)
	if err != nil || !lowerHex(result.Signature, 64) || result.RequestSHA256 != sha(request) ||
		hex.EncodeToString(raw[40:72]) != d.Genesis || hex.EncodeToString(raw[72:104]) != b.CECConfigHash ||
		hex.EncodeToString(raw[104:136]) != d.Profile || !verifyNAM3AdministrativeSignature(public, message, signature) {
		return "", refused
	}
	return a8PossessionIdentity(pop, result), nil
}

func a8PossessionIdentity(pop *genesisPopRequest, result *genesisPopResult) string {
	body, _ := hex.DecodeString(pop.ContinuityHex)
	signature, _ := hex.DecodeString(result.Signature)
	return hex.EncodeToString(continuityDigest("CEC/DPoS/live-control-request/v1", append(body, signature...)))
}

func continuityEnrolledSyncKeys(gen *types.GenesisDoc, d *dposP3DescriptorData, b binding, id identity, pop *genesisPopRequest, result *genesisPopResult) (map[string]bool, error) {
	fail := func() (map[string]bool, error) { return nil, errors.New("B03 non-genesis custody enrollment refused") }
	if d == nil || !continuityDescriptor(d.Schema) || pop == nil || result == nil || pop.Schema != continuityLivePopSchema || result.Schema != genesisPopResultSchema(pop.Schema) || result.PublicKey != id.PublicKey || result.Context != pop.Context {
		return fail()
	}
	message, e := genesisPopMessage(*pop, id.PublicKey)
	signature, de := hex.DecodeString(result.Signature)
	public, pe := hex.DecodeString(id.PublicKey)
	request, _ := json.Marshal(pop)
	if e != nil || de != nil || pe != nil || result.RequestSHA256 != sha(request) || !verifyRotationSignature(public, message, signature) {
		return fail()
	}
	p, e := readOperationalProjection(id.Home)
	if e != nil || p.matchContext(gen, d, b) != nil {
		return fail()
	}
	history, e := p.keys()
	if e != nil || history.continuity == nil {
		return fail()
	}
	control, _ := hex.DecodeString(pop.ContinuityHex)
	found := false
	for _, c := range p.LiveControls {
		raw, _ := hex.DecodeString(c.CandidateHex)
		r, _, _, e := continuityCandidate(raw)
		if e == nil && len(r) == len(control)+64 && bytes.Equal(r[:len(control)], control) && bytes.Equal(r[len(control):], signature) {
			found = true
		}
	}
	if !found {
		return fail()
	}
	keys := map[string]bool{}
	for _, row := range history.continuity.pools {
		for _, event := range row.events {
			key, _ := hex.DecodeString(event.key)
			keys[string(key)] = true
		}
	}
	if !keys[string(public)] {
		return fail()
	}
	return keys, nil
}
