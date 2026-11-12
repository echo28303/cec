package main

// B01 reuses the committed operational join and retained signing journal. Only
// this exact new capability admits the additional original-operator receipts.
import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
)

// Only this authenticated, public classification may cross the provider's
// diagnostic boundary. Other provider errors can contain private details.
var errLifecycleExcluded = errors.New("B01_INELIGIBLE_IDENTITY: authenticated effective lifecycle exclusion")
var errContinuityExcluded = errors.New("B03_INELIGIBLE_IDENTITY: authenticated effective native exclusion")

func nativeProviderFailure(err error) error {
	if errors.Is(err, errContinuityExcluded) {
		return errContinuityExcluded
	}
	if errors.Is(err, errLifecycleExcluded) {
		return errLifecycleExcluded
	}
	return errors.New("guarded native provider failed")
}

func (r *operationalRotation) UnmarshalJSON(raw []byte) error {
	fields, ok := syncExactObject(raw, []string{"request_hex", "id_hex", "accepted_height", "accepted_operation", "emitted_height", "effective_height"})
	if !ok {
		return errors.New("operational receipt fields incomplete")
	}
	// Zero is a valid canonical operation position, while null is not zero.
	for _, field := range []string{"request_hex", "id_hex", "accepted_height", "accepted_operation"} {
		if bytes.Equal(bytes.TrimSpace(fields[field]), []byte("null")) {
			return errors.New("operational receipt required field null")
		}
	}
	type receipt operationalRotation
	return strictJSON(raw, (*receipt)(r))
}

func (p operationalProjection) lifecycleKeys(keys operationalKeys) (operationalKeys, error) {
	if p.Schema != lifecycleProjectionSchema {
		if p.Retirement != nil || p.EmergencyRemoval != nil || p.RemovalAfterRotation != nil {
			return keys, errors.New("lifecycle receipts outside B01")
		}
		return keys, nil
	}
	if (p.Retirement != nil && (p.Rotation != nil || p.EmergencyRemoval != nil || p.RemovalAfterRotation != nil)) ||
		(p.EmergencyRemoval != nil && (p.Rotation != nil || p.RemovalAfterRotation != nil)) ||
		(p.RemovalAfterRotation != nil && p.Rotation == nil) {
		return keys, errors.New("unsupported B01 control combination")
	}
	r := p.Retirement
	tag, operatorDomain, identityDomain, action, sequence := "CECRET01", "CEC/DPoS/operator-retirement/v1", "CEC/DPoS/retirement-request/v1", byte(1), uint64(1)
	routine := true
	if p.EmergencyRemoval != nil {
		r, tag, operatorDomain, identityDomain, action, routine = p.EmergencyRemoval, "CECERM01", "CEC/DPoS/operator-emergency-removal/v1", "CEC/DPoS/emergency-removal-request/v1", 3, false
	}
	if p.RemovalAfterRotation != nil {
		r, tag, operatorDomain, identityDomain, action, sequence, routine = p.RemovalAfterRotation, "CECRRM01", "CEC/DPoS/operator-rotation-removal/v1", "CEC/DPoS/rotation-removal-request/v1", 3, 2, false
	}
	if p.Rotation != nil {
		rr := p.Rotation
		// Routine promises use the first applicable snapshot. An earlier removal
		// may prevent emission, but it cannot erase a promise already emitted.
		h := ((rr.AcceptedHeight-1)/5 + 1) * 5
		if rr.EmittedHeight != nil && *rr.EmittedHeight != h {
			return keys, errors.New("B01 rotation snapshot chronology")
		}
		if rr.EmittedHeight != nil && ((p.Height >= h+2) != (rr.EffectiveHeight != nil)) {
			return keys, errors.New("B01 rotation effectiveness missing")
		}
	}
	if r == nil {
		return keys, nil
	}
	const bodyLen = 8 + 8*32 + 1 + 8
	if !lowerHex(r.RequestHex, bodyLen+64) || !lowerHex(r.IDHex, 32) || r.AcceptedHeight < 1 || r.AcceptedHeight > p.Height {
		return keys, errors.New("B01 lifecycle receipt shape")
	}
	raw, _ := hex.DecodeString(r.RequestHex)
	if string(raw[:8]) != tag || raw[bodyLen-9] != action || binary.LittleEndian.Uint64(raw[bodyLen-8:bodyLen]) != sequence ||
		hex.EncodeToString(namGenesisDigest(identityDomain, raw)) != r.IDHex {
		return keys, errors.New("B01 lifecycle receipt encoding")
	}
	for i := 0; i < 8; i++ {
		if bytes.Equal(raw[8+i*32:8+(i+1)*32], make([]byte, 32)) {
			return keys, errors.New("B01 lifecycle zero field")
		}
	}
	for i, want := range []string{p.NetworkHex, p.GenesisHex, p.ConfigHex, p.ProofHex, p.StateBindingHex} {
		if hex.EncodeToString(raw[8+i*32:8+(i+1)*32]) != want {
			return keys, errors.New("B01 lifecycle receipt context")
		}
	}
	pool, consensus := hex.EncodeToString(raw[168:200]), hex.EncodeToString(raw[200:232])
	var member *operationalMember
	for i := range p.Roster {
		if p.Roster[i].PoolHex == pool {
			member = &p.Roster[i]
		}
	}
	if member == nil {
		return keys, errors.New("B01 lifecycle original pool missing")
	}
	operator, _ := hex.DecodeString(member.OperatorHex)
	if !verifyRotationSignature(operator, namGenesisDigest(operatorDomain, raw[:bodyLen]), raw[bodyLen:]) {
		return keys, errors.New("B01 lifecycle operator signature")
	}
	expected := member.ConsensusHex
	if p.RemovalAfterRotation != nil {
		predecessor := p.Rotation
		rotationRaw, _ := hex.DecodeString(predecessor.RequestHex)
		if hex.EncodeToString(rotationRaw[168:200]) != pool || predecessor.AcceptedHeight > r.AcceptedHeight ||
			(predecessor.AcceptedHeight == r.AcceptedHeight && predecessor.AcceptedOperation >= r.AcceptedOperation) {
			return keys, errors.New("B01 removal predecessor position")
		}
		if keys.effective != 0 && r.AcceptedHeight >= keys.effective {
			expected = keys.next
		}
	}
	if consensus != expected {
		return keys, errors.New("B01 removal current key at acceptance")
	}
	h := r.AcceptedHeight
	if routine {
		h = ((h-1)/5 + 1) * 5
	}
	if r.EmittedHeight != nil && *r.EmittedHeight != h {
		return keys, errors.New("B01 lifecycle emission chronology")
	}
	if (p.Height >= h) != (r.EmittedHeight != nil) || (p.Height >= h+2) != (r.EffectiveHeight != nil) ||
		(r.EffectiveHeight != nil && *r.EffectiveHeight != h+2) {
		return keys, errors.New("B01 lifecycle effectiveness chronology")
	}
	if r.EmittedHeight != nil {
		keys.removedOld, keys.removalEffective = member.ConsensusHex, h+2
		if p.RemovalAfterRotation != nil {
			keys.removedNext = keys.next
		}
	}
	return keys, nil
}

// The caller has already replayed the entire private journal and independently
// joined the committed writer projection, native state and signed parent. A
// scheduled future omission alone does not qualify as actual exclusion.
func (g *guard) refuseExcludedLifecycleStartup(view *operationalView) error {
	p := view.projection
	if p.Schema == continuityProjectionSchema {
		keys, err := p.keys()
		if err != nil {
			return err
		}
		if keys.continuity == nil {
			return errors.New("B03 authority history unavailable")
		}
		currentPresent, nextPresent := false, false
		if view.state.LastValidators != nil {
			_, current := view.state.LastValidators.GetByAddress(g.publicAddress())
			currentPresent = current != nil
		}
		if view.state.Validators != nil {
			_, next := view.state.Validators.GetByAddress(g.publicAddress())
			nextPresent = next != nil
		}
		if p.Height > 0 && !currentPresent && !nextPresent && !keys.continuity.eligible(g.id.PublicKey, p.Height+1) {
			return errContinuityExcluded
		}
		return nil
	}
	if p.Schema != lifecycleProjectionSchema {
		return nil
	}
	keys, err := p.keys()
	if err != nil {
		return err
	}
	if keys.removalEffective == 0 || p.Height < keys.removalEffective ||
		(g.id.PublicKey != keys.removedOld && g.id.PublicKey != keys.removedNext) {
		return nil
	}
	if _, current := view.state.LastValidators.GetByAddress(g.publicAddress()); current != nil {
		return errors.New("B01 exclusion disagrees with authenticated current native authority")
	}
	if _, next := view.state.Validators.GetByAddress(g.publicAddress()); next != nil {
		return errors.New("B01 exclusion disagrees with authenticated next native authority")
	}
	return errLifecycleExcluded
}
