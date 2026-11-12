package main

import (
	"bytes"
	stded25519 "crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"

	cmted25519 "github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/types"
)

func lifecycleProjectionFixture() (operationalProjection, []stded25519.PrivateKey) {
	p := operationalProjection{Schema: lifecycleProjectionSchema, ProfileHex: lifecycleProfile, Height: 3,
		NetworkHex: strings.Repeat("01", 32), GenesisHex: strings.Repeat("02", 32), ConfigHex: strings.Repeat("03", 32), ProofHex: strings.Repeat("04", 32), StateBindingHex: strings.Repeat("05", 32)}
	admins := []stded25519.PrivateKey{}
	for i := 0; i < 4; i++ {
		admin := stded25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(40 + i)}, 32))
		consensus := stded25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(60 + i)}, 32))
		admins = append(admins, admin)
		p.Roster = append(p.Roster, operationalMember{PoolHex: strings.Repeat(string("abcdef"[i]), 64), OperatorHex: hex.EncodeToString(admin.Public().(stded25519.PublicKey)), ConsensusHex: hex.EncodeToString(consensus.Public().(stded25519.PublicKey)), FinancialHex: strings.Repeat(string("1234"[i]), 64)})
	}
	return p, admins
}

func lifecycleSignedReceipt(p operationalProjection, admin stded25519.PrivateKey, tag string, height int64) *operationalRotation {
	body := []byte(tag)
	for _, field := range []string{p.NetworkHex, p.GenesisHex, p.ConfigHex, p.ProofHex, p.StateBindingHex, p.Roster[0].PoolHex, p.Roster[0].ConsensusHex, strings.Repeat("09", 32)} {
		b, _ := hex.DecodeString(field)
		body = append(body, b...)
	}
	action, sequence, domain, idDomain := byte(1), uint64(1), "CEC/DPoS/operator-retirement/v1", "CEC/DPoS/retirement-request/v1"
	if tag == "CECERM01" {
		action, domain, idDomain = 3, "CEC/DPoS/operator-emergency-removal/v1", "CEC/DPoS/emergency-removal-request/v1"
	}
	if tag == "CECRRM01" {
		action, sequence, domain, idDomain = 3, 2, "CEC/DPoS/operator-rotation-removal/v1", "CEC/DPoS/rotation-removal-request/v1"
	}
	body = append(body, action)
	var seq [8]byte
	binary.LittleEndian.PutUint64(seq[:], sequence)
	body = append(body, seq[:]...)
	raw := append(body, stded25519.Sign(admin, namGenesisDigest(domain, body))...)
	return &operationalRotation{RequestHex: hex.EncodeToString(raw), IDHex: hex.EncodeToString(namGenesisDigest(idDomain, raw)), AcceptedHeight: height}
}

func lifecycleRows(p operationalProjection, exclude string) []operationalPower {
	rows := []operationalPower{}
	for _, m := range p.Roster {
		if m.ConsensusHex != exclude {
			rows = append(rows, operationalPower{m.ConsensusHex, 1})
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].KeyHex < rows[j].KeyHex })
	return rows
}

func TestB01LifecycleSignedReceiptsAndHistoricalAuthority(t *testing.T) {
	for _, tag := range []string{"CECRET01", "CECERM01"} {
		t.Run(tag, func(t *testing.T) {
			p, admins := lifecycleProjectionFixture()
			r := lifecycleSignedReceipt(p, admins[0], tag, 3)
			h, e := int64(3), int64(5)
			if tag == "CECRET01" {
				h, e = 5, 7
				p.Retirement = r
			} else {
				p.EmergencyRemoval = r
			}
			p.Height = e
			r.EmittedHeight = &h
			r.EffectiveHeight = &e
			keys, err := p.keys()
			if err != nil {
				t.Fatal(err)
			}
			old, after := lifecycleRows(p, ""), lifecycleRows(p, p.Roster[0].ConsensusHex)
			if _, err = keys.set(old, e-1); err != nil {
				t.Fatal("historical LastCommit authority refused", err)
			}
			if _, err = keys.set(old, e); err == nil {
				t.Fatal("excluded identity retained at E")
			}
			if _, err = keys.set(after, e); err != nil {
				t.Fatal(err)
			}
			g := &guard{id: identity{PublicKey: p.Roster[0].ConsensusHex}}
			view := operationalView{projection: p}
			vals := []*types.Validator{}
			for _, row := range after {
				key, _ := hex.DecodeString(row.KeyHex)
				vals = append(vals, types.NewValidator(cmted25519.PubKey(key), 1))
			}
			view.state.LastValidators = types.NewValidatorSet(vals)
			view.state.Validators = types.NewValidatorSet(vals)
			if err = nativeProviderFailure(g.refuseExcludedLifecycleStartup(&view)); !errors.Is(err, errLifecycleExcluded) {
				t.Fatal("explicit post-join refusal missing", err)
			}
			view.projection.Height = e - 1
			r.EffectiveHeight = nil
			if err = g.refuseExcludedLifecycleStartup(&view); err != nil {
				t.Fatal("future exclusion treated as already effective", err)
			}
			p.Height = e
			r.EffectiveHeight = &e
			bad := *r
			raw, _ := hex.DecodeString(bad.RequestHex)
			raw[len(raw)-1] ^= 1
			bad.RequestHex = hex.EncodeToString(raw)
			bad.IDHex = hex.EncodeToString(namGenesisDigest(map[bool]string{true: "CEC/DPoS/retirement-request/v1", false: "CEC/DPoS/emergency-removal-request/v1"}[tag == "CECRET01"], raw))
			if tag == "CECRET01" {
				p.Retirement = &bad
			} else {
				p.EmergencyRemoval = &bad
			}
			if _, err = p.keys(); err == nil {
				t.Fatal("forged operator signature accepted")
			}
		})
	}
}

func TestB01ProviderFailureKeepsOnlyAuthenticatedClassification(t *testing.T) {
	if nativeProviderFailure(fmt.Errorf("private detail: %w", errLifecycleExcluded)) != errLifecycleExcluded {
		t.Fatal("authenticated exclusion classification lost")
	}
	for _, err := range []error{errors.New("private provider detail"), errors.New(errLifecycleExcluded.Error())} {
		if got := nativeProviderFailure(err); got.Error() != "guarded native provider failed" || errors.Is(got, errLifecycleExcluded) {
			t.Fatal("untyped provider error escaped or impersonated exclusion")
		}
	}
}

func TestB01LifecycleReceiptExactFields(t *testing.T) {
	p, admins := lifecycleProjectionFixture()
	r := lifecycleSignedReceipt(p, admins[0], "CECERM01", 3)
	h := int64(3)
	r.EmittedHeight = &h
	raw, _ := json.Marshal(r)
	var decoded operationalRotation
	if err := strictJSON(raw, &decoded); err != nil || decoded.AcceptedOperation != 0 {
		t.Fatal("valid operation zero refused", err)
	}
	for _, bad := range []string{
		strings.Replace(string(raw), `"accepted_operation":0,`, "", 1),
		strings.Replace(string(raw), `"accepted_operation":0`, `"accepted_operation":null`, 1),
		strings.Replace(string(raw), `"effective_height":null`, `"unknown":null`, 1),
		strings.Replace(string(raw), `"accepted_operation":0`, `"accepted_operation":0,"accepted_operation":1`, 1),
	} {
		if strictJSON([]byte(bad), &decoded) == nil {
			t.Fatal("incomplete/null/duplicate receipt accepted", bad)
		}
	}
	p.EmergencyRemoval = r
	p.Retirement = r
	if _, err := p.keys(); err == nil {
		t.Fatal("mixed lifecycle families accepted")
	}
	p.Retirement = nil
	p.Schema = operationalProjectionSchema
	if _, err := p.keys(); err == nil {
		t.Fatal("old operational capability admitted B01 removal")
	}
}

func lifecycleSignedRotation(p operationalProjection, admin stded25519.PrivateKey) (*operationalRotation, string) {
	successor := stded25519.NewKeyFromSeed(bytes.Repeat([]byte{90}, 32))
	next := hex.EncodeToString(successor.Public().(stded25519.PublicKey))
	body := []byte("CECROT01")
	for _, field := range []string{p.NetworkHex, p.GenesisHex, p.ConfigHex, p.ProofHex, p.StateBindingHex, p.Roster[0].PoolHex, p.Roster[0].ConsensusHex, next, strings.Repeat("08", 32)} {
		b, _ := hex.DecodeString(field)
		body = append(body, b...)
	}
	body = append(body, 2)
	var seq [8]byte
	binary.LittleEndian.PutUint64(seq[:], 1)
	body = append(body, seq[:]...)
	raw := append(bytes.Clone(body), stded25519.Sign(admin, namGenesisDigest("CEC/DPoS/operator-rotation/v1", body))...)
	raw = append(raw, stded25519.Sign(successor, namGenesisDigest("CEC/DPoS/rotation-new-key-possession/v1", body))...)
	return &operationalRotation{RequestHex: hex.EncodeToString(raw), IDHex: hex.EncodeToString(namGenesisDigest("CEC/DPoS/rotation-request/v1", raw)), AcceptedHeight: 2}, next
}

func TestB01LifecycleComposedPromisesAndCurrentKey(t *testing.T) {
	p, admins := lifecycleProjectionFixture()
	rotation, next := lifecycleSignedRotation(p, admins[0])
	p.Rotation = rotation
	h, e := int64(5), int64(7)
	rotation.EmittedHeight = &h
	rotation.EffectiveHeight = &e
	r := lifecycleSignedReceipt(p, admins[0], "CECRRM01", 6)
	removalH, removalE := int64(6), int64(8)
	r.EmittedHeight = &removalH
	r.EffectiveHeight = &removalE
	p.Height = 8
	p.RemovalAfterRotation = r
	keys, err := p.keys()
	if err != nil {
		t.Fatal(err)
	}
	before := lifecycleRows(p, "")
	atSeven := lifecycleRows(p, p.Roster[0].ConsensusHex)
	atSeven = append(atSeven, operationalPower{next, 1})
	sort.Slice(atSeven, func(i, j int) bool { return atSeven[i].KeyHex < atSeven[j].KeyHex })
	if _, err = keys.set(before, 6); err != nil {
		t.Fatal(err)
	}
	if _, err = keys.set(atSeven, 7); err != nil {
		t.Fatal("H5/E7 promise erased by R6/E8 removal", err)
	}
	if _, err = keys.set(atSeven, 8); err == nil {
		t.Fatal("successor retained at removal E")
	}
	if _, err = keys.set(lifecycleRows(p, p.Roster[0].ConsensusHex), 8); err != nil {
		t.Fatal(err)
	}
	// A fresh post-rotation removal must bind the successor, whereas the exact
	// previously accepted R6 request above remains valid with its original key.
	stale := lifecycleSignedReceipt(p, admins[0], "CECRRM01", 7)
	seven, nine := int64(7), int64(9)
	stale.EmittedHeight = &seven
	stale.EffectiveHeight = &nine
	p.Height = 9
	p.RemovalAfterRotation = stale
	if _, err = p.keys(); err == nil {
		t.Fatal("post-E fresh removal named stale original key")
	}
	changed := p
	changed.Roster = append([]operationalMember(nil), p.Roster...)
	changed.Roster[0].ConsensusHex = next
	fresh := lifecycleSignedReceipt(changed, admins[0], "CECRRM01", 7)
	fresh.EmittedHeight = &seven
	fresh.EffectiveHeight = &nine
	p.RemovalAfterRotation = fresh
	if _, err = p.keys(); err != nil {
		t.Fatal("post-E successor removal refused", err)
	}
	// Removal before first rotation emission retains the reserved request but
	// does not invent any successor emission or effectiveness.
	rotation.EmittedHeight = nil
	rotation.EffectiveHeight = nil
	early := lifecycleSignedReceipt(p, admins[0], "CECRRM01", 3)
	three, five := int64(3), int64(5)
	early.EmittedHeight = &three
	early.EffectiveHeight = &five
	p.RemovalAfterRotation = early
	keys, err = p.keys()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = keys.set(atSeven, 7); err == nil {
		t.Fatal("unemitted reserved successor admitted")
	}
}
