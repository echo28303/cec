package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/cometbft/cometbft/crypto/ed25519"
	"path/filepath"
	"testing"
)

func b03Registration(pool, operator, consensus []byte) []byte {
	r := append([]byte{}, pool...)
	r = append(r, operator...)
	r = append(r, consensus...)
	owner := bytes.Repeat([]byte{1}, 32)
	r = append(r, owner...)
	r = append(r, continuityDigest("NAM/DPoS/genesis-financial-owner/v1", pool, owner)...)
	r = append(r, make([]byte, 16)...)
	var n [8]byte
	binary.LittleEndian.PutUint64(n[:], 1)
	r = append(r, n[:]...)
	r = append(r, make([]byte, 6)...)
	return r
}
func TestB03ContinuityCanonicalAdminAndRepeatedKeys(t *testing.T) {
	id := func(n byte) string { return hex.EncodeToString(bytes.Repeat([]byte{n}, 32)) }
	p := operationalProjection{Schema: continuityProjectionSchema, ProfileHex: continuityProfile, NetworkHex: id(1), GenesisHex: id(2), ConfigHex: id(3), ProofHex: id(4), StateBindingHex: id(5), Height: 15}
	network, _ := hex.DecodeString(p.NetworkHex)
	var admin ed25519.PrivKey
	var consensus ed25519.PrivKey
	var pool []byte
	for i := 0; i < 5; i++ {
		op, key, financial := ed25519.GenPrivKey(), ed25519.GenPrivKey(), ed25519.GenPrivKey()
		pp := continuityDigest("NAM/DPoS/stable-pool/v1", network, op.PubKey().Bytes())
		reg := b03Registration(pp, op.PubKey().Bytes(), key.PubKey().Bytes())
		p.LiveCandidates = append(p.LiveCandidates, continuityRegistration{hex.EncodeToString(pp), hex.EncodeToString(reg)})
		if i < 4 {
			p.Roster = append(p.Roster, operationalMember{hex.EncodeToString(pp), hex.EncodeToString(op.PubKey().Bytes()), hex.EncodeToString(key.PubKey().Bytes()), hex.EncodeToString(financial.PubKey().Bytes())})
			p.FinancialMapping = append(p.FinancialMapping, continuityFinancial{hex.EncodeToString(pp), hex.EncodeToString(financial.PubKey().Bytes())})
		} else {
			admin, consensus, pool = op, key, pp
		}
	}
	namContext := bytes.Repeat([]byte{7}, 128)
	request := func(tag string, seq uint64, action byte, tail []byte) []byte {
		r := []byte(tag)
		for _, v := range []string{p.NetworkHex, p.GenesisHex, p.ConfigHex, p.ProofHex, p.StateBindingHex} {
			b, _ := hex.DecodeString(v)
			r = append(r, b...)
		}
		r = append(r, continuityDigest("NAM/context", namContext)...)
		r = append(r, pool...)
		r = append(r, bytes.Repeat([]byte{byte(seq)}, 32)...)
		var n [8]byte
		binary.LittleEndian.PutUint64(n[:], seq)
		r = append(r, n[:]...)
		r = append(r, action)
		return append(r, tail...)
	}
	add := func(r []byte, operation uint32) {
		body := append([]byte("NAM2\x0a"), namContext...)
		body = append(body, make([]byte, 42)...)
		var n [4]byte
		binary.LittleEndian.PutUint32(n[:], uint32(len(r)))
		body = append(body, n[:]...)
		body = append(body, r...)
		message := continuityDigest("NAM/authorization", body, nil)
		sig, _ := admin.Sign(message)
		raw := append(body, make([]byte, 4)...)
		raw = append(raw, sig...)
		p.LiveControls = append(p.LiveControls, continuityControl{hex.EncodeToString(raw), 1, operation})
	}
	reg, _ := hex.DecodeString(p.LiveCandidates[4].RegistrationHex)
	r := request("CECLIVE2", 1, 1, reg)
	sig, _ := consensus.Sign(continuityDigest("CEC/DPoS/live-registration-possession/NOT-A-VOTE/v1", r))
	add(append(r, sig...), 0)
	financial := ed25519.GenPrivKey()
	r = request("CECLIVE3", 2, 7, financial.PubKey().Bytes())
	sig, _ = financial.Sign(continuityDigest("CEC/DPoS/financial-enrollment-possession/NOT-A-VOTE/v1", r))
	add(append(r, sig...), 1)
	p.FinancialMapping = append(p.FinancialMapping, continuityFinancial{hex.EncodeToString(pool), hex.EncodeToString(financial.PubKey().Bytes())})
	original := hex.EncodeToString(consensus.PubKey().Bytes())
	for i := 0; i < 2; i++ {
		next := ed25519.GenPrivKey()
		tail := append([]byte{}, consensus.PubKey().Bytes()...)
		tail = append(tail, next.PubKey().Bytes()...)
		r = request("CECLIVE3", uint64(i+3), 8, tail)
		sig, _ = next.Sign(continuityDigest("CEC/DPoS/continuity-consensus-possession/NOT-A-VOTE/v1", r))
		add(append(r, sig...), uint32(i+2))
		consensus = next
	}
	p.LiveControls[1].AcceptedHeight = 2
	p.LiveControls[2].AcceptedHeight = 6
	p.LiveControls[3].AcceptedHeight = 11
	keys, e := p.keys()
	if e != nil {
		t.Fatal(e)
	}
	if !keys.continuity.eligible(original, 11) || keys.continuity.eligible(original, 12) || !keys.continuity.eligible(hex.EncodeToString(consensus.PubKey().Bytes()), 17) {
		t.Fatal("historical key meaning or H+2 lost")
	}
	// Permanent retirement is preserved by a lawful no-effect Return.
	add(request("CECLIVE3", 5, 9, nil), 4)
	add(request("CECLIVE2", 6, 4, nil), 5)
	p.LiveControls[4].AcceptedHeight = 16
	p.LiveControls[5].AcceptedHeight = 17
	p.Height = 21
	keys, e = p.keys()
	if e != nil {
		t.Fatal("lawful retired Return refused", e)
	}
	if keys.continuity.eligible(hex.EncodeToString(consensus.PubKey().Bytes()), 22) || keys.continuity.eligible(hex.EncodeToString(consensus.PubKey().Bytes()), 23) {
		t.Fatal("Return resurrected retired identity")
	}
	overflow := p
	overflow.FinancialMapping = make([]continuityFinancial, 33)
	copy(overflow.FinancialMapping, p.FinancialMapping)
	if _, err := overflow.keys(); err == nil {
		t.Fatal("33rd financial slot admitted")
	}
	tampered, _ := hex.DecodeString(p.LiveControls[3].CandidateHex)
	tampered[len(tampered)-1] ^= 1
	p.LiveControls[3].CandidateHex = hex.EncodeToString(tampered)
	if _, e = p.keys(); e == nil {
		t.Fatal("crossed admin signature accepted")
	}
}

func TestB03LivePossessionDurableExactRetry(t *testing.T) {
	root := testDirectory(t)
	home, dir := filepath.Join(root, "native"), filepath.Join(root, "guard")
	id, e := provision(home, dir)
	if e != nil {
		t.Fatal(e)
	}
	op := ed25519.GenPrivKey()
	network := bytes.Repeat([]byte{1}, 32)
	pool := continuityDigest("NAM/DPoS/stable-pool/v1", network, op.PubKey().Bytes())
	pub, _ := hex.DecodeString(id.PublicKey)
	reg := b03Registration(pool, op.PubKey().Bytes(), pub)
	body := []byte("CECLIVE2")
	body = append(body, network...)
	for i := byte(2); i <= 6; i++ {
		body = append(body, bytes.Repeat([]byte{i}, 32)...)
	}
	body = append(body, pool...)
	body = append(body, bytes.Repeat([]byte{7}, 32)...)
	body = binary.LittleEndian.AppendUint64(body, 1)
	body = append(body, 1)
	body = append(body, reg...)
	request := genesisPopRequest{Schema: continuityLivePopSchema, Context: hex.EncodeToString(bytes.Repeat([]byte{6}, 32)), ContinuityHex: hex.EncodeToString(body), Registration: genesisRegistration{Pool: hex.EncodeToString(pool), Operator: hex.EncodeToString(op.PubKey().Bytes()), Consensus: id.PublicKey, FinancialOwner: hex.EncodeToString(bytes.Repeat([]byte{1}, 32)), SelfBondMinimum: 1}}
	raw, _ := json.Marshal(request)
	decoded, e := decodeGenesisPop(raw)
	if e != nil {
		t.Fatal(e)
	}
	result, e := signGenesisPop(home, dir, decoded)
	if e != nil {
		t.Fatal(e)
	}
	retry, e := signGenesisPop(home, dir, decoded)
	if e != nil || retry != result {
		t.Fatal("retained exact PoP result changed", e)
	}
	decoded.ContinuityHex = decoded.ContinuityHex[:len(decoded.ContinuityHex)-2] + "01"
	if _, e := signGenesisPop(home, dir, decoded); e == nil {
		t.Fatal("used key signed changed request")
	}
	g, e := openGuard(home, dir, true)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	if g.journal.sequence != 3 || g.genesisPopResult == nil || *g.genesisPopResult != result {
		t.Fatal("complete custody replay missing")
	}
}

func TestB03NativeIndexBoundDoesNotExpandHistoricalCustody(t *testing.T) {
	if nativeProviderFailure(errContinuityExcluded) != errContinuityExcluded {
		t.Fatal("authenticated exclusion classification hidden")
	}
	if nativeProviderFailure(errors.New("private setup detail")) == errContinuityExcluded {
		t.Fatal("generic failure fabricated authenticated exclusion")
	}

	g := guard{bound: &binding{Operational: true}, genesisPopIntent: &genesisPopRequest{Schema: operationalGenesisPopSchema}}
	if g.validVoteIndex(4) {
		t.Fatal("historical custody expanded")
	}
	g.genesisPopIntent.Schema = continuityLivePopSchema
	if !g.validVoteIndex(31) || g.validVoteIndex(32) || g.validVoteIndex(-1) {
		t.Fatal("B03 active native bound")
	}
	g.genesisPopIntent.Schema = continuityGenesisPopSchema
	if !g.validVoteIndex(31) {
		t.Fatal("B03 origin key index remains genesis position")
	}
}
