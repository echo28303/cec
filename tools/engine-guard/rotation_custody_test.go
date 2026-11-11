package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
)

// Fixed encodings derived from cec-nam's Rotate body, possession message and
// complete-request identity. The last vector's two signature fields are DATA.
func TestRotationCustodyRustCodecVector(t *testing.T) {
	raw := []byte("CECROT01")
	for i := byte(1); i <= 9; i++ {
		raw = append(raw, bytes.Repeat([]byte{i}, 32)...)
	}
	raw = append(raw, 2)
	raw = binary.LittleEndian.AppendUint64(raw, 1)
	if len(raw) != rotationBodyBytes {
		t.Fatal("unexpected rotation body length")
	}
	for domain, want := range map[string]string{
		"CEC/DPoS/operator-rotation/v1":           "085cd9c1e3c0302d9aa75f6c4a75833e7b233c9ec40937467e1cc2414d2d4800",
		"CEC/DPoS/rotation-new-key-possession/v1": "36d2f4b4b6e57efcbeac19715c4036fda98dfd546a48a3fbce382702f19b02c6",
	} {
		if got := hex.EncodeToString(namGenesisDigest(domain, raw)); got != want {
			t.Fatal("Rust rotation body digest mismatch", domain)
		}
	}
	raw = append(raw, bytes.Repeat([]byte{10}, 64)...)
	raw = append(raw, bytes.Repeat([]byte{11}, 64)...)
	if len(raw) != rotationRequestBytes ||
		hex.EncodeToString(namGenesisDigest("CEC/DPoS/rotation-request/v1", raw)) != "254be55e9a2ee52c7651a3a2634d87c001295a21362796dfbdc26cf659bc8bf6" {
		t.Fatal("Rust complete rotation digest mismatch")
	}
}

func TestRotationCustodyRejectsSmallOrderSignature(t *testing.T) {
	// A = R = the identity and S = zero satisfy the bare cofactorless
	// equation, but cannot authenticate a checked rotation.
	identity := make([]byte, 32)
	identity[0] = 1
	forged := make([]byte, 64)
	forged[0] = 1
	if verifyRotationSignature(identity, []byte("rotation component DATA"), forged) {
		t.Fatal("small-order signing authority accepted")
	}
}

func rotationCustodyFixture(t *testing.T) (identity, rotationOriginal, []byte) {
	t.Helper()
	root := testDirectory(t)
	id, err := provisionIdentity(filepath.Join(root, "successor"), filepath.Join(root, "successor-guard"), true)
	if err != nil {
		t.Fatal("successor provisioning", err)
	}
	original := rotationOriginal{
		OriginalHome: filepath.Join(root, "native"), OriginalGuardDirectory: filepath.Join(root, "guard"),
		OriginalNodeID: strings.Repeat("01", 20), OriginalNodeKeySHA256: strings.Repeat("02", 32),
		OriginalNativeKeySHA256: strings.Repeat("03", 32), OriginalIdentityNonce: strings.Repeat("04", 32),
		NetworkHex: strings.Repeat("05", 32), GenesisHex: strings.Repeat("06", 32),
		ProofHex: strings.Repeat("07", 32), StateBindingHex: strings.Repeat("08", 32),
	}
	if err := os.Mkdir(original.OriginalGuardDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	lock, err := createPrivate(filepath.Join(original.OriginalGuardDirectory, "owner.lock"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := lock.Stat()
	if err != nil {
		t.Fatal(err)
	}
	st := s.Sys().(*syscall.Stat_t)
	original.LeaseDevice, original.LeaseInode = uint64(st.Dev), uint64(st.Ino)
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	original.Binding = binding{
		RunID: strings.Repeat("09", 16), CECConfigHash: strings.Repeat("0a", 32),
		GenesisSHA256: strings.Repeat("0b", 32), NativeConfigSHA256: strings.Repeat("0c", 32),
		ChainID: "cec0-" + strings.Repeat("0a", 20), Operational: true, ValidatorIndex: -1,
		LeaseDevice: original.LeaseDevice, LeaseInode: original.LeaseInode,
	}
	network, _ := hex.DecodeString(original.NetworkHex)
	var selected operationalMember
	var originalOperator ed25519.PrivateKey
	for i := range original.Roster {
		operator := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(i + 11)}, 32))
		oldKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(i + 21)}, 32)).Public().(ed25519.PublicKey)
		financialKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(i + 31)}, 32)).Public().(ed25519.PublicKey)
		original.Roster[i] = operationalMember{
			PoolHex:     hex.EncodeToString(namGenesisDigest("NAM/DPoS/stable-pool/v1", network, operator[32:])),
			OperatorHex: hex.EncodeToString(operator[32:]), ConsensusHex: hex.EncodeToString(oldKey),
			FinancialHex: hex.EncodeToString(financialKey),
		}
		if i == 0 {
			selected, originalOperator = original.Roster[i], operator
		}
	}
	sort.Slice(original.Roster[:], func(i, j int) bool { return original.Roster[i].PoolHex < original.Roster[j].PoolHex })
	original.OriginalNativeKey = selected.ConsensusHex
	body := []byte("CECROT01")
	for _, value := range []string{
		original.NetworkHex, original.GenesisHex, original.Binding.CECConfigHash,
		original.ProofHex, original.StateBindingHex, selected.PoolHex,
		selected.ConsensusHex, id.PublicKey, strings.Repeat("0d", 32),
	} {
		raw, err := hex.DecodeString(value)
		if err != nil || len(raw) != 32 {
			t.Fatal("component rotation authorization field")
		}
		body = append(body, raw...)
	}
	body = append(body, 2)
	body = binary.LittleEndian.AppendUint64(body, 1)
	adminSignature := ed25519.Sign(originalOperator, namGenesisDigest("CEC/DPoS/operator-rotation/v1", body))
	return id, original, append(body, adminSignature...)
}

func TestRotationCustodyRetainedBindingAndRetry(t *testing.T) {
	id, original, auth := rotationCustodyFixture(t)
	g, err := openGuard(id.Home, id.GuardDirectory, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if g != nil {
			g.Close()
		}
	}()
	var p operationalProjection
	for _, at := range []int{0, 8, 8 + 5*32, 8 + 7*32, rotationBodyBytes - 9, rotationBodyBytes, rotationAuthorizationBytes - 1} {
		bad := bytes.Clone(auth)
		bad[at] ^= 1
		if _, err := retainRotationPossession(g, original, p, bad); err == nil || g.journal.sequence != 1 {
			t.Fatal("altered rotation emitted or mutated journal", at)
		}
	}
	if _, err := retainRotationPossession(g, original, p, make([]byte, 32)); err == nil || g.journal.sequence != 1 {
		t.Fatal("raw signing request accepted")
	}
	admin := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{11}, 32))
	crossed := append(bytes.Clone(auth[:rotationBodyBytes]),
		ed25519.Sign(admin, namGenesisDigest("CEC/DPoS/rotation-new-key-possession/v1", auth[:rotationBodyBytes]))...)
	if _, err := retainRotationPossession(g, original, p, crossed); err == nil || g.journal.sequence != 1 {
		t.Fatal("crossed signature domain accepted")
	}
	reused := id
	reused.PublicKey = original.OriginalNativeKey
	if original.valid(reused) {
		t.Fatal("used original native key accepted as successor")
	}
	out, err := retainRotationPossession(g, original, p, auth)
	if err != nil || g.journal.sequence != 3 || validateRotationResult(*g.rotationIntent, out, id) != nil {
		t.Fatal("genuine restricted possession unavailable", err)
	}
	if retry, err := retainRotationPossession(g, original, p, auth); err != nil || retry != out || g.journal.sequence != 3 {
		t.Fatal("exact possession retry changed", err)
	}
	if _, err := retainRotationBinding(g, original, p); err == nil || g.journal.sequence != 3 {
		t.Fatal("missing committed rotation receipt accepted")
	}
	// These committed coordinates are DATA for the custody boundary. The
	// joined native fixture independently supplies the authentic projection.
	p.Height = 4
	p.Rotation = &operationalRotation{RequestHex: out.RequestHex, IDHex: out.IDHex, AcceptedHeight: 3, AcceptedOperation: 0}
	bound, err := retainRotationBinding(g, original, p)
	if err != nil || g.journal.sequence != 4 || bound.Binding.ValidatorIndex != -1 {
		t.Fatal("exact checked receipt failed to bind", err)
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	g, err = openGuard(id.Home, id.GuardDirectory, false)
	if err != nil {
		t.Fatal("retained successor binding reopen", err)
	}
	if retry, err := retainRotationBinding(g, original, p); err != nil || retry != bound || g.journal.sequence != 4 {
		t.Fatal("exact binding retry changed", err)
	}
	if retry, err := retainRotationPossession(g, original, p, auth); err != nil || retry != out || g.journal.sequence != 4 {
		t.Fatal("exact possession retry changed after binding", err)
	}
	conflicting := bytes.Clone(auth[:rotationBodyBytes])
	conflicting[rotationBodyBytes-10] ^= 1
	conflicting = append(conflicting, ed25519.Sign(admin, namGenesisDigest("CEC/DPoS/operator-rotation/v1", conflicting))...)
	if _, err := retainRotationPossession(g, original, p, conflicting); err == nil || g.journal.sequence != 4 {
		t.Fatal("conflicting operator-authorized request changed retained result")
	}
	p.Rotation.AcceptedOperation = 1
	if _, err := retainRotationBinding(g, original, p); err == nil || g.journal.sequence != 4 {
		t.Fatal("conflicting committed coordinates accepted")
	}
	_, h, _, _, err := stateFields(g.expectedState)
	if err != nil || h != 0 {
		t.Fatal("possession changed FilePV H/R/S")
	}
	lease, err := g.successorLease()
	if err != nil {
		t.Fatal("original slot lease unavailable", err)
	}
	if again, err := g.successorLease(); err == nil {
		again.Close()
		t.Fatal("conflicting slot lease accepted")
	}
	path := lease.Name()
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".retained"); err != nil {
		t.Fatal(err)
	}
	replacement, err := createPrivate(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := replacement.Close(); err != nil {
		t.Fatal(err)
	}
	if replaced, err := g.successorLease(); err == nil {
		replaced.Close()
		t.Fatal("replacement lease inode accepted")
	}
}

func TestRotationCustodyPendingIntentRefusesReopen(t *testing.T) {
	id, original, auth := rotationCustodyFixture(t)
	g, err := openGuard(id.Home, id.GuardDirectory, true)
	if err != nil {
		t.Fatal(err)
	}
	// Append only the valid durable intent, modeling the single incomplete
	// write boundary without attempting a second possession signature.
	in := rotationCustodyIntent{Original: original, AuthorizationHex: hex.EncodeToString(auth)}
	if _, err := g.journal.append("ROTATION_POP_INTENT", in, "rotation_pop_intent"); err != nil {
		t.Fatal(err)
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	if reopened, err := openGuard(id.Home, id.GuardDirectory, true); err == nil {
		reopened.Close()
		t.Fatal("incomplete possession history reopened")
	}
}
