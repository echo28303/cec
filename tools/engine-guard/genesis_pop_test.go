package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func genesisPopFixture(t *testing.T) (launchOptions, genesisPopRequest) {
	t.Helper()
	root := testDirectory(t)
	options := launchOptions{Home: filepath.Join(root, "native"), GuardDirectory: filepath.Join(root, "guard")}
	identity, err := provision(options.Home, options.GuardDirectory)
	if err != nil {
		t.Fatal(err)
	}
	operator := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{29}, 32)).Public().(ed25519.PublicKey)
	return options, genesisPopRequest{Schema: "cec-dpos-i5-genesis-pop-v1", Context: strings.Repeat("12", 32), Registration: genesisRegistration{
		Pool: strings.Repeat("11", 32), Operator: hex.EncodeToString(operator), Consensus: identity.PublicKey,
		FinancialOwner: "01" + strings.Repeat("00", 31), SelfBondMinimum: 1_000_000, Metadata: "CEC DPoS I5 isolated development"}}
}
func TestGenesisPopDomainAndExactRetry(t *testing.T) {
	options, request := genesisPopFixture(t)
	result, err := signGenesisPop(options.Home, options.GuardDirectory, request)
	if err != nil {
		t.Fatal(err)
	}
	message, err := genesisPopMessage(request, request.Registration.Consensus)
	if err != nil {
		t.Fatal(err)
	}
	signature, _ := hex.DecodeString(result.Signature)
	public, _ := hex.DecodeString(result.PublicKey)
	if !ed25519.Verify(public, message, signature) {
		t.Fatal("genuine native possession signature failed")
	}
	if ed25519.Verify(public, namGenesisDigest("NAM/DPoS/genesis-administration/v1", message), signature) {
		t.Fatal("administration substitution accepted")
	}
	retry, err := signGenesisPop(options.Home, options.GuardDirectory, request)
	if err != nil || retry != result {
		t.Fatal("exact retry lost retained result", err)
	}
	request.Context = strings.Repeat("13", 32)
	if _, err = signGenesisPop(options.Home, options.GuardDirectory, request); err == nil {
		t.Fatal("conflicting context accepted")
	}
}
func TestGenesisPopIncompleteHistoryRefuses(t *testing.T) {
	options, request := genesisPopFixture(t)
	g, err := openGuard(options.Home, options.GuardDirectory, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = g.journal.append("GENESIS_POP_INTENT", request, "genesis_pop_intent"); err != nil {
		t.Fatal(err)
	}
	g.Close()
	if _, err = signGenesisPop(options.Home, options.GuardDirectory, request); err == nil {
		t.Fatal("incomplete signing history retried")
	}
	if reopened, err := openGuard(options.Home, options.GuardDirectory, true); err == nil {
		reopened.Close()
		t.Fatal("incomplete history opened")
	}
}
func TestGenesisPopBoundAndMalformedRefuse(t *testing.T) {
	bound := fixture(t)
	options, request := genesisPopFixture(t)
	if _, err := signGenesisPop(bound.Home, bound.GuardDirectory, request); err == nil {
		t.Fatal("bound native key signed genesis")
	}
	invalid := request
	invalid.Registration.Consensus = strings.Repeat("99", 32)
	if _, err := signGenesisPop(options.Home, options.GuardDirectory, invalid); err == nil {
		t.Fatal("other native identity accepted")
	}
	invalid = request
	invalid.Registration.FinancialOwner = strings.Repeat("ff", 32)
	if _, err := signGenesisPop(options.Home, options.GuardDirectory, invalid); err == nil {
		t.Fatal("noncanonical owner accepted")
	}
	invalid = request
	invalid.Registration.Commission = 1
	if _, err := signGenesisPop(options.Home, options.GuardDirectory, invalid); err == nil {
		t.Fatal("unsupported economics accepted")
	}
	raw, _ := json.Marshal(request)
	raw = append(raw[:len(raw)-1], []byte(",\"message_hex\":\"00\"}")...)
	if err := strictJSON(raw, &invalid); err == nil {
		t.Fatal("arbitrary signing field accepted")
	}
	canonical, _ := json.Marshal(request)
	for _, malformed := range [][]byte{
		bytes.Replace(canonical, []byte(`"paused":false`), []byte(`"paused":null`), 1),
		bytes.Replace(canonical, []byte(`"commission":0`), []byte(`"commission":null`), 1),
		bytes.Replace(canonical, []byte(`,"retired":false`), nil, 1),
	} {
		if _, err := decodeGenesisPop(malformed); err == nil {
			t.Fatal("missing/null registration field accepted")
		}
	}
	g, err := openGuard(options.Home, options.GuardDirectory, true)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if g.journal.sequence != 1 {
		t.Fatal("refusals changed guarded state")
	}
}

// Shared with the maintained Rust gp::Registration test: this detects drift in
// the cross-language canonical bytes or the NOT-A-VOTE domain before signing.
func TestGenesisPopRustCanonicalVector(t *testing.T) {
	request := genesisPopRequest{Schema: "cec-dpos-i5-genesis-pop-v1", Context: strings.Repeat("12", 32), Registration: genesisRegistration{
		Pool: strings.Repeat("11", 32), Operator: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
		Consensus: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", FinancialOwner: "01" + strings.Repeat("00", 31),
		SelfBondMinimum: 1_000_000, Metadata: "CEC DPoS I5 isolated development"}}
	message, err := genesisPopMessage(request, request.Registration.Consensus)
	if err != nil || hex.EncodeToString(message) != "f5b5ffee5b58d46edb19d0f581cc5e1fa43007b07aff8f10fe14e67f906acfc2" {
		t.Fatal("Rust canonical possession vector mismatch", err)
	}
}
