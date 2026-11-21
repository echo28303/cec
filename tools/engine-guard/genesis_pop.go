package main

// This is a single fresh genesis registration possession signature, never a
// native consensus vote. Its intent/result share the mandatory signing journal.
import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"math/big"
	"os"
	"strconv"
)

type genesisRegistration struct {
	Pool              string `json:"pool_hex"`
	Operator          string `json:"operator_hex"`
	Consensus         string `json:"consensus_hex"`
	FinancialOwner    string `json:"financial_owner_hex"`
	InitialCommission uint32 `json:"initial_commission"`
	Commission        uint32 `json:"commission"`
	MaximumCommission uint32 `json:"maximum_commission"`
	SelfBondMinimum   uint64 `json:"self_bond_minimum"`
	Metadata          string `json:"metadata"`
	Sequence          uint32 `json:"sequence"`
	Paused            bool   `json:"paused"`
	Retired           bool   `json:"retired"`
}
type genesisPopRequest struct {
	ContinuityHex string              `json:"continuity_hex,omitempty"`
	Schema        string              `json:"schema"`
	Context       string              `json:"context_hex"`
	Registration  genesisRegistration `json:"registration"`
}
type genesisPopResult struct {
	Schema        string `json:"schema"`
	Context       string `json:"context_hex"`
	PublicKey     string `json:"public_key_hex"`
	Signature     string `json:"signature_hex"`
	RequestSHA256 string `json:"request_sha256"`
}

func decodeGenesisPop(raw []byte) (genesisPopRequest, error) {
	var request genesisPopRequest
	var selector struct {
		Schema string `json:"schema"`
	}
	_ = json.Unmarshal(raw, &selector)
	names := []string{"schema", "context_hex", "registration"}
	if selector.Schema == continuityLivePopSchema {
		names = append(names, "continuity_hex")
	}
	outer, ok := syncExactObject(raw, names)
	if !ok {
		return request, errors.New("genesis possession request fields")
	}
	registration, ok := syncExactObject(outer["registration"], []string{"pool_hex", "operator_hex", "consensus_hex", "financial_owner_hex", "initial_commission", "commission", "maximum_commission", "self_bond_minimum", "metadata", "sequence", "paused", "retired"})
	if !ok {
		return request, errors.New("genesis possession registration fields")
	}
	for _, name := range []string{"initial_commission", "commission", "maximum_commission", "sequence"} {
		var value uint32
		if json.Unmarshal(registration[name], &value) != nil || string(registration[name]) != strconv.FormatUint(uint64(value), 10) {
			return request, errors.New("genesis possession canonical integer field")
		}
	}
	for _, name := range []string{"sequence"} {
		if !bytes.Equal(bytes.TrimSpace(registration[name]), []byte("0")) {
			return request, errors.New("genesis possession exact zero field")
		}
	}
	for _, name := range []string{"paused", "retired"} {
		if !bytes.Equal(bytes.TrimSpace(registration[name]), []byte("false")) {
			return request, errors.New("genesis possession exact boolean field")
		}
	}
	if err := strictJSON(raw, &request); err != nil {
		return request, err
	}
	return request, nil
}

func namGenesisDigest(domain string, parts ...[]byte) []byte {
	h := sha256.New()
	var n [8]byte
	binary.LittleEndian.PutUint64(n[:], uint64(len(domain)))
	h.Write(n[:])
	h.Write([]byte(domain))
	for _, part := range parts {
		binary.LittleEndian.PutUint64(n[:], uint64(len(part)))
		h.Write(n[:])
		h.Write(part)
	}
	return h.Sum(nil)
}
func genesisPopResultSchema(requestSchema string) string {
	if requestSchema == s02GenesisPopSchema {
		return "cec-dpos-s02-genesis-pop-result-v1"
	}
	if requestSchema == s01GenesisPopSchema {
		return "cec-dpos-s01-genesis-pop-result-v1"
	}
	if requestSchema == a8GenesisPopSchema {
		return "cec-dpos-b10-a8-genesis-pop-result-v1"
	}
	if requestSchema == a7GenesisPopSchema {
		return "cec-dpos-b10-a7-genesis-pop-result-v1"
	}
	if requestSchema == continuityLivePopSchema {
		return "cec-dpos-b03-live-key-possession-result-v1"
	}
	if requestSchema == continuityGenesisPopSchema {
		return "cec-dpos-b03-authority-continuity-genesis-pop-result-v1"
	}
	if requestSchema == lifecycleGenesisPopSchema {
		return "cec-dpos-b01-native-lifecycle-genesis-pop-result-v1"
	}
	if requestSchema == operationalGenesisPopSchema {
		return "cec-s08-operational-entry-genesis-pop-result-v1"
	}
	if requestSchema == "cec-s07-h01-genesis-pop-v1" {
		return "cec-s07-h01-genesis-pop-result-v1"
	} else if requestSchema == "cec-swaps-s18-genesis-pop-v1" {
		return "cec-swaps-s18-genesis-pop-result-v1"
	} else if requestSchema == "cec-swaps-s09-genesis-pop-v1" {
		return "cec-swaps-s09-genesis-pop-result-v1"
	} else if requestSchema == "cec-swaps-s08-genesis-pop-v1" {
		return "cec-swaps-s08-genesis-pop-result-v1"
	} else if requestSchema == "cec-swaps-s07-genesis-pop-v1" {
		return "cec-swaps-s07-genesis-pop-result-v1"
	} else if requestSchema == "cec-swaps-s06-genesis-pop-v1" {
		return "cec-swaps-s06-genesis-pop-result-v1"
	} else if requestSchema == "cec-swaps-s05-genesis-pop-v1" {
		return "cec-swaps-s05-genesis-pop-result-v1"
	}
	if requestSchema == "cec-swaps-s04-genesis-pop-v1" {
		return "cec-swaps-s04-genesis-pop-result-v1"
	}
	if requestSchema == "cec-dpos-s06-genesis-pop-v1" {
		return "cec-dpos-s06-genesis-pop-result-v1"
	}
	if requestSchema == "cec-nam-s12-genesis-pop-v1" {
		return "cec-nam-s12-genesis-pop-result-v1"
	}
	if requestSchema == "cec-nam-s10-genesis-pop-v1" {
		return "cec-nam-s10-genesis-pop-result-v1"
	}
	if requestSchema == "cec-dpos-s05-p11-genesis-pop-v1" {
		return "cec-dpos-s05-p11-genesis-pop-result-v1"
	}
	if requestSchema == "cec-dpos-s05-p10-genesis-pop-v1" {
		return "cec-dpos-s05-p10-genesis-pop-result-v1"
	}
	if requestSchema == "cec-dpos-s05-p9-genesis-pop-v1" {
		return "cec-dpos-s05-p9-genesis-pop-result-v1"
	}
	if requestSchema == "cec-dpos-s05-p7-genesis-pop-v1" {
		return "cec-dpos-s05-p7-genesis-pop-result-v1"
	}
	if requestSchema == "cec-dpos-s05-p6-genesis-pop-v1" {
		return "cec-dpos-s05-p6-genesis-pop-result-v1"
	}
	if requestSchema == "cec-dpos-s05-p5-genesis-pop-v1" {
		return "cec-dpos-s05-p5-genesis-pop-result-v1"
	}
	if requestSchema == "cec-dpos-s05-p3-genesis-pop-v1" {
		return "cec-dpos-s05-p3-genesis-pop-result-v1"
	}
	return "cec-dpos-i5-genesis-pop-result-v1"
}

func genesisPopMessage(request genesisPopRequest, publicKey string) ([]byte, error) {
	if request.Schema == continuityLivePopSchema {
		return continuityPossessionMessage(request, publicKey)
	}
	if request.ContinuityHex != "" {
		return nil, errors.New("crossed continuity possession")
	}
	r := request.Registration
	p3 := request.Schema == "cec-dpos-s05-p3-genesis-pop-v1"
	p5 := request.Schema == "cec-dpos-s05-p5-genesis-pop-v1"
	p6 := request.Schema == "cec-dpos-s05-p6-genesis-pop-v1"
	p7 := request.Schema == "cec-dpos-s05-p7-genesis-pop-v1"
	p9 := request.Schema == "cec-dpos-s05-p9-genesis-pop-v1"
	p10 := request.Schema == "cec-dpos-s05-p10-genesis-pop-v1"
	p11 := request.Schema == "cec-dpos-s05-p11-genesis-pop-v1"
	s10 := request.Schema == "cec-nam-s10-genesis-pop-v1"
	s12 := request.Schema == "cec-nam-s12-genesis-pop-v1"
	s05 := request.Schema == "cec-swaps-s05-genesis-pop-v1"
	ss18 := request.Schema == "cec-swaps-s18-genesis-pop-v1"
	ss09 := request.Schema == "cec-swaps-s09-genesis-pop-v1"
	ss08 := request.Schema == "cec-swaps-s08-genesis-pop-v1"
	ss07 := request.Schema == "cec-swaps-s07-genesis-pop-v1"
	ss06 := request.Schema == "cec-swaps-s06-genesis-pop-v1"
	s04 := request.Schema == "cec-swaps-s04-genesis-pop-v1"
	s06 := request.Schema == "cec-dpos-s06-genesis-pop-v1"
	s07 := request.Schema == "cec-s07-h01-genesis-pop-v1" || operationalPossession(request.Schema)
	profileOK := request.Schema == "cec-dpos-i5-genesis-pop-v1" && r.InitialCommission == 0 && r.Commission == 0 && r.MaximumCommission == 0 && r.SelfBondMinimum <= 3_000_000_000_000 && r.Metadata == "CEC DPoS I5 isolated development"
	if p3 || p5 || p6 || p7 || p9 || p10 || p11 || s10 || s12 || s06 || s04 || s07 || s05 || ss06 || ss08 || ss07 || ss09 || ss18 {
		metadata := "CEC DPoS S05 P3 isolated development"
		if s07 {
			metadata = "S05-P4 synthetic pool"
		} else if ss18 {
			metadata = "CEC SWAPS S18 isolated development"
		} else if ss09 {
			metadata = "CEC SWAPS S09 isolated development"
		} else if ss08 {
			metadata = "CEC SWAPS S08 isolated development"
		} else if ss07 {
			metadata = "CEC SWAPS S07 isolated development"
		} else if ss06 {
			metadata = "CEC SWAPS S06 isolated development"
		} else if s05 {
			metadata = "CEC SWAPS S05 isolated development"
		} else if s04 {
			metadata = "CEC SWAPS S04 isolated development"
		} else if s06 {
			metadata = "CEC DPoS S06 isolated development"
		} else if s12 {
			metadata = "CEC NAM S12 isolated development"
		} else if s10 {
			metadata = "CEC NAM S10 isolated development"
		} else if p11 {
			metadata = "CEC DPoS S05 P11 isolated development"
		} else if p10 {
			metadata = "CEC DPoS S05 P10 isolated development"
		} else if p9 {
			metadata = "CEC DPoS S05 P9 isolated development"
		} else if p7 {
			metadata = "CEC DPoS S05 P7 isolated development"
		} else if p6 {
			metadata = "CEC DPoS S05 P6 isolated development"
		} else if p5 {
			metadata = "CEC DPoS S05 P5 isolated development"
		}
		profileOK = r.InitialCommission == r.Commission && r.Commission <= r.MaximumCommission && r.MaximumCommission <= 1_000_000 && r.SelfBondMinimum <= 200_000_000_000_000 && r.Metadata == metadata
	}
	if !profileOK || !lowerHex(request.Context, 32) || request.Context == hex.EncodeToString(make([]byte, 32)) ||
		!lowerHex(r.Pool, 32) || !lowerHex(r.Operator, 32) || !lowerHex(r.Consensus, 32) || r.Consensus != publicKey || r.Operator == r.Consensus ||
		!lowerHex(r.FinancialOwner, 32) || r.SelfBondMinimum == 0 || r.Sequence != 0 || r.Paused || r.Retired {
		return nil, errors.New("genesis possession registration rejected")
	}
	owner, _ := hex.DecodeString(r.FinancialOwner)
	reversed := append([]byte(nil), owner...)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	modulus, _ := new(big.Int).SetString("40000000000000000000000000000000224698fc094cf91b992d30ed00000001", 16)
	field := new(big.Int).SetBytes(reversed)
	if field.Sign() == 0 || field.Cmp(modulus) >= 0 {
		return nil, errors.New("genesis possession owner field")
	}
	pool, _ := hex.DecodeString(r.Pool)
	operator, _ := hex.DecodeString(r.Operator)
	consensus, _ := hex.DecodeString(r.Consensus)
	context, _ := hex.DecodeString(request.Context)
	raw := append([]byte(nil), pool...)
	raw = append(raw, operator...)
	raw = append(raw, consensus...)
	raw = append(raw, owner...)
	raw = append(raw, namGenesisDigest("NAM/DPoS/genesis-financial-owner/v1", pool, owner)...)
	for _, n := range []uint32{r.InitialCommission, r.Commission, r.MaximumCommission, r.Sequence} {
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], n)
		raw = append(raw, b[:]...)
	}
	var minimum [8]byte
	binary.LittleEndian.PutUint64(minimum[:], r.SelfBondMinimum)
	raw = append(raw, minimum[:]...)
	var length [4]byte
	binary.LittleEndian.PutUint32(length[:], uint32(len(r.Metadata)))
	raw = append(raw, length[:]...)
	raw = append(raw, []byte(r.Metadata)...)
	raw = append(raw, 0, 0)
	return namGenesisDigest("NAM/DPoS/genesis-consensus-possession/NOT-A-VOTE/v1", context, raw), nil
}
func (g *guard) acceptGenesisPop(r record) error {
	switch r.Kind {
	case "GENESIS_POP_INTENT":
		if r.Sequence != 2 || g.id.CustodyRole != "" || g.bound != nil || g.genesisPopIntent != nil || g.genesisPopResult != nil || g.pending != nil {
			return errors.New("genesis possession intent sequence")
		}
		request, err := decodeGenesisPop(r.Data)
		if err != nil {
			return err
		}
		if _, err := genesisPopMessage(request, g.id.PublicKey); err != nil {
			return err
		}
		_, height, _, _, err := stateFields(g.expectedState)
		if err != nil || height != 0 {
			return errors.New("genesis possession requires pristine history")
		}
		g.genesisPopIntent = &request
	case "GENESIS_POP_RESULT":
		if r.Sequence != 3 || g.bound != nil || g.genesisPopIntent == nil || g.genesisPopResult != nil {
			return errors.New("genesis possession result sequence")
		}
		var result genesisPopResult
		if err := strictJSON(r.Data, &result); err != nil {
			return err
		}
		raw, _ := json.Marshal(g.genesisPopIntent)
		message, err := genesisPopMessage(*g.genesisPopIntent, g.id.PublicKey)
		signature, decodeErr := hex.DecodeString(result.Signature)
		public, _ := hex.DecodeString(g.id.PublicKey)
		if err != nil || decodeErr != nil || !lowerHex(result.Signature, 64) || result.Schema != genesisPopResultSchema(g.genesisPopIntent.Schema) ||
			result.Context != g.genesisPopIntent.Context || result.PublicKey != g.id.PublicKey || result.RequestSHA256 != sha(raw) || !ed25519.Verify(public, message, signature) {
			return errors.New("genesis possession result authentication")
		}
		g.genesisPopResult = &result
	default:
		return errors.New("genesis possession journal kind")
	}
	return nil
}
func signGenesisPop(home, directory string, request genesisPopRequest) (genesisPopResult, error) {
	var empty genesisPopResult
	g, err := openGuard(home, directory, true)
	if err != nil {
		return empty, err
	}
	defer g.Close()
	if g.bound != nil || g.id.CustodyRole != "" || g.pending != nil || g.halted {
		return empty, errors.New("genesis possession key unavailable")
	}
	message, err := genesisPopMessage(request, g.id.PublicKey)
	if err != nil {
		return empty, err
	}
	raw, err := json.Marshal(request)
	if err != nil {
		return empty, err
	}
	if g.genesisPopResult != nil {
		old, _ := json.Marshal(g.genesisPopIntent)
		if !bytes.Equal(old, raw) {
			return empty, errors.New("conflicting genesis possession request")
		}
		return *g.genesisPopResult, nil
	}
	if g.journal.sequence != 1 || g.genesisPopIntent != nil {
		return empty, errors.New("uncertain genesis possession history")
	}
	if _, err = g.journal.append("GENESIS_POP_INTENT", request, "genesis_pop_intent"); err != nil {
		return empty, err
	}
	// The durable mandatory journal now forbids native signing or another PoP
	// until this exact result is durably committed. A crash never permits retry.
	signature, err := g.pv.Key.PrivKey.Sign(message)
	if err != nil {
		return empty, errors.New("genesis possession signature failed")
	}
	result := genesisPopResult{Schema: genesisPopResultSchema(request.Schema), Context: request.Context, PublicKey: g.id.PublicKey, Signature: hex.EncodeToString(signature), RequestSHA256: sha(raw)}
	if _, err = g.journal.append("GENESIS_POP_RESULT", result, "genesis_pop_result"); err != nil {
		return empty, err
	}
	return result, nil
}
func runGenesisPop(args []string) error {
	flags := flag.NewFlagSet("genesis-pop", flag.ContinueOnError)
	home := flags.String("home", "", "")
	directory := flags.String("guard-dir", "", "")
	input := flags.String("input", "", "")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("genesis possession arguments")
	}
	for _, path := range []string{*home, *directory, *input} {
		if _, err := absolute(path); err != nil {
			return err
		}
	}
	raw, err := readFile(*input, true, maxRequest)
	if err != nil {
		return err
	}
	request, err := decodeGenesisPop(raw)
	if err != nil {
		return err
	}
	result, err := signGenesisPop(*home, *directory, request)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
