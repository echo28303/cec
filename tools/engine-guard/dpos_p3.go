package main

// The fixed-four development profiles permit changing positive powers only for this complete, frozen member set.
// The application authenticates the economic history; the guard independently
// binds every native key to the hash-pinned descriptor and retained PoP journal.
import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/cometbft/cometbft/types"
)

const swapsS18Profile = "d1b58f1df4d45fd4967b7395e7c0889c58e214aac68b75152603285a41a9498c"

const swapsS09Profile = "521fd373c0903c6a294e3ae419e004184982722bd6401b195ee6113031771d6c"

const swapsS08Profile = "e6df6597b8fd4d34868f0cb7f3ea49d1a657bf1d8c052f9d3b80e3531c10b1fc"

const swapsS07Profile = "d628f4560eb3a8e7a7b58b1f917ec23c96f5775f86f87b1bd6fbef79fd1d24ee"

const swapsS06Profile = "344dc8d471487a508df1fb98355dd1c8fc5779611635ef60c959b5a1d1e03fec"

const swapsS05Profile = "f1253eb652a52ef1e12afb6814c128e57644c63220436240d4692c53fc2b5815"

const swapsS04Profile = "968a4e68738f477c14daefefb0b3dddc338fb4be1d32c20e9c81bc2091c89d55"

const dposS06Profile = "7a2ae76220e95f0ca91ad3cd6234b697ed0b53a5502e4dc3704ba5e6bdabffde"

const dposS07Profile = "0a9eba0c778daede235681cb10439fbe4a9167146fd83c8444c5354fe5b6f2cb"

const namS12Profile = "c8bdc86927bd1bbb08e22e8a629e4b5a5fa92c215a546cf5b825ea832f99a866"

const namS10Profile = "6bc47ec6ae4e18ca67a3112667b9842acc0edeb1ee6a167ba7c158d5b230d2f1"

const dposP11Profile = "4d25a070c8002123d0997fb17e098971a0b60a39eec0d77bb3ea061d0fc035ea"

const dposP10Profile = "d4d3da7cce79ecb403ded151b3eed975af6dd311880f88d2fd8b1ec346e2dc4c"

const dposP9Profile = "32b762e4946430f0e762166811ea1dd623e0e7fe8f57ff838b5bfb519558e0d2"

const dposP7Profile = "a2518e3992d548d90a49738f9aab97e31afecb839bc6b6c2259f5b30dbd14c43"

const dposP6Profile = "842cdcaa196b43e8866dd0b2db1cb65c3021d8105d04d1bb2b452f27c1c1976e"

const dposP5Profile = "8dd8e7bab4efbf02638f72ee1399fc659e89da2c8cb8c602c6bb49b81d0f3eae"

const b08ServiceRunRoot = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b08/native-01"
const b08DescriptorSchema = "cec-network-dpos-b08-synthetic-local-v1"
const b08Profile = "ffe42213be2fae2797a55b6e165cb07c4fc0ce4a328c058c68ca0b6de51f7de3"

const b07ServiceRunRoot = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b07/service-01"
const b07DescriptorSchema = "cec-network-dpos-b07-service-local-v1"

func continuityDescriptor(schema string) bool {
	return schema == continuityDescriptorSchema || schema == b07DescriptorSchema || schema == b08DescriptorSchema
}

const continuityDescriptorSchema = "cec-network-dpos-b03-authority-continuity-local-v1"
const continuityProfile = "144da3014a12d00bd66aca7c57909c9ec0a857a398de04a856da060e2997ff55"
const continuityGenesisPopSchema = "cec-dpos-b03-authority-continuity-genesis-pop-v1"
const lifecycleDescriptorSchema = "cec-network-dpos-b01-native-lifecycle-local-v1"
const lifecycleProfile = "91694d0e6b5a4fc1a0d616b36b705376fab7c1b0538ea5a33573bb4af9511a31"
const lifecycleGenesisPopSchema = "cec-dpos-b01-native-lifecycle-genesis-pop-v1"

func operationalDescriptor(schema string) bool {
	return schema == operationalDescriptorSchema || schema == lifecycleDescriptorSchema || continuityDescriptor(schema)
}
func operationalPossession(schema string) bool {
	return schema == operationalGenesisPopSchema || schema == lifecycleGenesisPopSchema || schema == continuityGenesisPopSchema || schema == continuityLivePopSchema
}

const operationalDescriptorSchema = "cec-network-dpos-s08-operational-entry-local-v1"
const operationalProfile = "c2e56a2695836bb25757fbcefd557ee0b62bbad1f32b9e3348054736772a911c"
const operationalGenesisPopSchema = "cec-s08-operational-entry-genesis-pop-v1"

const dposP3Profile = "0ddd97fbfb11ce121cddf39900987fe31024545a4d3ae506cff39c41afee0654"

type dposP3DescriptorData struct {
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

func readDposP3Descriptor(genesis *types.GenesisDoc, config string) (*dposP3DescriptorData, error) {
	if genesis == nil {
		return nil, errors.New("P3 missing genesis")
	}
	var wrapper struct {
		Schema     string `json:"schema_version"`
		Descriptor string `json:"network_descriptor_hex"`
		Genesis    string `json:"nam_genesis_hex"`
		Config     string `json:"config_hash_hex"`
	}
	// Ordinary non-CEC app state retains its static validation path. A CEC
	// wrapper or descriptor encoding failure cannot erase the profile selector.
	if json.Unmarshal(genesis.AppState, &wrapper) != nil {
		return nil, errors.New("frozen descriptor wrapper encoding")
	}
	if wrapper.Descriptor == "" && wrapper.Schema != "cec-engine-app-state-nam-v1" {
		return nil, nil
	}
	raw, err := hex.DecodeString(wrapper.Descriptor)
	if err != nil {
		return nil, errors.New("frozen descriptor hex encoding")
	}
	var selector struct {
		Schema string `json:"schema_version"`
	}
	if json.Unmarshal(raw, &selector) != nil {
		return nil, errors.New("frozen descriptor selector encoding")
	}
	if strings.HasPrefix(selector.Schema, "cec-network-swaps-s18-") && selector.Schema != "cec-network-swaps-s18-local-v1" {
		return nil, errors.New("unsupported swaps S18 descriptor refused")
	}
	if strings.HasPrefix(selector.Schema, "cec-network-swaps-s09-") && selector.Schema != "cec-network-swaps-s09-local-v1" {
		return nil, errors.New("unsupported swaps S09 descriptor refused")
	}
	if strings.HasPrefix(selector.Schema, "cec-network-swaps-s08-") && selector.Schema != "cec-network-swaps-s08-local-v1" {
		return nil, errors.New("unsupported swaps S08 descriptor refused")
	}
	if strings.HasPrefix(selector.Schema, "cec-network-swaps-s07-") && selector.Schema != "cec-network-swaps-s07-local-v1" {
		return nil, errors.New("unsupported swaps S07 descriptor refused")
	}
	if strings.HasPrefix(selector.Schema, "cec-network-swaps-s06-") && selector.Schema != "cec-network-swaps-s06-local-v1" {
		return nil, errors.New("unsupported S06 descriptor refused")
	}
	if strings.HasPrefix(selector.Schema, "cec-network-swaps-s05-") && selector.Schema != "cec-network-swaps-s05-local-v1" {
		return nil, errors.New("unsupported S05 descriptor refused")
	}
	if strings.HasPrefix(selector.Schema, "cec-network-swaps-s04-") && selector.Schema != "cec-network-swaps-s04-local-v1" {
		return nil, errors.New("unsupported S04 descriptor refused")
	}
	if selector.Schema == "cec-network-dpos-s06-local-v1" || selector.Schema == "cec-network-dpos-s06-local-v2" {
		return nil, errors.New("retired S06 descriptor refused")
	}
	if strings.HasPrefix(selector.Schema, "cec-network-dpos-s07-") && selector.Schema != "cec-network-dpos-s07-core-v1" {
		return nil, errors.New("unsupported S07 descriptor refused")
	}
	if strings.HasPrefix(selector.Schema, "cec-network-dpos-b08-") && selector.Schema != b08DescriptorSchema {
		return nil, errors.New("unsupported B08 native descriptor refused")
	}
	if strings.HasPrefix(selector.Schema, "cec-network-dpos-b07-") && selector.Schema != b07DescriptorSchema {
		return nil, errors.New("unsupported B07 native descriptor refused")
	}
	if strings.HasPrefix(selector.Schema, "cec-network-dpos-b03-") && !continuityDescriptor(selector.Schema) {
		return nil, errors.New("unsupported B03 native descriptor refused")
	}
	if strings.HasPrefix(selector.Schema, "cec-network-dpos-b01-") && selector.Schema != lifecycleDescriptorSchema {
		return nil, errors.New("unsupported B01 native descriptor refused")
	}
	if strings.HasPrefix(selector.Schema, "cec-network-dpos-s08-") && selector.Schema != operationalDescriptorSchema {
		return nil, errors.New("unsupported S08 native descriptor refused")
	}
	if !operationalDescriptor(selector.Schema) && selector.Schema != "cec-network-dpos-s05-p3-local-v1" && selector.Schema != "cec-network-dpos-s05-p5-local-v1" && selector.Schema != "cec-network-dpos-s05-p6-local-v1" && selector.Schema != "cec-network-dpos-s05-p7-local-v1" && selector.Schema != "cec-network-dpos-s05-p9-local-v1" && selector.Schema != "cec-network-dpos-s05-p10-local-v1" && selector.Schema != "cec-network-dpos-s05-p11-local-v1" && selector.Schema != "cec-network-nam-s10-local-v1" && selector.Schema != "cec-network-nam-s12-local-v1" && selector.Schema != "cec-network-dpos-s06-local-v3" && selector.Schema != "cec-network-swaps-s04-local-v1" && selector.Schema != "cec-network-dpos-s07-core-v1" && selector.Schema != "cec-network-swaps-s05-local-v1" && selector.Schema != "cec-network-swaps-s06-local-v1" && selector.Schema != "cec-network-swaps-s08-local-v1" && selector.Schema != "cec-network-swaps-s07-local-v1" && selector.Schema != "cec-network-swaps-s09-local-v1" && selector.Schema != "cec-network-swaps-s18-local-v1" {
		var crossed struct {
			Staking struct {
				Profile string `json:"local_profile_hex"`
			} `json:"staking"`
		}
		if json.Unmarshal(raw, &crossed) == nil && (crossed.Staking.Profile == operationalProfile || crossed.Staking.Profile == lifecycleProfile || crossed.Staking.Profile == continuityProfile || crossed.Staking.Profile == b08Profile || crossed.Staking.Profile == swapsS09Profile || crossed.Staking.Profile == swapsS18Profile) {
			return nil, errors.New("crossed frozen profile refused")

		}
		return nil, nil
	}
	profile := dposP3Profile
	if selector.Schema == b08DescriptorSchema {
		profile = b08Profile
	} else if continuityDescriptor(selector.Schema) {
		profile = continuityProfile
	} else if selector.Schema == lifecycleDescriptorSchema {
		profile = lifecycleProfile
	} else if selector.Schema == operationalDescriptorSchema {
		profile = operationalProfile
	} else if selector.Schema == "cec-network-dpos-s07-core-v1" {
		profile = dposS07Profile
	} else if selector.Schema == "cec-network-swaps-s18-local-v1" {
		profile = swapsS18Profile
	} else if selector.Schema == "cec-network-swaps-s09-local-v1" {
		profile = swapsS09Profile
	} else if selector.Schema == "cec-network-swaps-s08-local-v1" {
		profile = swapsS08Profile
	} else if selector.Schema == "cec-network-swaps-s07-local-v1" {
		profile = swapsS07Profile
	} else if selector.Schema == "cec-network-swaps-s06-local-v1" {
		profile = swapsS06Profile
	} else if selector.Schema == "cec-network-swaps-s05-local-v1" {
		profile = swapsS05Profile
	} else if selector.Schema == "cec-network-swaps-s04-local-v1" {
		profile = swapsS04Profile
	} else if selector.Schema == "cec-network-dpos-s06-local-v3" {
		profile = dposS06Profile
	} else if selector.Schema == "cec-network-nam-s12-local-v1" {
		profile = namS12Profile
	} else if selector.Schema == "cec-network-nam-s10-local-v1" {
		profile = namS10Profile
	} else if selector.Schema == "cec-network-dpos-s05-p11-local-v1" {
		profile = dposP11Profile
	} else if selector.Schema == "cec-network-dpos-s05-p10-local-v1" {
		profile = dposP10Profile
	} else if selector.Schema == "cec-network-dpos-s05-p9-local-v1" {
		profile = dposP9Profile
	} else if selector.Schema == "cec-network-dpos-s05-p7-local-v1" {
		profile = dposP7Profile
	} else if selector.Schema == "cec-network-dpos-s05-p6-local-v1" {
		profile = dposP6Profile
	} else if selector.Schema == "cec-network-dpos-s05-p5-local-v1" {
		profile = dposP5Profile
	}
	refused := errors.New("fixed-four frozen descriptor refused")
	if strictJSON(genesis.AppState, &wrapper) != nil || wrapper.Schema != "cec-engine-app-state-nam-v1" ||
		wrapper.Config != config || !lowerHex(config, 32) || genesis.ChainID != "cec0-"+config[:40] ||
		len(raw) > 1024*1024 || !lowerHex(wrapper.Descriptor, len(raw)) || len(wrapper.Genesis) == 0 || !lowerHex(wrapper.Genesis, len(wrapper.Genesis)/2) {
		return nil, refused
	}
	var descriptor dposP3DescriptorData
	if strictJSON(raw, &descriptor) != nil || descriptor.Staking.Profile != profile || descriptor.Staking.Initial != 1 ||
		!lowerHex(descriptor.Genesis, 32) || !lowerHex(descriptor.Profile, 32) || len(descriptor.Roster) != 4 || len(genesis.Validators) != 4 {
		return nil, refused
	}
	if descriptor.Schema == "cec-network-dpos-s06-local-v3" || descriptor.Schema == "cec-network-dpos-s07-core-v1" || operationalDescriptor(descriptor.Schema) {
		unit := descriptor.Staking.Trust / 5
		if unit == 0 || unit > 86400 || descriptor.Staking.Trust != unit*5 || descriptor.Staking.Evidence != unit*6 || descriptor.Staking.Unbonding != unit*7 {
			return nil, refused
		}
	}
	if descriptor.Schema == b08DescriptorSchema && descriptor.Staking.Minimum != 10 {
		return nil, refused
	}
	keys, financial, peers := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, member := range descriptor.Roster {
		if !lowerHex(member.Consensus, 32) || !lowerHex(member.CEC, 32) || member.Peer == "" || keys[member.Consensus] || financial[member.CEC] || peers[member.Peer] {
			return nil, refused
		}
		keys[member.Consensus], financial[member.CEC], peers[member.Peer] = true, true, true
	}
	seen := map[string]bool{}
	total := int64(0)
	for _, validator := range genesis.Validators {
		if validator.PubKey == nil || validator.PubKey.Type() != "ed25519" || len(validator.PubKey.Bytes()) != 32 {
			return nil, refused
		}
		key := hex.EncodeToString(validator.PubKey.Bytes())
		if !keys[key] || seen[key] || validator.Power <= 0 || validator.Power > types.MaxTotalVotingPower || total > types.MaxTotalVotingPower-validator.Power ||
			(len(validator.Address) != 0 && !bytes.Equal(validator.Address, validator.PubKey.Address())) {
			return nil, refused
		}
		seen[key], total = true, total+validator.Power
	}
	return &descriptor, nil
}

func dposP3Descriptor(genesis *types.GenesisDoc, config string) (bool, error) {
	descriptor, err := readDposP3Descriptor(genesis, config)
	return descriptor != nil, err
}

func dposP3SyncKeys(genesis *types.GenesisDoc, bound binding, id identity, possession *genesisPopRequest, result *genesisPopResult) (map[string]bool, error) {
	descriptor, err := readDposP3Descriptor(genesis, bound.CECConfigHash)
	if err != nil || descriptor == nil {
		if err == nil && possession != nil && (operationalPossession(possession.Schema) || possession.Schema == "cec-swaps-s04-genesis-pop-v1" || possession.Schema == "cec-swaps-s05-genesis-pop-v1" || possession.Schema == "cec-swaps-s06-genesis-pop-v1" || possession.Schema == "cec-swaps-s18-genesis-pop-v1" || possession.Schema == "cec-swaps-s09-genesis-pop-v1" || possession.Schema == "cec-swaps-s08-genesis-pop-v1" || possession.Schema == "cec-swaps-s07-genesis-pop-v1") {
			return nil, errors.New("swaps possession requires its exact descriptor")
		}
		return nil, err
	}
	if continuityDescriptor(descriptor.Schema) && bound.ValidatorIndex == -1 {
		return continuityEnrolledSyncKeys(genesis, descriptor, bound, id, possession, result)
	}
	schema := "cec-dpos-s05-p3-genesis-pop-v1"
	if continuityDescriptor(descriptor.Schema) {
		schema = continuityGenesisPopSchema
	} else if descriptor.Schema == lifecycleDescriptorSchema {
		schema = lifecycleGenesisPopSchema
	} else if descriptor.Schema == operationalDescriptorSchema {
		schema = operationalGenesisPopSchema
	} else if descriptor.Schema == "cec-network-dpos-s07-core-v1" {
		schema = "cec-s07-h01-genesis-pop-v1"
	} else if descriptor.Schema == "cec-network-swaps-s18-local-v1" {
		schema = "cec-swaps-s18-genesis-pop-v1"
	} else if descriptor.Schema == "cec-network-swaps-s09-local-v1" {
		schema = "cec-swaps-s09-genesis-pop-v1"
	} else if descriptor.Schema == "cec-network-swaps-s08-local-v1" {
		schema = "cec-swaps-s08-genesis-pop-v1"
	} else if descriptor.Schema == "cec-network-swaps-s07-local-v1" {
		schema = "cec-swaps-s07-genesis-pop-v1"
	} else if descriptor.Schema == "cec-network-swaps-s06-local-v1" {
		schema = "cec-swaps-s06-genesis-pop-v1"
	} else if descriptor.Schema == "cec-network-swaps-s05-local-v1" {
		schema = "cec-swaps-s05-genesis-pop-v1"
	} else if descriptor.Schema == "cec-network-swaps-s04-local-v1" {
		schema = "cec-swaps-s04-genesis-pop-v1"
	} else if descriptor.Schema == "cec-network-dpos-s06-local-v3" {
		schema = "cec-dpos-s06-genesis-pop-v1"
	} else if descriptor.Schema == "cec-network-nam-s12-local-v1" {
		schema = "cec-nam-s12-genesis-pop-v1"
	} else if descriptor.Schema == "cec-network-nam-s10-local-v1" {
		schema = "cec-nam-s10-genesis-pop-v1"
	} else if descriptor.Schema == "cec-network-dpos-s05-p11-local-v1" {
		schema = "cec-dpos-s05-p11-genesis-pop-v1"
	} else if descriptor.Schema == "cec-network-dpos-s05-p10-local-v1" {
		schema = "cec-dpos-s05-p10-genesis-pop-v1"
	} else if descriptor.Schema == "cec-network-dpos-s05-p9-local-v1" {
		schema = "cec-dpos-s05-p9-genesis-pop-v1"
	} else if descriptor.Schema == "cec-network-dpos-s05-p7-local-v1" {
		schema = "cec-dpos-s05-p7-genesis-pop-v1"
	} else if descriptor.Schema == "cec-network-dpos-s05-p6-local-v1" {
		schema = "cec-dpos-s05-p6-genesis-pop-v1"
	} else if descriptor.Schema == "cec-network-dpos-s05-p5-local-v1" {
		schema = "cec-dpos-s05-p5-genesis-pop-v1"
	}
	refused := errors.New("fixed-four retained possession refused")
	if bound.ChainID != genesis.ChainID || possession == nil || result == nil || possession.Schema != schema ||
		result.Schema != genesisPopResultSchema(possession.Schema) || result.PublicKey != id.PublicKey || result.Context != possession.Context {
		return nil, refused
	}
	message, err := genesisPopMessage(*possession, id.PublicKey)
	request, _ := json.Marshal(possession)
	signature, decodeErr := hex.DecodeString(result.Signature)
	public, keyErr := hex.DecodeString(id.PublicKey)
	keys := map[string]bool{}
	for _, member := range descriptor.Roster {
		key, _ := hex.DecodeString(member.Consensus)
		keys[string(key)] = true
	}
	if err != nil || decodeErr != nil || keyErr != nil || len(public) != ed25519.PublicKeySize || !keys[string(public)] || result.RequestSHA256 != sha(request) ||
		!ed25519.Verify(public, message, signature) {
		return nil, refused
	}
	return keys, nil
}

func (c *nativeSyncControl) validP3Set(set *types.ValidatorSet) bool {
	if len(c.p3Keys) != 4 || set == nil || (len(set.Validators) != len(c.p3Keys) && !(c.s06 && len(set.Validators) == 3) && !(c.s07 && len(set.Validators) >= 1 && len(set.Validators) <= 4)) || set.ValidateBasic() != nil {
		return false
	}
	seen := map[string]bool{}
	total := int64(0)
	for _, validator := range set.Validators {
		if validator.PubKey == nil || validator.PubKey.Type() != "ed25519" || !bytes.Equal(validator.Address, validator.PubKey.Address()) {
			return false
		}
		key := string(validator.PubKey.Bytes())
		if !c.p3Keys[key] || seen[key] || validator.VotingPower <= 0 || validator.VotingPower > types.MaxTotalVotingPower || total > types.MaxTotalVotingPower-validator.VotingPower {
			return false
		}
		seen[key], total = true, total+validator.VotingPower
	}
	return true
}

// The S06 selector permits one removal from the original four slots. Adjacent
// native sets may reweight or remove once; a removed key cannot return.
func (c *nativeSyncControl) validS06Transition(old, target *types.ValidatorSet) bool {
	if !c.validP3Set(old) || !c.validP3Set(target) || len(target.Validators) > len(old.Validators) {
		return false
	}
	keys := map[string]bool{}
	for _, validator := range old.Validators {
		keys[string(validator.PubKey.Bytes())] = true
	}
	for _, validator := range target.Validators {
		if !keys[string(validator.PubKey.Bytes())] {
			return false
		}
	}
	return true
}
