package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cfg "github.com/cometbft/cometbft/config"
	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/libs/log"
	"github.com/cometbft/cometbft/types"
)

func TestDposP3FullStateReweightAndNonFirstRefusal(t *testing.T) {
	fixture := syncNativeFixture(t, 4)
	c := fixture.control
	c.p3Keys = map[string]bool{}
	for _, validator := range fixture.state.Validators.Validators {
		c.p3Keys[string(validator.PubKey.Bytes())] = true
	}
	reweight := func(weights []int64) *types.ValidatorSet {
		validators := make([]*types.Validator, 4)
		for i, validator := range fixture.state.Validators.Validators {
			validators[i] = types.NewValidator(validator.PubKey, weights[i])
		}
		return types.NewValidatorSet(validators)
	}
	fixture.state.Validators = reweight([]int64{40, 30, 20, 10})
	fixture.state.NextValidators = reweight([]int64{10, 70, 10, 10})
	if !c.validState(fixture.state) {
		t.Fatal("fixed members under changing power refused")
	}
	header := fixture.header
	header.ValidatorsHash, header.NextValidatorsHash = fixture.state.Validators.Hash(), fixture.state.NextValidators.Hash()
	signed := fixture.signed(t, header)
	if !c.verifyHint(fixture.state, syncCommitJSON(t, signed), fixture.now.Add(time.Second)) {
		t.Fatal("full weighted native signature verification refused")
	}
	signed.Commit.Signatures[3].Signature[0] ^= 1
	if c.verifyHint(fixture.state, syncCommitJSON(t, signed), fixture.now.Add(time.Second)) {
		t.Fatal("non-first signature accepted after quorum")
	}
	for _, target := range []*types.ValidatorSet{fixture.state.Validators, fixture.state.NextValidators, fixture.state.LastValidators} {
		old := target.Validators[3]
		target.Validators[3] = target.Validators[2]
		if c.validState(fixture.state) {
			t.Fatal("duplicated non-first identity accepted")
		}
		target.Validators[3] = old
		oldPower := old.VotingPower
		old.VotingPower = 0
		if c.validState(fixture.state) {
			t.Fatal("non-first zero power accepted")
		}
		old.VotingPower = oldPower
	}
}

func TestDposP3PossessionJournalReopenAndIndex(t *testing.T) {
	options, request := genesisPopFixture(t)
	request.Schema = "cec-dpos-s05-p3-genesis-pop-v1"
	request.Registration.Metadata = "CEC DPoS S05 P3 isolated development"
	request.Registration.InitialCommission = 250000
	request.Registration.Commission = 250000
	request.Registration.MaximumCommission = 1000000
	result, err := signGenesisPop(options.Home, options.GuardDirectory, request)
	if err != nil || result.Schema != "cec-dpos-s05-p3-genesis-pop-result-v1" {
		t.Fatal("P3 possession refused", err)
	}
	g, err := openGuard(options.Home, options.GuardDirectory, true)
	if err != nil {
		t.Fatal("P3 journal reopen refused", err)
	}
	defer g.Close()
	// The static initial index is intentionally not a dynamic signing identity.
	g.bound = &binding{ValidatorIndex: 0}
	for index := int32(0); index < 4; index++ {
		if !g.validVoteIndex(index) {
			t.Fatal("valid reweighted index refused")
		}
	}
	for _, index := range []int32{-1, 4} {
		if g.validVoteIndex(index) {
			t.Fatal("out-of-set index accepted")
		}
	}
	if g.genesisPopResult == nil || *g.genesisPopResult != result {
		t.Fatal("retained possession changed on reopen")
	}
	raw, _ := json.Marshal(request)
	if _, err = decodeGenesisPop(bytes.Replace(raw, []byte(`"commission":250000`), []byte(`"commission":null`), 1)); err == nil {
		t.Fatal("null commission accepted")
	}
	public, _ := hex.DecodeString(result.PublicKey)
	if len(public) != 32 {
		t.Fatal("P3 public key malformed")
	}
	request.Registration.MaximumCommission = 1000001
	if _, err = genesisPopMessage(request, request.Registration.Consensus); err == nil {
		t.Fatal("out of range commission accepted")
	}
	request.Schema = "cec-dpos-i5-genesis-pop-v1"
	request.Registration.MaximumCommission = 1000000
	request.Registration.Metadata = "CEC DPoS I5 isolated development"
	if _, err = genesisPopMessage(request, request.Registration.Consensus); err == nil {
		t.Fatal("P3 rates widened I5")
	}
}

func TestDposP3FrozenDescriptorRequiresEveryKeyAndOriginalPossession(t *testing.T) {
	options, request := genesisPopFixture(t)
	request.Schema = "cec-dpos-s05-p3-genesis-pop-v1"
	request.Registration.Metadata = "CEC DPoS S05 P3 isolated development"
	request.Registration.InitialCommission = 500000
	request.Registration.Commission = 500000
	request.Registration.MaximumCommission = 1000000
	result, err := signGenesisPop(options.Home, options.GuardDirectory, request)
	if err != nil {
		t.Fatal(err)
	}
	fixture := syncNativeFixture(t, 4)
	public, _ := hex.DecodeString(result.PublicKey)
	validators := make([]types.GenesisValidator, 0, 4)
	roster := make([]map[string]string, 0, 4)
	for i, validator := range fixture.state.Validators.Validators {
		key := validator.PubKey
		if i == 0 {
			key = ed25519.PubKey(public)
		}
		validators = append(validators, types.GenesisValidator{PubKey: key, Power: int64(40 - 10*i)})
		roster = append(roster, map[string]string{"cec_public_key_hex": fmt.Sprintf("%064x", i+1), "comet_public_key_hex": hex.EncodeToString(key.Bytes()), "transport_peer_id": fmt.Sprintf("component-%d", i)})
	}
	config := strings.Repeat("02", 32)
	descriptor := map[string]interface{}{"schema_version": "cec-network-dpos-s05-p3-local-v1", "genesis_artifact": strings.Repeat("03", 32), "profile_id": strings.Repeat("04", 32), "consensus_limits": map[string]interface{}{}, "resource_policy": map[string]interface{}{}, "roster": roster,
		"staking": map[string]interface{}{"initial_height": 1, "protocol_minimum": 1000000, "trust_seconds": 300, "evidence_seconds": 360, "unbonding_seconds": 420, "local_profile_hex": dposP3Profile}}
	genesis := types.GenesisDoc{ChainID: "cec0-" + config[:40], InitialHeight: 1, Validators: validators}
	setApp := func() {
		raw, _ := json.Marshal(descriptor)
		genesis.AppState = syncEncodeTest(t, map[string]interface{}{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(raw), "nam_genesis_hex": "00", "config_hash_hex": config})
	}
	setApp()
	id := identity{PublicKey: result.PublicKey}
	bound := binding{CECConfigHash: config, ChainID: genesis.ChainID}
	keys, err := dposP3SyncKeys(&genesis, bound, id, &request, &result)
	if err != nil || len(keys) != 4 {
		t.Fatal("complete P3 context refused", err)
	}
	if _, err = dposP3SyncKeys(&genesis, bound, id, nil, nil); err == nil {
		t.Fatal("missing private possession accepted")
	}
	saved := roster[3]["comet_public_key_hex"]
	roster[3]["comet_public_key_hex"] = roster[2]["comet_public_key_hex"]
	setApp()
	if _, err = dposP3SyncKeys(&genesis, bound, id, &request, &result); err == nil {
		t.Fatal("duplicated non-first member accepted")
	}
	roster[3]["comet_public_key_hex"] = saved
	setApp()
	genesis.Validators[3].Power = 0
	if _, err = dposP3SyncKeys(&genesis, bound, id, &request, &result); err == nil {
		t.Fatal("non-first zero initial power accepted")
	}
}

func TestDposP5FrozenDescriptorRequiresEveryKeyAndOriginalPossession(t *testing.T) {
	options, request := genesisPopFixture(t)
	request.Schema = "cec-dpos-s05-p5-genesis-pop-v1"
	request.Registration.Metadata = "CEC DPoS S05 P5 isolated development"
	request.Registration.InitialCommission = 500000
	request.Registration.Commission = 500000
	request.Registration.MaximumCommission = 1000000
	result, err := signGenesisPop(options.Home, options.GuardDirectory, request)
	if err != nil {
		t.Fatal(err)
	}
	fixture := syncNativeFixture(t, 4)
	public, _ := hex.DecodeString(result.PublicKey)
	validators := make([]types.GenesisValidator, 0, 4)
	roster := make([]map[string]string, 0, 4)
	for i, validator := range fixture.state.Validators.Validators {
		key := validator.PubKey
		if i == 0 {
			key = ed25519.PubKey(public)
		}
		validators = append(validators, types.GenesisValidator{PubKey: key, Power: int64(40 - 10*i)})
		roster = append(roster, map[string]string{"cec_public_key_hex": fmt.Sprintf("%064x", i+1), "comet_public_key_hex": hex.EncodeToString(key.Bytes()), "transport_peer_id": fmt.Sprintf("component-%d", i)})
	}
	config := strings.Repeat("02", 32)
	descriptor := map[string]interface{}{"schema_version": "cec-network-dpos-s05-p5-local-v1", "genesis_artifact": strings.Repeat("03", 32), "profile_id": strings.Repeat("04", 32), "consensus_limits": map[string]interface{}{}, "resource_policy": map[string]interface{}{}, "roster": roster,
		"staking": map[string]interface{}{"initial_height": 1, "protocol_minimum": 1000000, "trust_seconds": 300, "evidence_seconds": 360, "unbonding_seconds": 420, "local_profile_hex": dposP5Profile}}
	genesis := types.GenesisDoc{ChainID: "cec0-" + config[:40], InitialHeight: 1, Validators: validators}
	setApp := func() {
		raw, _ := json.Marshal(descriptor)
		genesis.AppState = syncEncodeTest(t, map[string]interface{}{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(raw), "nam_genesis_hex": "00", "config_hash_hex": config})
	}
	setApp()
	id := identity{PublicKey: result.PublicKey}
	bound := binding{CECConfigHash: config, ChainID: genesis.ChainID}
	keys, err := dposP3SyncKeys(&genesis, bound, id, &request, &result)
	if err != nil || len(keys) != 4 {
		t.Fatal("complete P5 context refused", err)
	}
	request.Schema = "cec-dpos-s05-p3-genesis-pop-v1"
	if _, err = dposP3SyncKeys(&genesis, bound, id, &request, &result); err == nil {
		t.Fatal("P3 possession cannot open P5")
	}
	request.Schema = "cec-dpos-s05-p5-genesis-pop-v1"
	descriptor["staking"].(map[string]interface{})["local_profile_hex"] = dposP3Profile
	setApp()
	if _, err = dposP3SyncKeys(&genesis, bound, id, &request, &result); err == nil {
		t.Fatal("P3 rules cannot open P5")
	}
	descriptor["staking"].(map[string]interface{})["local_profile_hex"] = dposP5Profile
	setApp()
	if _, err = dposP3SyncKeys(&genesis, bound, id, nil, nil); err == nil {
		t.Fatal("missing private possession accepted")
	}
	saved := roster[3]["comet_public_key_hex"]
	roster[3]["comet_public_key_hex"] = roster[2]["comet_public_key_hex"]
	setApp()
	if _, err = dposP3SyncKeys(&genesis, bound, id, &request, &result); err == nil {
		t.Fatal("duplicated non-first member accepted")
	}
	roster[3]["comet_public_key_hex"] = saved
	setApp()
	genesis.Validators[3].Power = 0
	if _, err = dposP3SyncKeys(&genesis, bound, id, &request, &result); err == nil {
		t.Fatal("non-first zero initial power accepted")
	}
}

func TestDposP6FrozenDescriptorRequiresEveryKeyAndOriginalPossession(t *testing.T) {
	options, request := genesisPopFixture(t)
	request.Schema = "cec-dpos-s05-p6-genesis-pop-v1"
	request.Registration.Metadata = "CEC DPoS S05 P6 isolated development"
	request.Registration.InitialCommission = 500000
	request.Registration.Commission = 500000
	request.Registration.MaximumCommission = 1000000
	result, err := signGenesisPop(options.Home, options.GuardDirectory, request)
	if err != nil {
		t.Fatal(err)
	}
	fixture := syncNativeFixture(t, 4)
	public, _ := hex.DecodeString(result.PublicKey)
	validators := make([]types.GenesisValidator, 0, 4)
	roster := make([]map[string]string, 0, 4)
	for i, validator := range fixture.state.Validators.Validators {
		key := validator.PubKey
		if i == 0 {
			key = ed25519.PubKey(public)
		}
		validators = append(validators, types.GenesisValidator{PubKey: key, Power: int64(40 - 10*i)})
		roster = append(roster, map[string]string{"cec_public_key_hex": fmt.Sprintf("%064x", i+1), "comet_public_key_hex": hex.EncodeToString(key.Bytes()), "transport_peer_id": fmt.Sprintf("component-%d", i)})
	}
	config := strings.Repeat("02", 32)
	descriptor := map[string]interface{}{"schema_version": "cec-network-dpos-s05-p6-local-v1", "genesis_artifact": strings.Repeat("03", 32), "profile_id": strings.Repeat("04", 32), "consensus_limits": map[string]interface{}{}, "resource_policy": map[string]interface{}{}, "roster": roster,
		"staking": map[string]interface{}{"initial_height": 1, "protocol_minimum": 1000000, "trust_seconds": 300, "evidence_seconds": 360, "unbonding_seconds": 420, "local_profile_hex": dposP6Profile}}
	genesis := types.GenesisDoc{ChainID: "cec0-" + config[:40], InitialHeight: 1, Validators: validators}
	setApp := func() {
		raw, _ := json.Marshal(descriptor)
		genesis.AppState = syncEncodeTest(t, map[string]interface{}{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(raw), "nam_genesis_hex": "00", "config_hash_hex": config})
	}
	setApp()
	id := identity{PublicKey: result.PublicKey}
	bound := binding{CECConfigHash: config, ChainID: genesis.ChainID}
	keys, err := dposP3SyncKeys(&genesis, bound, id, &request, &result)
	if err != nil || len(keys) != 4 {
		t.Fatal("complete P6 context refused", err)
	}
	request.Schema = "cec-dpos-s05-p5-genesis-pop-v1"
	if _, err = dposP3SyncKeys(&genesis, bound, id, &request, &result); err == nil {
		t.Fatal("P5 possession opened P6")
	}
	request.Schema = "cec-dpos-s05-p3-genesis-pop-v1"
	if _, err = dposP3SyncKeys(&genesis, bound, id, &request, &result); err == nil {
		t.Fatal("P3 possession cannot open P6")
	}
	request.Schema = "cec-dpos-s05-p6-genesis-pop-v1"
	descriptor["staking"].(map[string]interface{})["local_profile_hex"] = dposP3Profile
	setApp()
	if _, err = dposP3SyncKeys(&genesis, bound, id, &request, &result); err == nil {
		t.Fatal("P3 rules cannot open P6")
	}
	descriptor["staking"].(map[string]interface{})["local_profile_hex"] = dposP6Profile
	setApp()
	if _, err = dposP3SyncKeys(&genesis, bound, id, nil, nil); err == nil {
		t.Fatal("missing private possession accepted")
	}
	saved := roster[3]["comet_public_key_hex"]
	roster[3]["comet_public_key_hex"] = roster[2]["comet_public_key_hex"]
	setApp()
	if _, err = dposP3SyncKeys(&genesis, bound, id, &request, &result); err == nil {
		t.Fatal("duplicated non-first member accepted")
	}
	roster[3]["comet_public_key_hex"] = saved
	setApp()
	genesis.Validators[3].Power = 0
	if _, err = dposP3SyncKeys(&genesis, bound, id, &request, &result); err == nil {
		t.Fatal("non-first zero initial power accepted")
	}
}

func testDposLaterFrozenDescriptor(t *testing.T, slice, profile string) {
	t.Helper()
	options, request := genesisPopFixture(t)
	request.Schema = "cec-dpos-s05-" + slice + "-genesis-pop-v1"
	request.Registration.Metadata = "CEC DPoS S05 " + strings.ToUpper(slice) + " isolated development"
	if slice == "s10" || slice == "s12" {
		request.Schema = "cec-nam-" + slice + "-genesis-pop-v1"
		request.Registration.Metadata = "CEC NAM " + strings.ToUpper(slice) + " isolated development"
	}
	if slice == "s04" || slice == "s05" || slice == "swaps-s06" || slice == "swaps-s08" || slice == "swaps-s07" || slice == "swaps-s09" || slice == "swaps-s18" {
		request.Schema = "cec-swaps-" + strings.TrimPrefix(slice, "swaps-") + "-genesis-pop-v1"
		request.Registration.Metadata = "CEC SWAPS " + strings.ToUpper(strings.TrimPrefix(slice, "swaps-")) + " isolated development"
	}
	if slice == "s06" {
		request.Schema = "cec-dpos-s06-genesis-pop-v1"
		request.Registration.Metadata = "CEC DPoS S06 isolated development"
	}
	request.Registration.InitialCommission = 333333
	request.Registration.Commission = 333333
	request.Registration.MaximumCommission = 1000000
	result, err := signGenesisPop(options.Home, options.GuardDirectory, request)
	if err != nil {
		t.Fatal(err)
	}
	fixture := syncNativeFixture(t, 4)
	public, _ := hex.DecodeString(result.PublicKey)
	validators := make([]types.GenesisValidator, 0, 4)
	roster := make([]map[string]string, 0, 4)
	for i, validator := range fixture.state.Validators.Validators {
		key := validator.PubKey
		if i == 0 {
			key = ed25519.PubKey(public)
		}
		validators = append(validators, types.GenesisValidator{PubKey: key, Power: int64(40 - 10*i)})
		roster = append(roster, map[string]string{"cec_public_key_hex": fmt.Sprintf("%064x", i+1), "comet_public_key_hex": hex.EncodeToString(key.Bytes()), "transport_peer_id": fmt.Sprintf("component-%d", i)})
	}
	config := strings.Repeat("02", 32)
	descriptor := map[string]interface{}{"schema_version": "cec-network-dpos-s05-" + slice + "-local-v1", "genesis_artifact": strings.Repeat("03", 32), "profile_id": strings.Repeat("04", 32), "consensus_limits": map[string]interface{}{}, "resource_policy": map[string]interface{}{}, "roster": roster,
		"staking": map[string]interface{}{"initial_height": 1, "protocol_minimum": 1000000, "trust_seconds": 300, "evidence_seconds": 360, "unbonding_seconds": 420, "local_profile_hex": profile}}
	if slice == "s10" || slice == "s12" {
		descriptor["schema_version"] = "cec-network-nam-" + slice + "-local-v1"
	}
	if slice == "s04" || slice == "s05" || slice == "swaps-s06" || slice == "swaps-s08" || slice == "swaps-s07" || slice == "swaps-s09" || slice == "swaps-s18" {
		descriptor["schema_version"] = "cec-network-swaps-" + strings.TrimPrefix(slice, "swaps-") + "-local-v1"
	}
	if slice == "s06" {
		descriptor["schema_version"] = "cec-network-dpos-s06-local-v3"
		staking := descriptor["staking"].(map[string]interface{})
		staking["trust_seconds"], staking["evidence_seconds"], staking["unbonding_seconds"] = 500, 600, 700
	}
	genesis := types.GenesisDoc{ChainID: "cec0-" + config[:40], InitialHeight: 1, Validators: validators}
	setApp := func() {
		raw, _ := json.Marshal(descriptor)
		genesis.AppState = syncEncodeTest(t, map[string]interface{}{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(raw), "nam_genesis_hex": "00", "config_hash_hex": config})
	}
	setApp()
	id := identity{PublicKey: result.PublicKey}
	bound := binding{CECConfigHash: config, ChainID: genesis.ChainID}
	keys, err := dposP3SyncKeys(&genesis, bound, id, &request, &result)
	if err != nil || len(keys) != 4 {
		t.Fatal("complete P7 context refused", err)
	}
	if slice == "s06" {
		staking := descriptor["staking"].(map[string]interface{})
		for _, retired := range []struct{ name, schema, profile string }{
			{"v1-schema", "cec-network-dpos-s06-local-v1", profile},
			{"v1-schema-and-profile", "cec-network-dpos-s06-local-v1", "3e0aa03c3fd76b91fe97a144402010cc493fe0a4402d93370c19fbd86af76217"},
			{"v2-schema", "cec-network-dpos-s06-local-v2", profile},
			{"v2-schema-and-profile", "cec-network-dpos-s06-local-v2", "e2d7f7284ff74637517ca71afc0c3a00b394a8030541659b592753df0f2b82b2"},
			{"v1-profile", "cec-network-dpos-s06-local-v3", "3e0aa03c3fd76b91fe97a144402010cc493fe0a4402d93370c19fbd86af76217"},
			{"v2-profile", "cec-network-dpos-s06-local-v3", "e2d7f7284ff74637517ca71afc0c3a00b394a8030541659b592753df0f2b82b2"},
		} {
			descriptor["schema_version"], staking["local_profile_hex"] = retired.schema, retired.profile
			setApp()
			if _, err = dposP3SyncKeys(&genesis, bound, id, &request, &result); err == nil {
				t.Fatal("retired S06 descriptor entered a fallback", retired.name)
			}
		}
		descriptor["schema_version"], staking["local_profile_hex"] = "cec-network-dpos-s06-local-v3", profile
		staking["evidence_seconds"] = 601
		setApp()
		if _, err = dposP3SyncKeys(&genesis, bound, id, &request, &result); err == nil {
			t.Fatal("S06 prospective clock ratio changed")
		}
		staking["evidence_seconds"] = 600
		setApp()
	}
	if slice == "s04" || slice == "s05" || slice == "swaps-s06" || slice == "swaps-s08" || slice == "swaps-s07" || slice == "swaps-s09" || slice == "swaps-s18" {
		request.Schema = "cec-dpos-s06-genesis-pop-v1"
		if _, err = dposP3SyncKeys(&genesis, bound, id, &request, &result); err == nil {
			t.Fatal("S06 possession opened S04")
		}
		other := "s04"
		if slice == "s04" {
			other = "s05"
		}
		request.Schema = "cec-swaps-" + other + "-genesis-pop-v1"
		if _, err = dposP3SyncKeys(&genesis, bound, id, &request, &result); err == nil {
			t.Fatal("crossed swaps possession opened another profile")
		}
		request.Schema = "cec-swaps-" + strings.TrimPrefix(slice, "swaps-") + "-genesis-pop-v1"
		rawDescriptor, _ := json.Marshal(descriptor)
		for _, appState := range []json.RawMessage{
			syncEncodeTest(t, map[string]interface{}{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(rawDescriptor), "nam_genesis_hex": 123, "config_hash_hex": config}),
			syncEncodeTest(t, map[string]interface{}{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString([]byte(`{"schema_version":"cec-network-swaps-` + strings.TrimPrefix(slice, "swaps-") + `-local-v1",`)), "nam_genesis_hex": "00", "config_hash_hex": config}),
			syncEncodeTest(t, map[string]interface{}{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": "not-hex", "nam_genesis_hex": "00", "config_hash_hex": config}),
			json.RawMessage(`{}`),
		} {
			genesis.AppState = appState
			if keys, err := dposP3SyncKeys(&genesis, bound, id, &request, &result); err == nil || keys != nil {
				t.Fatal("malformed/missing S04 descriptor entered static fallback")
			}
		}
		setApp()
		for _, schema := range []string{"cec-network-swaps-" + strings.TrimPrefix(slice, "swaps-") + "-local-v0", "cec-network-swaps-" + strings.TrimPrefix(slice, "swaps-") + "-local-v2"} {
			descriptor["schema_version"] = schema
			setApp()
			if value, err := readDposP3Descriptor(&genesis, config); err == nil || value != nil {
				t.Fatal("unsupported S04 version entered static fallback", schema)
			}
		}
		descriptor["schema_version"] = "cec-network-swaps-" + strings.TrimPrefix(slice, "swaps-") + "-local-v1"
		staking := descriptor["staking"].(map[string]interface{})
		staking["local_profile_hex"] = dposS06Profile
		setApp()
		if value, err := readDposP3Descriptor(&genesis, config); err == nil || value != nil {
			t.Fatal("crossed S04 descriptor entered static fallback")
		}
		if slice == "swaps-s06" {
			staking["local_profile_hex"] = "9a5fd3d60c65f13e1ed8e4eff30ac0f462492d0ae2d978fb857f1b7f5c5fcda1"
			setApp()
			if value, err := readDposP3Descriptor(&genesis, config); err == nil || value != nil {
				t.Fatal("retired 240-block swaps profile entered static fallback")
			}
		}
		if slice == "swaps-s09" || slice == "swaps-s18" {
			staking["local_profile_hex"] = profile
			setApp()
			for _, oldSlice := range []string{"s07", "s08", "s09"} {
				if "swaps-"+oldSlice == slice {
					continue
				}
				request.Schema = "cec-swaps-" + oldSlice + "-genesis-pop-v1"
				if _, err = dposP3SyncKeys(&genesis, bound, id, &request, &result); err == nil {
					t.Fatal("historical swaps possession opened S09")
				}
			}
			request.Schema = "cec-" + slice + "-genesis-pop-v1"
			descriptor["schema_version"] = "ordinary-static-descriptor"
			setApp()
			if value, err := readDposP3Descriptor(&genesis, config); err == nil || value != nil {
				t.Fatal("S09 profile entered static descriptor fallback")
			}
			descriptor["schema_version"] = "cec-network-" + slice + "-local-v1"
			for _, historical := range []struct{ schema, profile string }{
				{"cec-network-swaps-s07-local-v1", swapsS07Profile},
				{"cec-network-swaps-s08-local-v1", swapsS08Profile},
				{"cec-network-swaps-s09-local-v1", swapsS09Profile},
			} {
				if historical.profile == profile {
					continue
				}
				staking["local_profile_hex"] = historical.profile
				setApp()
				if value, err := readDposP3Descriptor(&genesis, config); err == nil || value != nil {
					t.Fatal("historical swaps profile opened S09 descriptor")
				}
				staking["local_profile_hex"] = profile
				descriptor["schema_version"] = historical.schema
				setApp()
				if value, err := readDposP3Descriptor(&genesis, config); err == nil || value != nil {
					t.Fatal("S09 profile opened historical swaps descriptor")
				}
				descriptor["schema_version"] = "cec-network-" + slice + "-local-v1"
			}
		}
		if slice == "swaps-s08" {
			staking["local_profile_hex"] = swapsS06Profile
			setApp()
			if value, err := readDposP3Descriptor(&genesis, config); err == nil || value != nil {
				t.Fatal("historical swaps S06 profile opened S07 descriptor")
			}
			staking["local_profile_hex"] = profile
			descriptor["schema_version"] = "cec-network-swaps-s06-local-v1"
			setApp()
			if value, err := readDposP3Descriptor(&genesis, config); err == nil || value != nil {
				t.Fatal("swaps S07 profile opened historical S06 descriptor")
			}
			descriptor["schema_version"] = "cec-network-swaps-s08-local-v1"
		} else if slice == "swaps-s07" {
			staking["local_profile_hex"] = swapsS06Profile
			setApp()
			if value, err := readDposP3Descriptor(&genesis, config); err == nil || value != nil {
				t.Fatal("historical swaps S06 profile opened S07 descriptor")
			}
			staking["local_profile_hex"] = profile
			descriptor["schema_version"] = "cec-network-swaps-s06-local-v1"
			setApp()
			if value, err := readDposP3Descriptor(&genesis, config); err == nil || value != nil {
				t.Fatal("swaps S07 profile opened historical S06 descriptor")
			}
			descriptor["schema_version"] = "cec-network-swaps-s07-local-v1"
		}
		staking["local_profile_hex"] = profile
		setApp()
	}
	request.Schema = "cec-dpos-s05-p7-genesis-pop-v1"
	if slice == "p9" || slice == "p10" || slice == "p11" || slice == "s10" || slice == "s12" || slice == "s06" || slice == "s04" || slice == "s05" || slice == "swaps-s06" || slice == "swaps-s08" || slice == "swaps-s07" || slice == "swaps-s09" || slice == "swaps-s18" {
		if _, err = dposP3SyncKeys(&genesis, bound, id, &request, &result); err == nil {
			t.Fatal("P7 possession opened later profile")
		}
	}
	if slice == "p11" {
		request.Schema = "cec-dpos-s05-p10-genesis-pop-v1"
		if _, err = dposP3SyncKeys(&genesis, bound, id, &request, &result); err == nil {
			t.Fatal("P10 possession opened P11")
		}
	}
	if slice == "s12" {
		request.Schema = "cec-nam-s10-genesis-pop-v1"
		if _, err = dposP3SyncKeys(&genesis, bound, id, &request, &result); err == nil {
			t.Fatal("S10 possession opened S12")
		}
	}
	request.Schema = "cec-dpos-s05-p5-genesis-pop-v1"
	if _, err = dposP3SyncKeys(&genesis, bound, id, &request, &result); err == nil {
		t.Fatal("P5 possession opened P7")
	}
	request.Schema = "cec-dpos-s05-p3-genesis-pop-v1"
	if _, err = dposP3SyncKeys(&genesis, bound, id, &request, &result); err == nil {
		t.Fatal("P3 possession cannot open P7")
	}
	request.Schema = "cec-dpos-s05-" + slice + "-genesis-pop-v1"
	if slice == "s10" || slice == "s12" {
		request.Schema = "cec-nam-" + slice + "-genesis-pop-v1"
	}
	if slice == "s04" || slice == "s05" || slice == "swaps-s06" || slice == "swaps-s08" || slice == "swaps-s07" || slice == "swaps-s09" || slice == "swaps-s18" {
		request.Schema = "cec-swaps-" + strings.TrimPrefix(slice, "swaps-") + "-genesis-pop-v1"
		request.Registration.Metadata = "CEC SWAPS " + strings.ToUpper(strings.TrimPrefix(slice, "swaps-")) + " isolated development"
	}
	if slice == "s06" {
		request.Schema = "cec-dpos-s06-genesis-pop-v1"
	}
	descriptor["staking"].(map[string]interface{})["local_profile_hex"] = dposP3Profile
	setApp()
	if _, err = dposP3SyncKeys(&genesis, bound, id, &request, &result); err == nil {
		t.Fatal("P3 rules cannot open P7")
	}
	descriptor["staking"].(map[string]interface{})["local_profile_hex"] = profile
	setApp()
	if _, err = dposP3SyncKeys(&genesis, bound, id, nil, nil); err == nil {
		t.Fatal("missing private possession accepted")
	}
	saved := roster[3]["comet_public_key_hex"]
	roster[3]["comet_public_key_hex"] = roster[2]["comet_public_key_hex"]
	setApp()
	if _, err = dposP3SyncKeys(&genesis, bound, id, &request, &result); err == nil {
		t.Fatal("duplicated non-first member accepted")
	}
	roster[3]["comet_public_key_hex"] = saved
	setApp()
	genesis.Validators[3].Power = 0
	if _, err = dposP3SyncKeys(&genesis, bound, id, &request, &result); err == nil {
		t.Fatal("non-first zero initial power accepted")
	}
}

func TestDposP7FrozenDescriptorRequiresEveryKeyAndOriginalPossession(t *testing.T) {
	testDposLaterFrozenDescriptor(t, "p7", dposP7Profile)
}

func TestDposP9FrozenDescriptorRequiresEveryKeyAndOriginalPossession(t *testing.T) {
	testDposLaterFrozenDescriptor(t, "p9", dposP9Profile)
}

func TestDposP10FrozenDescriptorRequiresEveryKeyAndOriginalPossession(t *testing.T) {
	testDposLaterFrozenDescriptor(t, "p10", dposP10Profile)
}

func TestDposP11FrozenDescriptorRequiresEveryKeyAndOriginalPossession(t *testing.T) {
	testDposLaterFrozenDescriptor(t, "p11", dposP11Profile)
}

func TestNamS10FrozenDescriptorRequiresEveryKeyAndOriginalPossession(t *testing.T) {
	testDposLaterFrozenDescriptor(t, "s10", namS10Profile)
}

func TestNamS12FrozenDescriptorRequiresEveryKeyAndOriginalPossession(t *testing.T) {
	testDposLaterFrozenDescriptor(t, "s12", namS12Profile)
}

func TestDposS06V3FrozenDescriptorRequiresEveryKeyAndOriginalPossession(t *testing.T) {
	testDposLaterFrozenDescriptor(t, "s06", dposS06Profile)
}

func TestDposS06SubsetRemovalIsMonotonicAndProfileBound(t *testing.T) {
	fixture := syncNativeFixture(t, 4)
	c := fixture.control
	c.p3Keys = map[string]bool{}
	original := fixture.state.Validators
	for _, validator := range original.Validators {
		c.p3Keys[string(validator.PubKey.Bytes())] = true
	}
	subset := types.NewValidatorSet(original.Validators[:3])
	if c.validP3Set(subset) {
		t.Fatal("S06 removal widened earlier profiles")
	}
	c.s06 = true
	if !c.validS06Transition(original, subset) || !c.validS06Transition(subset, subset) {
		t.Fatal("selected removal/reweight refused")
	}
	fixture.state.NextValidators = subset
	if !c.validState(fixture.state) {
		t.Fatal("four-to-three native state refused")
	}
	if c.validS06Transition(subset, original) {
		t.Fatal("removed key returned")
	}
	if c.validS06Transition(subset, types.NewValidatorSet(original.Validators[1:])) {
		t.Fatal("three-member replacement accepted")
	}
	if c.validS06Transition(subset, types.NewValidatorSet(original.Validators[:2])) {
		t.Fatal("second removal accepted")
	}
	foreign := append([]*types.Validator(nil), subset.Validators...)
	foreign[2] = types.NewValidator(ed25519.GenPrivKey().PubKey(), 1)
	if c.validS06Transition(original, types.NewValidatorSet(foreign)) {
		t.Fatal("new consensus key accepted")
	}
}

func TestDposS06PossessionAndDynamicIndexAreDistinct(t *testing.T) {
	options, request := genesisPopFixture(t)
	request.Schema = "cec-dpos-s06-genesis-pop-v1"
	request.Registration.Metadata = "CEC DPoS S06 isolated development"
	result, err := signGenesisPop(options.Home, options.GuardDirectory, request)
	if err != nil || result.Schema != "cec-dpos-s06-genesis-pop-result-v1" {
		t.Fatal("S06 possession refused", err)
	}
	g, err := openGuard(options.Home, options.GuardDirectory, true)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	for _, index := range []int32{0, 1, 2, 3} {
		if !g.validVoteIndex(index) {
			t.Fatal("original slot index refused")
		}
	}
	for _, index := range []int32{-1, 4} {
		if g.validVoteIndex(index) {
			t.Fatal("unknown slot index accepted")
		}
	}
	request.Schema = "cec-nam-s12-genesis-pop-v1"
	if _, err := genesisPopMessage(request, request.Registration.Consensus); err == nil {
		t.Fatal("S06 metadata opened NAM S12 possession")
	}
}

func TestSwapsS04FrozenDescriptorRequiresEveryKeyAndOriginalPossession(t *testing.T) {
	testDposLaterFrozenDescriptor(t, "s04", swapsS04Profile)
}

func TestSwapsS05FrozenDescriptorRequiresEveryKeyAndOriginalPossession(t *testing.T) {
	testDposLaterFrozenDescriptor(t, "s05", swapsS05Profile)
}

func TestSwapsS06FrozenDescriptorRequiresEveryKeyAndOriginalPossession(t *testing.T) {
	testDposLaterFrozenDescriptor(t, "swaps-s06", swapsS06Profile)
}

func TestSwapsS08FrozenDescriptorRequiresEveryKeyAndOriginalPossession(t *testing.T) {
	testDposLaterFrozenDescriptor(t, "swaps-s08", swapsS08Profile)
}

func TestSwapsS07FrozenDescriptorRequiresEveryKeyAndOriginalPossession(t *testing.T) {
	testDposLaterFrozenDescriptor(t, "swaps-s07", swapsS07Profile)
}

func TestSwapsS09FrozenDescriptorRequiresEveryKeyAndOriginalPossession(t *testing.T) {
	testDposLaterFrozenDescriptor(t, "swaps-s09", swapsS09Profile)
}

func TestSwapsPossessionRetainsJournalAndDynamicIndex(t *testing.T) {
	for _, slice := range []string{"s07", "s08", "s09", "s18"} {
		t.Run(slice, func(t *testing.T) {
			testSwapsPossessionRetainsJournalAndDynamicIndex(t, slice)
		})
	}
}

func testSwapsPossessionRetainsJournalAndDynamicIndex(t *testing.T, slice string) {
	t.Helper()
	options, request := genesisPopFixture(t)
	request.Schema = "cec-swaps-" + slice + "-genesis-pop-v1"
	request.Registration.Metadata = "CEC SWAPS " + strings.ToUpper(slice) + " isolated development"
	result, err := signGenesisPop(options.Home, options.GuardDirectory, request)
	if err != nil || result.Schema != "cec-swaps-"+slice+"-genesis-pop-result-v1" {
		t.Fatal("swaps "+slice+" possession refused", err)
	}
	retry, err := signGenesisPop(options.Home, options.GuardDirectory, request)
	if err != nil || retry != result {
		t.Fatal("swaps "+slice+" exact retry lost retained result", err)
	}
	g, err := openGuard(options.Home, options.GuardDirectory, true)
	if err != nil {
		t.Fatal("swaps "+slice+" retained journal reopen refused", err)
	}
	if g.genesisPopResult == nil || *g.genesisPopResult != result || g.journal.sequence != 3 {
		t.Fatal("swaps " + slice + " possession journal changed on reopen")
	}
	g.bound = &binding{ValidatorIndex: 0}
	for _, index := range []int32{0, 1, 2, 3} {
		if !g.validVoteIndex(index) {
			t.Fatal("swaps " + slice + " reweighted index refused")
		}
	}
	for _, index := range []int32{-1, 4} {
		if g.validVoteIndex(index) {
			t.Fatal("swaps " + slice + " out-of-set index accepted")
		}
	}
	g.Close()
	crossed := request
	crossed.Registration.Metadata = "CEC SWAPS S06 isolated development"
	if _, err := genesisPopMessage(crossed, crossed.Registration.Consensus); err == nil {
		t.Fatal("S06 metadata opened swaps " + slice + " possession")
	}
	crossed.Schema = "cec-swaps-s06-genesis-pop-v1"
	if _, err := signGenesisPop(options.Home, options.GuardDirectory, crossed); err == nil {
		t.Fatal("swaps " + slice + " signing history reused for S06 possession")
	}
	for _, other := range []string{"s07", "s08", "s09", "s18"} {
		if other == slice {
			continue
		}
		crossed = request
		crossed.Schema = "cec-swaps-" + other + "-genesis-pop-v1"
		crossed.Registration.Metadata = "CEC SWAPS " + strings.ToUpper(other) + " isolated development"
		if _, err := signGenesisPop(options.Home, options.GuardDirectory, crossed); err == nil {
			t.Fatal("swaps " + slice + " signing history reused for " + other)
		}
	}
	crossed = request
	crossed.Context = strings.Repeat("13", 32)
	if _, err := signGenesisPop(options.Home, options.GuardDirectory, crossed); err == nil {
		t.Fatal("swaps " + slice + " conflicting context signed")
	}
}

func TestB07ExactDescriptorProfileSelection(t *testing.T) {
	config := strings.Repeat("21", 32)
	genesis := &types.GenesisDoc{ChainID: "cec0-" + config[:40]}
	roster := []map[string]string{}
	for i := 0; i < 4; i++ {
		key := ed25519.GenPrivKey()
		public := key.PubKey()
		defer clear(key)
		genesis.Validators = append(genesis.Validators, types.GenesisValidator{PubKey: public, Power: 1})
		roster = append(roster, map[string]string{"cec_public_key_hex": fmt.Sprintf("%064x", i+1), "comet_public_key_hex": hex.EncodeToString(public.Bytes()), "transport_peer_id": fmt.Sprintf("B07-test-%d", i)})
	}
	selectWith := func(schema, profile string) error {
		descriptor, _ := json.Marshal(map[string]interface{}{"schema_version": schema, "genesis_artifact": config, "profile_id": config, "consensus_limits": map[string]interface{}{}, "resource_policy": map[string]interface{}{}, "roster": roster, "staking": map[string]interface{}{"initial_height": 1, "protocol_minimum": 1000000, "trust_seconds": 432000, "evidence_seconds": 518400, "unbonding_seconds": 604800, "local_profile_hex": profile}})
		genesis.AppState, _ = json.Marshal(map[string]string{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(descriptor), "nam_genesis_hex": "00", "config_hash_hex": config})
		d, e := readDposP3Descriptor(genesis, config)
		if e == nil && d == nil {
			return fmt.Errorf("selection fell back")
		}
		return e
	}
	if e := selectWith(b07DescriptorSchema, continuityProfile); e != nil {
		t.Fatal("exact B07 refused", e)
	}
	for _, pair := range [][2]string{{b07DescriptorSchema, lifecycleProfile}, {b07DescriptorSchema + "-future", continuityProfile}, {"cec-network-dpos-b06-f1-local-v1", continuityProfile}} {
		if selectWith(pair[0], pair[1]) == nil {
			t.Fatal("crossed B07 native selection", pair)
		}
	}
}

func TestSwapsS18FrozenDescriptorRequiresEveryKeyAndOriginalPossession(t *testing.T) {
	testDposLaterFrozenDescriptor(t, "swaps-s18", swapsS18Profile)
}

// Dispatch checks stop at bind/provider entry against disposable identities.
// A refused path cannot append BIND or enter the native signing loop.
func TestNativeDescriptorDispatch(t *testing.T) {
	for _, name := range []string{"static NAM", "unsupported V2", "missing A7 permission", "unknown CEC", "crossed NAM", "wrong config", "wrong genesis", "bare CEC chain"} {
		t.Run(name, func(t *testing.T) {
			opts, pop := genesisPopFixture(t)
			opts.RunID, opts.CECConfigHash = strings.Repeat("01", 16), strings.Repeat("02", 32)
			configuration := cfg.DefaultConfig().SetRoot(opts.Home)
			configuration.P2P.ListenAddress = "tcp://127.0.0.1:28656"
			configuration.P2P.PexReactor = false
			configuration.RPC.ListenAddress = "tcp://127.0.0.1:28657"
			configuration.ProxyApp = "tcp://127.0.0.1:28658"
			cfg.WriteConfigFile(filepath.Join(opts.Home, "config", "config.toml"), configuration)
			public, _ := hex.DecodeString(pop.Registration.Consensus)
			genesis := types.GenesisDoc{
				GenesisTime:     time.Now().UTC(),
				ChainID:         "cec0-" + opts.CECConfigHash[:40],
				InitialHeight:   1,
				ConsensusParams: types.DefaultConsensusParams(),
				Validators:      []types.GenesisValidator{{PubKey: ed25519.PubKey(public), Power: 1}},
			}
			descriptor := map[string]interface{}{
				"schema_version":   namDescriptorSchema,
				"genesis_artifact": strings.Repeat("03", 32),
				"profile_id":       strings.Repeat("04", 32),
				"consensus_limits": map[string]interface{}{},
				"resource_policy":  map[string]interface{}{},
				"roster": []map[string]string{{
					"cec_public_key_hex":   strings.Repeat("05", 32),
					"comet_public_key_hex": pop.Registration.Consensus,
					"transport_peer_id":    "component-only",
				}},
			}
			wrapper := map[string]string{"schema_version": "cec-engine-app-state-nam-v1",
				"nam_genesis_hex": "00", "config_hash_hex": opts.CECConfigHash}
			switch name {
			case "unsupported V2":
				descriptor["schema_version"] = "cec-network-dpos-b10-retained-frontier-inactive-v2"
			case "missing A7 permission":
				descriptor["schema_version"] = a7DescriptorSchema
				descriptor["staking"] = map[string]interface{}{"local_profile_hex": a7Profile,
					"initial_height": 1, "protocol_minimum": 1, "trust_seconds": 432000,
					"evidence_seconds": 518400, "unbonding_seconds": 604800}
				roster := descriptor["roster"].([]map[string]string)
				for j := byte(0); j < 3; j++ {
					key := ed25519.GenPrivKey().PubKey()
					genesis.Validators = append(genesis.Validators, types.GenesisValidator{PubKey: key, Power: 1})
					roster = append(roster, map[string]string{"cec_public_key_hex": strings.Repeat(string('a'+j), 64),
						"comet_public_key_hex": hex.EncodeToString(key.Bytes()), "transport_peer_id": fmt.Sprintf("a7-test-%d", j)})
				}
				descriptor["roster"] = roster
				appendField := func(out, field []byte) []byte {
					return append(binary.LittleEndian.AppendUint32(out, uint32(len(field))), field...)
				}
				plan := appendField([]byte("NAMPD1"), []byte{1})
				plan = binary.LittleEndian.AppendUint32(plan, 4)
				for _, row := range roster {
					key, _ := hex.DecodeString(row["comet_public_key_hex"])
					reg := b03Registration(bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), key)
					plan = appendField(plan, reg)
					plan = append(plan, make([]byte, 128)...)
				}
				artifact := append([]byte("NAMI2"), make([]byte, 12)...)
				proof, _ := hex.DecodeString(descriptor["profile_id"].(string))
				artifact = append(artifact, proof...)
				artifact = append(artifact, make([]byte, 32)...)
				artifact = appendField(artifact, plan)
				wrapper["nam_genesis_hex"] = hex.EncodeToString(artifact)
				descriptor["genesis_artifact"] = hex.EncodeToString(continuityDigest("NAM/genesis-artifact", artifact))
			case "unknown CEC":
				descriptor["schema_version"] = "cec-network-unknown-v1"
			case "crossed NAM":
				descriptor["staking"] = map[string]string{"local_profile_hex": continuityProfile}
			case "wrong config":
				wrapper["config_hash_hex"] = strings.Repeat("07", 32)
			}
			wrapper["network_descriptor_hex"] = hex.EncodeToString(syncEncodeTest(t, descriptor))
			genesis.AppState = syncEncodeTest(t, wrapper)
			if name == "bare CEC chain" {
				genesis.AppState = []byte("{}")
			}
			opts = dispatchGenesis(t, opts, &genesis)
			if name == "wrong genesis" {
				opts.GenesisSHA256 = strings.Repeat("08", 32)
			}
			err := bindFresh(opts)
			if name == "static NAM" {
				if err != nil {
					t.Fatal("explicit static NAM refused", err)
				}
				g := openTest(t, opts)
				if g.bound.Operational || g.journal.sequence != 2 {
					t.Fatal("explicit static NAM changed route")
				}
				return
			}
			if name == "missing A7 permission" && (err == nil || err.Error() != "A7 exact live-local selection refused") {
				t.Fatalf("bind did not reach the A7 live selection gate: %v", err)
			}
			if err == nil {
				t.Fatal("invalid native descriptor bound")
			}
			g, err := openGuard(opts.Home, opts.GuardDirectory, true)
			if err != nil {
				t.Fatal(err)
			}
			defer g.Close()
			if g.bound != nil || g.journal.sequence != 1 || g.pv.LastSignState.Height != 0 {
				t.Fatal("refusal changed the native binding or signing state")
			}
		})
	}
}

func dispatchGenesis(t *testing.T, opts launchOptions, genesis *types.GenesisDoc) launchOptions {
	t.Helper()
	path := filepath.Join(opts.Home, "config", "genesis.json")
	if err := genesis.SaveAs(path); err != nil {
		t.Fatal(err)
	}
	raw, err := readFile(path, false, 1024*1024)
	if err != nil {
		t.Fatal(err)
	}
	opts.GenesisSHA256 = sha(raw)
	return opts
}

func TestNativeProviderDispatchRefusesUnsupportedCEC(t *testing.T) {
	opts := fixture(t) // An explicitly non-CEC static route remains supported.
	g := openTest(t, opts)
	genesis, _, err := validatedGenesis(opts.Home, g.id, opts)
	if err != nil {
		t.Fatal(err)
	}
	g.Close()

	wrapper := map[string]string{"schema_version": "cec-engine-app-state-nam-v1",
		"nam_genesis_hex": "00", "config_hash_hex": opts.CECConfigHash,
		"network_descriptor_hex": hex.EncodeToString([]byte(`{"schema_version":"cec-network-dpos-b10-retained-frontier-inactive-v2"}`))}
	genesis.ChainID = "cec0-" + opts.CECConfigHash[:40]
	genesis.AppState = syncEncodeTest(t, wrapper)
	opts = dispatchGenesis(t, opts, genesis)
	configuration, err := loadConfiguration(opts.Home)
	if err != nil {
		t.Fatal(err)
	}
	provider := guardedProvider{options: opts}
	if native, err := provider.provide(configuration, log.NewNopLogger()); err == nil || native != nil || provider.signer != nil {
		t.Fatal("unsupported CEC context started native provider")
	}
	retained := openTest(t, opts)
	if retained.journal.sequence != 2 || retained.pv.LastSignState.Height != 0 {
		t.Fatal("provider refusal changed native history")
	}
}

func TestA7ObservationProjectionGrantsNoSigningAuthority(t *testing.T) {
	home := testDirectory(t)
	config := filepath.Join(home, "config")
	if err := os.Mkdir(config, 0700); err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"schema":"cec-native-authority-b10-a6-observation-v1","signer_authorization":false,"control_count":0,"control_root_hex":"` + zeroHash + `"}`)
	if err := os.WriteFile(filepath.Join(config, "cec-native-authority.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readOperationalProjection(home); err == nil {
		t.Fatal("observation entered the native signing projection")
	}
}
