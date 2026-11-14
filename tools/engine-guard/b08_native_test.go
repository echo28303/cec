package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/types"
	"strings"
	"testing"
)

func TestB08ExactDescriptorProfileSelection(t *testing.T) {
	config := strings.Repeat("21", 32)
	genesis := &types.GenesisDoc{ChainID: "cec0-" + config[:40]}
	roster := []map[string]string{}
	for i := 0; i < 4; i++ {
		key := ed25519.GenPrivKey()
		public := key.PubKey()
		defer clear(key)
		genesis.Validators = append(genesis.Validators, types.GenesisValidator{PubKey: public, Power: 1})
		roster = append(roster, map[string]string{"cec_public_key_hex": fmt.Sprintf("%064x", i+1), "comet_public_key_hex": hex.EncodeToString(public.Bytes()), "transport_peer_id": fmt.Sprintf("B08-test-%d", i)})
	}
	selectWith := func(schema, profile string) error {
		descriptor, _ := json.Marshal(map[string]interface{}{"schema_version": schema, "genesis_artifact": config, "profile_id": config, "consensus_limits": map[string]interface{}{}, "resource_policy": map[string]interface{}{}, "roster": roster, "staking": map[string]interface{}{"initial_height": 1, "protocol_minimum": 10, "trust_seconds": 432000, "evidence_seconds": 518400, "unbonding_seconds": 604800, "local_profile_hex": profile}})
		genesis.AppState, _ = json.Marshal(map[string]string{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(descriptor), "nam_genesis_hex": "00", "config_hash_hex": config})
		d, e := readDposP3Descriptor(genesis, config)
		if e == nil && d == nil {
			return fmt.Errorf("selection fell back")
		}
		return e
	}
	if e := selectWith(b08DescriptorSchema, b08Profile); e != nil {
		t.Fatal("exact B08 refused", e)
	}
	for _, pair := range [][2]string{{b08DescriptorSchema, continuityProfile}, {b07DescriptorSchema, b08Profile}, {b08DescriptorSchema, strings.Repeat("0", 64)}, {b08DescriptorSchema, lifecycleProfile}, {b08DescriptorSchema + "-future", b08Profile}, {"cec-network-dpos-b06-f1-local-v1", b08Profile}} {
		if selectWith(pair[0], pair[1]) == nil {
			t.Fatal("crossed B08 native selection", pair)
		}
	}
}
