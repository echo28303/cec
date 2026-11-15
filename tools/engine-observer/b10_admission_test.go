package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/types"
)

// Dispatch-only data: this test never generates keys or signs a block.
func TestB10ExactNormalNativeObserverSelection(t *testing.T) {
	genesis := &types.GenesisDoc{}
	roster := make([]map[string]string, 4)
	for i := range roster {
		key := ed25519.PubKey(bytes.Repeat([]byte{byte(i + 1)}, 32))
		genesis.Validators = append(genesis.Validators, types.GenesisValidator{PubKey: key, Power: 10})
		roster[i] = map[string]string{"comet_public_key_hex": hex.EncodeToString(key)}
	}
	selectWith := func(schema, profile string, key knownSubsetCapability) error {
		descriptor, err := json.Marshal(map[string]interface{}{
			"schema_version": schema, "roster": roster,
			"staking": map[string]string{"local_profile_hex": profile},
		})
		if err != nil {
			t.Fatal(err)
		}
		genesis.AppState, err = json.Marshal(map[string]string{
			"schema_version":         "cec-engine-app-state-nam-v1",
			"network_descriptor_hex": hex.EncodeToString(descriptor),
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = selectNativeCapability(genesis, key)
		return err
	}
	if err := selectWith(b10LocalSchema, b10LocalProfile, b03AuthorityContinuityCapability); err != nil {
		t.Fatal(err)
	}
	history := newRotationKeyHistory(genesis)
	if history.capability != b03AuthorityContinuityCapability || history.maxKeys() != b03MaxNativeKeys ||
		!history.capability.acceptsCount(32) || history.capability.acceptsCount(33) {
		t.Fatal("B10 did not retain exact bounded normal authority continuity")
	}
	for _, key := range []knownSubsetCapability{0, s07EvidenceCapability, s08RotationCapability,
		b01NativeLifecycleCapability, s08OperationalEntryCapability} {
		if selectWith(b10LocalSchema, b10LocalProfile, key) == nil {
			t.Fatal("crossed B10 capability accepted", key)
		}
	}
	for _, pair := range [][2]string{
		{b10LocalSchema, b03AuthorityContinuityProfile},
		{b03AuthorityContinuitySchema, b10LocalProfile},
		{b10LocalSchema + "-future", b10LocalProfile},
	} {
		if selectWith(pair[0], pair[1], b03AuthorityContinuityCapability) == nil {
			t.Fatal("crossed B10 schema/profile accepted", pair)
		}
	}
}

func TestB10P2ExactNormalNativeObserverSelection(t *testing.T) {
	genesis := &types.GenesisDoc{}
	roster := make([]map[string]string, 4)
	for i := range roster {
		key := ed25519.PubKey(bytes.Repeat([]byte{byte(i + 1)}, 32))
		genesis.Validators = append(genesis.Validators, types.GenesisValidator{PubKey: key, Power: 10})
		roster[i] = map[string]string{"comet_public_key_hex": hex.EncodeToString(key)}
	}
	selectWith := func(schema, profile string, key knownSubsetCapability) error {
		descriptor, err := json.Marshal(map[string]interface{}{
			"schema_version": schema, "roster": roster,
			"staking": map[string]string{"local_profile_hex": profile},
		})
		if err != nil {
			t.Fatal(err)
		}
		genesis.AppState, err = json.Marshal(map[string]string{
			"schema_version":         "cec-engine-app-state-nam-v1",
			"network_descriptor_hex": hex.EncodeToString(descriptor),
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = selectNativeCapability(genesis, key)
		return err
	}
	if err := selectWith(b10OwnerLocalSchema, b10OwnerLocalProfile, b03AuthorityContinuityCapability); err != nil {
		t.Fatal(err)
	}
	history := newRotationKeyHistory(genesis)
	if history.capability != b03AuthorityContinuityCapability || history.maxKeys() != b03MaxNativeKeys ||
		!history.capability.acceptsCount(32) || history.capability.acceptsCount(33) {
		t.Fatal("B10 did not retain exact bounded normal authority continuity")
	}
	for _, key := range []knownSubsetCapability{0, s07EvidenceCapability, s08RotationCapability,
		b01NativeLifecycleCapability, s08OperationalEntryCapability} {
		if selectWith(b10OwnerLocalSchema, b10OwnerLocalProfile, key) == nil {
			t.Fatal("crossed B10 capability accepted", key)
		}
	}
	for _, pair := range [][2]string{
		{b10OwnerLocalSchema, b03AuthorityContinuityProfile},
		{b03AuthorityContinuitySchema, b10OwnerLocalProfile},
		{b10LocalSchema, b10OwnerLocalProfile},
		{b10OwnerLocalSchema, b10LocalProfile},
		{b10OwnerLocalSchema + "-future", b10OwnerLocalProfile},
	} {
		if selectWith(pair[0], pair[1], b03AuthorityContinuityCapability) == nil {
			t.Fatal("crossed B10 schema/profile accepted", pair)
		}
	}
}

func TestB10P5ExactNormalNativeObserverSelection(t *testing.T) {
	testB10SupplyVestingExactSelection(t, b10SwapLocalSchema, b10SwapLocalProfile)
}
func TestB10P4ExactNormalNativeObserverSelection(t *testing.T) {
	testB10SupplyVestingExactSelection(t, b10ConditionalLocalSchema, b10ConditionalLocalProfile)
}
func TestB10P3ExactNormalNativeObserverSelection(t *testing.T) {
	testB10SupplyVestingExactSelection(t, b10SupplyVestingLocalSchema, b10SupplyVestingLocalProfile)
}
func TestB10P3F1ExactNormalNativeObserverSelection(t *testing.T) {
	testB10SupplyVestingExactSelection(t, b10SupplyVestingF1LocalSchema, b10SupplyVestingF1LocalProfile)
}
func testB10SupplyVestingExactSelection(t *testing.T, schema, profile string) {
	genesis := &types.GenesisDoc{}
	roster := make([]map[string]string, 4)
	for i := range roster {
		key := ed25519.PubKey(bytes.Repeat([]byte{byte(i + 1)}, 32))
		genesis.Validators = append(genesis.Validators, types.GenesisValidator{PubKey: key, Power: 10})
		roster[i] = map[string]string{"comet_public_key_hex": hex.EncodeToString(key)}
	}
	selectWith := func(schema, profile string, key knownSubsetCapability) error {
		descriptor, err := json.Marshal(map[string]interface{}{
			"schema_version": schema, "roster": roster,
			"staking": map[string]string{"local_profile_hex": profile},
		})
		if err != nil {
			t.Fatal(err)
		}
		genesis.AppState, err = json.Marshal(map[string]string{
			"schema_version":         "cec-engine-app-state-nam-v1",
			"network_descriptor_hex": hex.EncodeToString(descriptor),
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = selectNativeCapability(genesis, key)
		return err
	}
	if err := selectWith(schema, profile, b03AuthorityContinuityCapability); err != nil {
		t.Fatal(err)
	}
	history := newRotationKeyHistory(genesis)
	if history.capability != b03AuthorityContinuityCapability || history.maxKeys() != b03MaxNativeKeys ||
		!history.capability.acceptsCount(32) || history.capability.acceptsCount(33) {
		t.Fatal("B10 did not retain exact bounded normal authority continuity")
	}
	for _, key := range []knownSubsetCapability{0, s07EvidenceCapability, s08RotationCapability,
		b01NativeLifecycleCapability, s08OperationalEntryCapability} {
		if selectWith(schema, profile, key) == nil {
			t.Fatal("crossed B10 capability accepted", key)
		}
	}
	for _, pair := range [][2]string{
		{schema, b03AuthorityContinuityProfile},
		{b03AuthorityContinuitySchema, profile},
		{b10IntegratedSchema, profile},
		{b10SwapLocalSchema, profile},
		{b10LocalSchema, profile},
		{b10OwnerLocalSchema, profile},
		{schema, b10IntegratedProfile},
		{schema, b10SwapLocalProfile},
		{schema, b10OwnerLocalProfile},
		{schema, b10SupplyVestingLocalProfile},
		{schema, b10SupplyVestingF1LocalProfile},
		{schema, b10ConditionalLocalProfile},
		{schema, b10LocalProfile},
		{b10IntegratedSchema, "5fd8a6f92339b59fbf9b5cd1222189be1a31ca721e8555dbf89adfdecdeb33e5"},
		{schema + "-future", profile},
		{b10SupplyVestingLocalSchema, b10SupplyVestingF1LocalProfile},
		{b10SupplyVestingF1LocalSchema, b10SupplyVestingLocalProfile},
	} {
		if pair[0] == schema && pair[1] == profile {
			continue
		}
		if selectWith(pair[0], pair[1], b03AuthorityContinuityCapability) == nil {
			t.Fatal("crossed B10 schema/profile accepted", pair)
		}
	}
}

func TestB10P6ExactNormalNativeObserverSelection(t *testing.T) {
	testB10SupplyVestingExactSelection(t, b10IntegratedSchema, b10IntegratedProfile)
}
