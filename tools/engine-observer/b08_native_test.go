package main

import (
	"encoding/hex"
	"encoding/json"
	"testing"
)

func TestB08ExactNativeObserverSelection(t *testing.T) {
	f := s07FreshFixture(t)
	roster := make([]map[string]string, len(f.genesis.Validators))
	for i, v := range f.genesis.Validators {
		roster[i] = map[string]string{"comet_public_key_hex": hex.EncodeToString(v.PubKey.Bytes())}
	}
	selectWith := func(schema, profile string, key knownSubsetCapability) error {
		descriptor, _ := json.Marshal(map[string]interface{}{"schema_version": schema, "roster": roster, "staking": map[string]string{"local_profile_hex": profile}})
		f.genesis.AppState, _ = json.Marshal(map[string]string{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(descriptor)})
		_, e := selectNativeCapability(f.genesis, key)
		return e
	}
	if e := selectWith(b08LocalSchema, b08LocalProfile, b03AuthorityContinuityCapability); e != nil {
		t.Fatal(e)
	}
	if selectWith(b08LocalSchema, b03AuthorityContinuityProfile, b03AuthorityContinuityCapability) == nil || selectWith(b07LocalSchema, b08LocalProfile, b03AuthorityContinuityCapability) == nil || selectWith(b08LocalSchema, b08LocalProfile, 0) == nil || selectWith(b08LocalSchema+"-future", b08LocalProfile, b03AuthorityContinuityCapability) == nil || selectWith(b08LocalSchema, b01NativeLifecycleProfile, b03AuthorityContinuityCapability) == nil {
		t.Fatal("crossed B08 observer selection")
	}
}
