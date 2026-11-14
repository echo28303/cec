package main

import (
	"encoding/hex"
	"encoding/json"
	"github.com/cometbft/cometbft/crypto/ed25519"
	"testing"
)

func TestB03DynamicNativeHistoryAndCapability(t *testing.T) {
	f := s07FreshFixture(t)
	roster := make([]map[string]string, len(f.genesis.Validators))
	for i, v := range f.genesis.Validators {
		roster[i] = map[string]string{"comet_public_key_hex": hex.EncodeToString(v.PubKey.Bytes())}
	}
	descriptor, _ := json.Marshal(map[string]interface{}{"schema_version": b03AuthorityContinuitySchema, "roster": roster, "staking": map[string]string{"local_profile_hex": b03AuthorityContinuityProfile}})
	f.genesis.AppState, _ = json.Marshal(map[string]string{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(descriptor)})
	if _, e := selectNativeCapability(f.genesis, b03AuthorityContinuityCapability); e != nil {
		t.Fatal(e)
	}
	for _, cap := range []knownSubsetCapability{0, s08RotationCapability, b01NativeLifecycleCapability, s08OperationalEntryCapability} {
		if _, e := selectNativeCapability(f.genesis, cap); e == nil {
			t.Fatal("crossed B03 capability")
		}
	}
	h := newRotationKeyHistory(f.genesis)
	rows := evidenceSetWire(f.roster)
	key := ed25519.GenPrivKey()
	defer clear(key)
	rows = append(rows, evidenceValidator{hex.EncodeToString(key.PubKey().Bytes()), 1})
	five, e := setForKeyedSelected(s08Sorted(rows), b03AuthorityContinuityCapability)
	if e != nil {
		t.Fatal(e)
	}
	if e = h.transition(f.roster, five); e != nil {
		t.Fatal(e)
	}
	if _, e = setForKeyed(s08Sorted(rows)); e == nil {
		t.Fatal("historical four-key parser expanded")
	}
	previous := five
	for i := 0; i < 2; i++ {
		nextKey := ed25519.GenPrivKey()
		rows[0].ConsensusKey = hex.EncodeToString(nextKey.PubKey().Bytes())
		clear(nextKey)
		next, e := setForKeyedSelected(s08Sorted(rows), b03AuthorityContinuityCapability)
		if e != nil {
			t.Fatal(e)
		}
		if e = h.transition(previous, next); e != nil {
			t.Fatal(e)
		}
		previous = next
	}
	for len(rows) < 32 {
		key := ed25519.GenPrivKey()
		rows = append(rows, evidenceValidator{hex.EncodeToString(key.PubKey().Bytes()), 1})
		clear(key)
	}
	if _, e := setForKeyedSelected(s08Sorted(rows), b03AuthorityContinuityCapability); e != nil {
		t.Fatal(e)
	}
	key = ed25519.GenPrivKey()
	rows = append(rows, evidenceValidator{hex.EncodeToString(key.PubKey().Bytes()), 1})
	clear(key)
	if _, e := setForKeyedSelected(s08Sorted(rows), b03AuthorityContinuityCapability); e == nil {
		t.Fatal("33 active admitted")
	}
}

// The new schema selects only the existing keyed verifier, never an unkeyed fallback.
func TestB07ExactNativeObserverSelection(t *testing.T) {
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
	if e := selectWith(b07LocalSchema, b03AuthorityContinuityProfile, b03AuthorityContinuityCapability); e != nil {
		t.Fatal(e)
	}
	if selectWith(b07LocalSchema, b03AuthorityContinuityProfile, 0) == nil || selectWith(b07LocalSchema+"-future", b03AuthorityContinuityProfile, b03AuthorityContinuityCapability) == nil || selectWith(b07LocalSchema, b01NativeLifecycleProfile, b03AuthorityContinuityCapability) == nil {
		t.Fatal("crossed B07 observer selection")
	}
}
