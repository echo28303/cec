package main

// DATA validator records use the native protobuf/store path; no native chain,
// signer, custody, private history or replacement identity is created.
import (
	"fmt"
	"strings"
	"testing"

	dbm "github.com/cometbft/cometbft-db"
	cmtstate "github.com/cometbft/cometbft/proto/tendermint/state"
	sm "github.com/cometbft/cometbft/state"
	"github.com/cometbft/cometbft/types"
)

func TestS13NativeAuthorityWalkDATA(t *testing.T) {
	old, peer, next, foreign := strings.Repeat("01", 32), strings.Repeat("02", 32), strings.Repeat("05", 32), strings.Repeat("06", 32)
	keys := operationalKeys{original: map[string]bool{old: true, peer: true}, old: old, next: next, effective: 7}
	for _, scenario := range []string{"valid", "missing-1", "missing-E", "missing-F+1", "missing-F+2", "early-successor", "late-old", "foreign", "absent-successor-E", "wrong-F+1", "wrong-F+2", "old-lane-rotation"} {
		t.Run(scenario, func(t *testing.T) {
			db := dbm.NewMemDB()
			defer db.Close()
			makeSet := func(key string, power int64) *types.ValidatorSet {
				s, e := (operationalKeys{original: map[string]bool{key: true, peer: true}}).set([]operationalPower{{KeyHex: peer, Power: 3}, {KeyHex: key, Power: power}}, 1)
				// old sorts before peer, while successor sorts after peer.
				if key == old {
					s, e = (operationalKeys{original: map[string]bool{key: true, peer: true}}).set([]operationalPower{{KeyHex: key, Power: power}, {KeyHex: peer, Power: 3}}, 1)
				}
				if e != nil {
					t.Fatal(e)
				}
				return s
			}
			var atNext, atLater *types.ValidatorSet
			for h := int64(1); h <= 12; h++ {
				key := old
				if h >= 7 {
					key = next
				}
				if scenario == "early-successor" && h == 6 {
					key = next
				}
				if scenario == "late-old" && h == 8 {
					key = old
				}
				if scenario == "foreign" && h == 9 {
					key = foreign
				}
				set := makeSet(key, h+10)
				if scenario == "absent-successor-E" && h == 7 {
					set, _ = keys.set([]operationalPower{{KeyHex: peer, Power: 3}}, h)
				}
				if h == 11 {
					atNext = set
				}
				if h == 12 {
					atLater = set
				}
				if scenario == "missing-1" && h == 1 || scenario == "missing-E" && h == 7 || scenario == "missing-F+1" && h == 11 || scenario == "missing-F+2" && h == 12 {
					continue
				}
				proto, e := set.ToProto()
				if e != nil {
					t.Fatal(e)
				}
				raw, e := (&cmtstate.ValidatorsInfo{ValidatorSet: proto, LastHeightChanged: h}).Marshal()
				if e != nil {
					t.Fatal(e)
				}
				if e = db.Set([]byte(fmt.Sprintf("validatorsKey:%d", h)), raw); e != nil {
					t.Fatal(e)
				}
			}
			c := &s12CaptureStore{state: sm.NewStore(db, sm.StoreOptions{})}
			e := s13EffectiveSets(c, keys, 10)
			if scenario == "old-lane-rotation" {
				e = s12OriginalSets(c, &operationalProjection{Rotation: &operationalRotation{}}, 10)
			}
			if scenario == "wrong-F+1" || scenario == "wrong-F+2" {
				if e != nil {
					t.Fatal("fixture walk", e)
				}
				if scenario == "wrong-F+1" {
					atNext = makeSet(next, 999)
				} else {
					atLater = makeSet(next, 999)
				}
				e = s12ScheduledSets(c, sm.State{LastBlockHeight: 10, Validators: atNext, NextValidators: atLater})
			}
			if scenario == "valid" {
				if e != nil {
					t.Fatal(e)
				}
				if e = s12ScheduledSets(c, sm.State{LastBlockHeight: 10, Validators: atNext, NextValidators: atLater}); e != nil {
					t.Fatal(e)
				}
			} else if e == nil {
				t.Fatal("invalid authority accepted")
			}
		})
	}
}

func TestS13OperationPresenceDATA(t *testing.T) {
	for _, good := range []string{`{"rotation":{"accepted_operation":0}}`, `{"rotation":{"accepted_operation":4294967295}}`} {
		if s13OperationShape([]byte(good)) != nil {
			t.Fatal("valid operation index refused")
		}
	}
	for _, bad := range []string{`{}`, `{"rotation":null}`, `{"rotation":{}}`, `{"rotation":{"accepted_operation":null}}`, `{"rotation":{"accepted_operation":-1}}`, `{"rotation":{"accepted_operation":4294967296}}`, `{"rotation":{"accepted_operation":"0"}}`, `{"rotation":{"accepted_operation":0.0}}`} {
		if s13OperationShape([]byte(bad)) == nil {
			t.Fatal("missing/null/non-u32 operation accepted", bad)
		}
	}
}
