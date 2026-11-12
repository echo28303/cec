package main

// Disposable DATA only. Fixed test seeds are confined to this file; no retained
// identity, private home, signer, service, or native consensus is used.
import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	cmted25519 "github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/types"
)

func s13TestArgs() []string {
	return append(s12TestArgs(), "--effective-rotation-id", strings.Repeat("06", 32))
}

func TestS13StrictModeSelectionDATA(t *testing.T) {
	for _, args := range [][]string{s12TestArgs(), s13TestArgs()} {
		for _, reverse := range []bool{false, true} {
			a := append([]string(nil), args...)
			if reverse {
				for i, j := 0, len(a)-2; i < j; i, j = i+2, j-2 {
					a[i], a[j], a[i+1], a[j+1] = a[j], a[i], a[j+1], a[i+1]
				}
			}
			o, e := s12Parse(a)
			if e != nil || o.Height != 4 || o.RunID != strings.Repeat("01", 16) {
				t.Fatalf("valid ordered options refused: %v", e)
			}
			want := ""
			if len(args) == 24 {
				want = strings.Repeat("06", 32)
			}
			if o.EffectiveRotationID != want {
				t.Fatal("mode selected without exactly its explicit request pin")
			}
		}
	}
	valid := s13TestArgs()
	cases := map[string][]string{
		"selector-without-value": valid[:len(valid)-1],
		"duplicate-selector":     append(append([]string(nil), valid...), valid[22:]...),
		"mixed-help":             append([]string{"--help"}, valid...),
		"unknown-mode":           append(append([]string(nil), valid[:22]...), "--mode", "effective-single-rotation"),
		"positional":             append(append([]string(nil), valid...), "extra"),
		"equals-syntax":          append(append([]string(nil), valid[:22]...), "--effective-rotation-id="+valid[23]),
	}
	for _, pin := range []string{"", "true", strings.Repeat("00", 32), strings.Repeat("AB", 32), strings.Repeat("06", 31), strings.Repeat("06", 33), " " + valid[23], valid[23] + "\n"} {
		a := append([]string(nil), valid...)
		a[23] = pin
		cases["invalid-pin-"+pin] = a
	}
	for i := 0; i < 22; i += 2 {
		a := append([]string(nil), valid[:i]...)
		a = append(a, valid[i+2:]...)
		cases["missing-original-"+valid[i]] = a
		// Keep 24 tokens while replacing the missing original flag with a
		// repeated selector. Token count cannot stand in for required fields.
		b := append([]string(nil), valid...)
		b[i], b[i+1] = valid[22], valid[23]
		cases["replaced-original-"+valid[i]] = b
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			if _, e := s12Parse(args); e == nil {
				t.Fatal("invalid syntax accepted before source access")
			}
		})
	}
	t.Setenv("CEC_EFFECTIVE_ROTATION_ID", valid[23])
	if o, e := s12Parse(s12TestArgs()); e != nil || o.EffectiveRotationID != "" {
		t.Fatal("environment selected rotation mode")
	}
}

type s13DataRotation struct {
	p                   operationalProjection
	o                   s12Options
	original            string
	operator, successor ed25519.PrivateKey
}

func s13RotationFixture(t *testing.T) s13DataRotation {
	t.Helper()
	f := s13DataRotation{p: operationalProjection{
		Schema: operationalProjectionSchema, ProfileHex: operationalProfile,
		NetworkHex: strings.Repeat("51", 32), GenesisHex: strings.Repeat("52", 32),
		ConfigHex: strings.Repeat("53", 32), ProofHex: strings.Repeat("54", 32),
		StateBindingHex: strings.Repeat("55", 32), Height: 8,
	}}
	for i := 0; i < 4; i++ {
		operator := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(11 + i)}, 32))
		old := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(21 + i)}, 32))
		financial := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(31 + i)}, 32))
		network, _ := hex.DecodeString(f.p.NetworkHex)
		m := operationalMember{
			PoolHex:     hex.EncodeToString(namGenesisDigest("NAM/DPoS/stable-pool/v1", network, operator[32:])),
			OperatorHex: hex.EncodeToString(operator[32:]), ConsensusHex: hex.EncodeToString(old[32:]),
			FinancialHex: hex.EncodeToString(financial[32:]),
		}
		f.p.Roster = append(f.p.Roster, m)
		if i == 0 {
			f.operator, f.original = operator, m.ConsensusHex
		}
	}
	f.successor = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{41}, 32))
	body := []byte("CECROT01")
	for _, v := range []string{f.p.NetworkHex, f.p.GenesisHex, f.p.ConfigHex, f.p.ProofHex, f.p.StateBindingHex,
		f.p.Roster[0].PoolHex, f.original, hex.EncodeToString(f.successor[32:]), strings.Repeat("56", 32)} {
		raw, e := hex.DecodeString(v)
		if e != nil || len(raw) != 32 {
			t.Fatal("fixture request component")
		}
		body = append(body, raw...)
	}
	body = append(body, 2)
	body = binary.LittleEndian.AppendUint64(body, 1)
	m, e := int64(5), int64(7)
	f.p.Rotation = &operationalRotation{AcceptedHeight: 2, EmittedHeight: &m, EffectiveHeight: &e}
	f.sign(body)
	var err error
	f.o, err = s12Parse(s13TestArgs())
	if err != nil {
		t.Fatal(err)
	}
	f.o.Height, f.o.EffectiveRotationID = f.p.Height, f.p.Rotation.IDHex
	return f
}

func (f *s13DataRotation) sign(body []byte) {
	raw := append([]byte(nil), body...)
	raw = append(raw, ed25519.Sign(f.operator, namGenesisDigest("CEC/DPoS/operator-rotation/v1", body))...)
	raw = append(raw, ed25519.Sign(f.successor, namGenesisDigest("CEC/DPoS/rotation-new-key-possession/v1", body))...)
	f.p.Rotation.RequestHex = hex.EncodeToString(raw)
	f.p.Rotation.IDHex = hex.EncodeToString(namGenesisDigest("CEC/DPoS/rotation-request/v1", raw))
	f.o.EffectiveRotationID = f.p.Rotation.IDHex
}

func (f *s13DataRotation) alter(at int, resign bool) {
	raw, _ := hex.DecodeString(f.p.Rotation.RequestHex)
	raw[at] ^= 1
	if resign {
		f.sign(raw[:305])
		return
	}
	f.p.Rotation.RequestHex = hex.EncodeToString(raw)
	f.p.Rotation.IDHex = hex.EncodeToString(namGenesisDigest("CEC/DPoS/rotation-request/v1", raw))
	f.o.EffectiveRotationID = f.p.Rotation.IDHex
}

func TestS13CheckedEffectiveRotationDATA(t *testing.T) {
	f := s13RotationFixture(t)
	keys, e := s13Rotation(f.p, f.o, f.original)
	if e != nil || keys.old != f.original || keys.next != hex.EncodeToString(f.successor[32:]) || keys.effective != 7 || len(keys.original) != 4 {
		t.Fatal("valid signed rotation refused", e)
	}
	// Operation zero is valid, as is the full uint32 operation domain.
	f.p.Rotation.AcceptedOperation = math.MaxUint32
	if _, e := s13Rotation(f.p, f.o, f.original); e != nil {
		t.Fatal("uint32 operation index refused", e)
	}
	if e := s12OriginalSets(nil, &f.p, f.o.Height); e == nil {
		t.Fatal("original-only lane admitted rotation")
	}
	cases := map[string]func(*s13DataRotation){
		"absent":               func(f *s13DataRotation) { f.p.Rotation = nil },
		"terminal":             func(f *s13DataRotation) { f.p.Terminal = true },
		"wrong-independent-id": func(f *s13DataRotation) { f.o.EffectiveRotationID = strings.Repeat("61", 32) },
		"zero-independent-id":  func(f *s13DataRotation) { f.o.EffectiveRotationID = strings.Repeat("00", 32) },
		"unrecomputed-request-id": func(f *s13DataRotation) {
			f.p.Rotation.IDHex = strings.Repeat("61", 32)
			f.o.EffectiveRotationID = f.p.Rotation.IDHex
		},
		"wrong-original-slot":   func(f *s13DataRotation) { f.original = f.p.Roster[1].ConsensusHex },
		"successor-as-original": func(f *s13DataRotation) { f.original = hex.EncodeToString(f.successor[32:]) },
		"wrong-pool": func(f *s13DataRotation) {
			raw, _ := hex.DecodeString(f.p.Rotation.RequestHex)
			pool, _ := hex.DecodeString(f.p.Roster[1].PoolHex)
			copy(raw[168:200], pool)
			f.sign(raw[:305])
		},
		"context-network":       func(f *s13DataRotation) { f.p.NetworkHex = strings.Repeat("62", 32) },
		"context-genesis":       func(f *s13DataRotation) { f.p.GenesisHex = strings.Repeat("62", 32) },
		"context-config":        func(f *s13DataRotation) { f.p.ConfigHex = strings.Repeat("62", 32) },
		"context-proof":         func(f *s13DataRotation) { f.p.ProofHex = strings.Repeat("62", 32) },
		"context-state-binding": func(f *s13DataRotation) { f.p.StateBindingHex = strings.Repeat("62", 32) },
		"operator-signature":    func(f *s13DataRotation) { f.alter(305, false) },
		"possession-signature":  func(f *s13DataRotation) { f.alter(369, false) },
		"crossed-signature-domains": func(f *s13DataRotation) {
			raw, _ := hex.DecodeString(f.p.Rotation.RequestHex)
			operator := append([]byte(nil), raw[305:369]...)
			copy(raw[305:369], raw[369:433])
			copy(raw[369:433], operator)
			f.p.Rotation.RequestHex = hex.EncodeToString(raw)
			f.p.Rotation.IDHex = hex.EncodeToString(namGenesisDigest("CEC/DPoS/rotation-request/v1", raw))
			f.o.EffectiveRotationID = f.p.Rotation.IDHex
		},
		"magic":                        func(f *s13DataRotation) { f.alter(0, true) },
		"scheme":                       func(f *s13DataRotation) { f.alter(296, true) },
		"second-sequence":              func(f *s13DataRotation) { f.alter(297, true) },
		"successor-role-collision":     func(f *s13DataRotation) { f.p.Roster[1].FinancialHex = hex.EncodeToString(f.successor[32:]) },
		"accepted-zero":                func(f *s13DataRotation) { f.p.Rotation.AcceptedHeight = 0 },
		"accepted-after-tip":           func(f *s13DataRotation) { f.p.Rotation.AcceptedHeight = 9 },
		"accepted-after-emission":      func(f *s13DataRotation) { f.p.Rotation.AcceptedHeight = 6 },
		"pending":                      func(f *s13DataRotation) { f.p.Rotation.EmittedHeight, f.p.Rotation.EffectiveHeight = nil, nil },
		"unemitted":                    func(f *s13DataRotation) { f.p.Rotation.EmittedHeight = nil },
		"scheduled":                    func(f *s13DataRotation) { f.p.Rotation.EffectiveHeight = nil },
		"emitted-zero":                 func(f *s13DataRotation) { *f.p.Rotation.EmittedHeight = 0 },
		"emitted-non-epoch":            func(f *s13DataRotation) { *f.p.Rotation.EmittedHeight = 4 },
		"emitted-after-tip":            func(f *s13DataRotation) { *f.p.Rotation.EmittedHeight = 10 },
		"effective-zero":               func(f *s13DataRotation) { *f.p.Rotation.EffectiveHeight = 0 },
		"effective-wrong-delay":        func(f *s13DataRotation) { *f.p.Rotation.EffectiveHeight = 8 },
		"future-effective":             func(f *s13DataRotation) { f.p.Height, f.o.Height = 6, 6 },
		"effective-after-selected-tip": func(f *s13DataRotation) { f.o.Height = 6 },
		"height-dependency-domain":     func(f *s13DataRotation) { f.p.Height, f.o.Height = math.MaxInt64, math.MaxInt64 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := s13RotationFixture(t)
			mutate(&f)
			if _, e := s13Rotation(f.p, f.o, f.original); e == nil {
				t.Fatal("invalid selected rotation accepted")
			}
		})
	}
}

func s13NativeSet(t *testing.T, rows []operationalPower) *types.ValidatorSet {
	t.Helper()
	vals := make([]*types.Validator, 0, len(rows))
	for _, row := range rows {
		raw, e := hex.DecodeString(row.KeyHex)
		if e != nil {
			t.Fatal(e)
		}
		vals = append(vals, types.NewValidator(cmted25519.PubKey(raw), row.Power))
	}
	return types.NewValidatorSet(vals)
}

func TestS13HeightDependentNativeSetsDATA(t *testing.T) {
	f := s13RotationFixture(t)
	keys, e := s13Rotation(f.p, f.o, f.original)
	if e != nil {
		t.Fatal(e)
	}
	for _, height := range []int64{1, 6, 7, 8, 9, 10} {
		eligible := []string{}
		for _, m := range f.p.Roster {
			if height < keys.effective || m.ConsensusHex != keys.old {
				eligible = append(eligible, m.ConsensusHex)
			}
		}
		if height >= keys.effective {
			eligible = append(eligible, keys.next)
		}
		sort.Strings(eligible)
		for n := 1; n <= 4; n++ {
			rows, total := []operationalPower{}, int64(0)
			for i, key := range eligible[:n] {
				power := int64(7 + 11*i)
				rows, total = append(rows, operationalPower{KeyHex: key, Power: power}), total+power
			}
			set := s13NativeSet(t, rows)
			if e := captureOriginalSet(keys, set, height); e != nil || set.TotalVotingPower() != total {
				t.Fatal("real subset or unequal native powers refused", height, n, e)
			}
		}
	}
	for _, tc := range []struct {
		name, key string
		height    int64
	}{
		{"early-successor", keys.next, 6}, {"replaced-at-effective", keys.old, 7},
		{"replaced-returns", keys.old, 10}, {"foreign-before", strings.Repeat("71", 32), 6},
		{"second-successor", strings.Repeat("72", 32), 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set := s13NativeSet(t, []operationalPower{{KeyHex: tc.key, Power: 19}})
			if captureOriginalSet(keys, set, tc.height) == nil {
				t.Fatal("ineligible native key accepted")
			}
		})
	}
	for _, rows := range [][]operationalPower{
		nil,
		make([]operationalPower, 5),
		{{KeyHex: keys.next, Power: 0}},
		{{KeyHex: keys.next, Power: -1}},
		{{KeyHex: keys.next, Power: types.MaxTotalVotingPower + 1}},
		{{KeyHex: keys.next, Power: 1}, {KeyHex: keys.next, Power: 2}},
	} {
		if _, e := keys.set(rows, 7); e == nil {
			t.Fatal("invalid count, duplicate key, or actual power accepted")
		}
	}
	rows := []operationalPower{{KeyHex: keys.next, Power: types.MaxTotalVotingPower}, {KeyHex: f.p.Roster[1].ConsensusHex, Power: 1}}
	sort.Slice(rows, func(i, j int) bool { return rows[i].KeyHex < rows[j].KeyHex })
	if _, e := keys.set(rows, 7); e == nil {
		t.Fatal("aggregate native power limit ignored")
	}
}

func TestS13VersionedReportContractDATA(t *testing.T) {
	f := s13RotationFixture(t)
	base := s12Report{
		Schema: "cec-dpos-stopped-native-history-export-v1", Status: "DATA", Scope: s12Scope,
		RunID: f.o.RunID, Profile: f.o.Profile, Config: f.o.Config, Genesis: f.o.Genesis,
		NativeConfig: f.o.NativeConfig, ReceiptHash: f.o.ReceiptHash, ChainID: "cec0-data-only",
		PublicKey: f.original, NodeID: strings.Repeat("73", 20), Height: 8,
		TipBlockHash: strings.Repeat("74", 32), Files: 26, Bytes: 1234,
		Digest: strings.Repeat("75", 32), Unchanged: true, Exporter: strings.Repeat("76", 32),
	}
	common := []string{"schema", "status", "scope", "run_id", "profile_hash", "config_hash", "genesis_sha256", "native_config_sha256", "provision_receipt_sha256", "chain_id", "public_key_hex", "node_id", "height", "tip_block_hash_hex", "tip_commit_canonical", "closure_files", "closure_bytes", "closure_sha256", "source_unchanged", "exporter_sha256"}
	extra := []string{"mode", "rotation_id_hex", "rotation_pool_hex", "successor_consensus_key_hex", "rotation_accepted_height", "rotation_accepted_operation", "rotation_emitted_height", "rotation_effective_height"}
	for _, version := range []string{"v1", "v2-zero-operation", "v2-max-operation"} {
		t.Run(version, func(t *testing.T) {
			var report any = base
			want := append([]string(nil), common...)
			if version != "v1" {
				r := s13Report{s12Report: base, Mode: "effective-single-rotation", RotationID: f.p.Rotation.IDHex,
					RotationPool: f.p.Roster[0].PoolHex, Successor: hex.EncodeToString(f.successor[32:]),
					AcceptedHeight: 2, EmittedHeight: 5, EffectiveHeight: 7}
				r.Schema = "cec-dpos-stopped-native-history-export-v2"
				if version == "v2-max-operation" {
					r.AcceptedOperation = math.MaxUint32
				}
				report = r
				want = append(want, extra...)
			}
			dir := t.TempDir()
			if e := os.Chmod(dir, 0700); e != nil {
				t.Fatal(e)
			}
			var out bytes.Buffer
			if e := s12Finish(dir, report, &out, time.Now().Add(time.Minute)); e != nil {
				t.Fatal(e)
			}
			raw, e := os.ReadFile(filepath.Join(dir, "export.json"))
			if e != nil || !bytes.Equal(raw, out.Bytes()) || len(raw) > 64*1024 || raw[len(raw)-1] != '\n' {
				t.Fatal("bounded report/stdout bytes differ", e)
			}
			dec := json.NewDecoder(bytes.NewReader(raw))
			if token, e := dec.Token(); e != nil || token != json.Delim('{') {
				t.Fatal("report is not one object")
			}
			order, fields := []string{}, map[string]json.RawMessage{}
			for dec.More() {
				token, e := dec.Token()
				if e != nil {
					t.Fatal(e)
				}
				name := token.(string)
				var value json.RawMessage
				if e := dec.Decode(&value); e != nil {
					t.Fatal(e)
				}
				order, fields[name] = append(order, name), value
			}
			if token, e := dec.Token(); e != nil || token != json.Delim('}') {
				t.Fatal("report object end")
			}
			if _, e := dec.Token(); e != io.EOF || !reflect.DeepEqual(order, want) || len(fields) != len(want) {
				t.Fatal("report fields/order/trailing data", order, e)
			}
			integers := map[string]bool{"height": true, "closure_files": true, "closure_bytes": true, "rotation_accepted_height": true, "rotation_accepted_operation": true, "rotation_emitted_height": true, "rotation_effective_height": true}
			for name, raw := range fields {
				switch {
				case integers[name]:
					if !regexp.MustCompile(`^(0|[1-9][0-9]*)$`).Match(raw) {
						t.Fatal("report integer changed type", name, string(raw))
					}
				case name == "tip_commit_canonical" || name == "source_unchanged":
					var value bool
					if json.Unmarshal(raw, &value) != nil || value != (name == "source_unchanged") {
						t.Fatal("report boolean meaning/type", name)
					}
				default:
					var value string
					if json.Unmarshal(raw, &value) != nil || string(raw) == "null" {
						t.Fatal("report string changed type", name)
					}
				}
			}
			var original string
			if json.Unmarshal(fields["public_key_hex"], &original) != nil || original != f.original {
				t.Fatal("report lost original slot identity")
			}
		})
	}
}
