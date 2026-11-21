package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	dbm "github.com/cometbft/cometbft-db"
	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/libs/log"
	"github.com/cometbft/cometbft/store"
	"github.com/cometbft/cometbft/types"
)

func a7TestRecords(t *testing.T, count int) (operationalProjection, []a7ControlRow, []string) {
	t.Helper()
	id := func(n byte) string { return hex.EncodeToString(bytes.Repeat([]byte{n}, 32)) }
	p := operationalProjection{
		Schema: a7ProjectionSchema, ProfileHex: a7Profile, NetworkHex: id(1), GenesisHex: id(2),
		ConfigHex: id(3), ProofHex: id(4), StateBindingHex: id(5), Height: int64(count * 5),
	}
	network, _ := hex.DecodeString(p.NetworkHex)
	var admin, old ed25519.PrivKey
	var pool []byte
	for i := 0; i < 4; i++ {
		operator, native, financial := ed25519.GenPrivKey(), ed25519.GenPrivKey(), ed25519.GenPrivKey()
		key := native.PubKey().Bytes()
		poolID := continuityDigest("NAM/DPoS/stable-pool/v1", network, operator.PubKey().Bytes())
		reg := b03Registration(poolID, operator.PubKey().Bytes(), key)
		member := operationalMember{
			PoolHex: hex.EncodeToString(poolID), OperatorHex: hex.EncodeToString(operator.PubKey().Bytes()),
			ConsensusHex: hex.EncodeToString(key), FinancialHex: hex.EncodeToString(financial.PubKey().Bytes()),
		}
		p.Roster = append(p.Roster, member)
		p.LiveCandidates = append(p.LiveCandidates, continuityRegistration{member.PoolHex, hex.EncodeToString(reg)})
		p.FinancialMapping = append(p.FinancialMapping, continuityFinancial{member.PoolHex, member.FinancialHex})
		if i == 0 {
			admin, old, pool = operator, native, poolID
		}
	}
	var rows []a7ControlRow
	keys := []string{hex.EncodeToString(old.PubKey().Bytes())}
	context := bytes.Repeat([]byte{7}, 128)
	for i := 1; i <= count; i++ {
		next := ed25519.GenPrivKey()
		r := []byte("CECLIVE3")
		for _, value := range []string{p.NetworkHex, p.GenesisHex, p.ConfigHex, p.ProofHex, p.StateBindingHex} {
			raw, _ := hex.DecodeString(value)
			r = append(r, raw...)
		}
		r = append(r, continuityDigest("NAM/context", context)...)
		r = append(r, pool...)
		r = append(r, bytes.Repeat([]byte{8}, 32)...)
		r = binary.LittleEndian.AppendUint64(r, uint64(i))
		r = append(r, 8)
		r = append(r, old.PubKey().Bytes()...)
		r = append(r, next.PubKey().Bytes()...)
		pop, err := next.Sign(continuityDigest("CEC/DPoS/continuity-consensus-possession/NOT-A-VOTE/v1", r))
		if err != nil {
			t.Fatal(err)
		}
		r = append(r, pop...)
		body := append([]byte("NAM3\x0a"), context...)
		body = append(body, make([]byte, 42)...)
		if i%2 == 0 {
			body = append(body, 0) // NoExpiration
		} else {
			body = append(body, 1)
			body = binary.LittleEndian.AppendUint64(body, uint64(i*5-1)) // ThroughHeight
		}
		body = binary.LittleEndian.AppendUint32(body, uint32(len(r)))
		body = append(body, r...)
		sig, err := admin.Sign(continuityDigest("NAM/authorization", body, nil))
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, a7ControlRow{continuityControl{AcceptedHeight: int64(i * 5)}, append(append(body, 0, 0, 0, 0), sig...)})
		keys = append(keys, hex.EncodeToString(next.PubKey().Bytes()))
		old = next
	}
	return p, rows, keys
}

func a7TestChunk(p operationalProjection, tip string, ordinal uint64, rows ...a7ControlRow) []byte {
	raw := []byte("CECA7CT1")
	config, _ := hex.DecodeString(p.ConfigHex)
	before, _ := hex.DecodeString(tip)
	raw = append(raw, config...)
	raw = append(raw, before...)
	raw = binary.LittleEndian.AppendUint64(raw, ordinal)
	raw = binary.LittleEndian.AppendUint32(raw, uint32(len(rows)))
	for _, row := range rows {
		raw = binary.LittleEndian.AppendUint64(raw, uint64(row.coordinate.AcceptedHeight))
		raw = binary.LittleEndian.AppendUint32(raw, row.coordinate.AcceptedOperation)
		raw = binary.LittleEndian.AppendUint32(raw, uint32(len(row.candidate)))
		raw = append(raw, row.candidate...)
	}
	return raw
}

func TestA7RetainedControlsGrowAndFreshlyReopen(t *testing.T) {
	const count = 70
	p, rows, keys := a7TestRecords(t, count)
	directory := testDirectory(t)
	tip, previousTip := zeroHash, zeroHash
	for i, row := range rows {
		raw := a7TestChunk(p, tip, uint64(i), row)
		if err := os.WriteFile(filepath.Join(directory, fmt.Sprintf("%016x.bin", i)), raw, 0600); err != nil {
			t.Fatal(err)
		}
		previousTip, tip = tip, sha(raw)
	}
	for _, reopen := range []bool{false, true} {
		fold, err := newContinuityFold(p, nil)
		if err != nil {
			t.Fatal(err)
		}
		stream := a7ControlStream{directory: directory, config: p.ConfigHex, tip: zeroHash}
		for i, expected := range rows {
			if reopen && i == 64 && (stream.next != 64 || stream.tip == zeroHash) {
				t.Fatal("lost streamed prefix")
			}
			got, err := stream.take(count)
			if err != nil || !bytes.Equal(got.candidate, expected.candidate) ||
				got.coordinate != expected.coordinate || fold.apply(p, got.coordinate, got.candidate, true) != nil {
				t.Fatalf("control %d refused: %v", i, err)
			}
			effect := got.coordinate.AcceptedHeight + 2
			history := fold.keys.continuity
			if !history.eligible(keys[i], effect-1) || history.eligible(keys[i+1], effect-1) ||
				history.eligible(keys[i], effect) || !history.eligible(keys[i+1], effect) {
				t.Fatalf("exact eligibility boundary changed at %d", effect)
			}
		}
		if stream.next != count || stream.tip != tip || fold.matchProjection(p) != nil {
			t.Fatal("checked authority differs after complete stream")
		}
		if _, err := stream.take(count + 1); err == nil {
			t.Fatal("missing next row authorized")
		}
	}
	raw := a7TestChunk(p, previousTip, count-1, rows[count-1])
	for name, changed := range map[string][]byte{
		"omitted-row": raw[:84],
		"trailing":    append(append([]byte(nil), raw...), 1),
		"truncated":   raw[:len(raw)-1],
		"crossed":     a7TestChunk(p, zeroHash, count-1, rows[count-1]),
		"duplicated":  a7TestChunk(p, previousTip, count-1, rows[count-1], rows[count-1]),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeA7ControlChunk(changed, p.ConfigHex, previousTip, count-1, count); err == nil {
				t.Fatal("invalid retained control chunk accepted")
			}
		})
	}
}

func TestA7ControlMatchesOnlyNativeReceiptAndExactOperation(t *testing.T) {
	_, rows, _ := a7TestRecords(t, 1)
	frame := func(out, value []byte) []byte {
		return append(binary.LittleEndian.AppendUint32(out, uint32(len(value))), value...)
	}
	candidate := rows[0].candidate
	body := frame(nil, candidate)
	body = frame(body, []byte{1})
	body = frame(body, []byte{2})
	got, n, err := a7EntryControl(types.Tx(frame(nil, body)), a7ProjectionSchema)
	if err != nil || n != 1 || !bytes.Equal(got, candidate) {
		t.Fatal("ordinary control receipt failed native extraction", err)
	}
	for _, marker := range []string{"CECADM01", "CECADM02", "CECRSG01"} {
		got, n, err = a7EntryControl(types.Tx(frame(nil, append([]byte(marker), body...))), a7ProjectionSchema)
		if err != nil || len(got) != 0 || n != 0 {
			t.Fatal("admission DATA counted as an accepted control", err)
		}
	}
	if _, _, err := a7EntryControl(types.Tx(frame(nil, append(body, 1))), a7ProjectionSchema); err == nil {
		t.Fatal("corrupt receipt tail accepted")
	}
	group := frame([]byte("CEC-NAM-FEE-GROUP\x00"), []byte("NAM3\x01"))
	for i := 0; i < 2; i++ {
		group = frame(group, []byte{1})
	}
	contributed := append(append([]byte(nil), group...), 1)
	contributed = append(contributed, make([]byte, 129)...)
	contributed = frame(contributed, []byte{1})
	contributed = frame(contributed, []byte{2})
	got, n, err = a7EntryControl(types.Tx(frame(nil, contributed)), a7ProjectionSchema)
	if err != nil || len(got) != 0 || n != 2 {
		t.Fatal("fee group did not advance flattened operation position", err)
	}
	if _, _, err := a7EntryControl(types.Tx(frame(nil, contributed)), s01ProjectionSchema); err == nil {
		t.Fatal("S01 joined a new group fee contribution")
	}
	got, n, err = a7EntryControl(types.Tx(frame(nil, append(group, 0))), s01ProjectionSchema)
	if err != nil || len(got) != 0 || n != 1 {
		t.Fatal("S01 refused a group with only the original transfer", err)
	}
	direct := frame(nil, append([]byte("NAM3"), 2))
	direct = frame(frame(direct, []byte{1}), []byte{2})
	if _, _, err := a7EntryControl(types.Tx(frame(nil, direct)), s01ProjectionSchema); err == nil {
		t.Fatal("S01 joined a standalone fee contribution")
	}
	wrapped := frame([]byte("CEC-NAM-FEE-GROUP\x00"), []byte("NAM3\x02"))
	wrapped = append(frame(frame(wrapped, []byte{1}), nil), 0)
	if _, _, err := a7EntryControl(types.Tx(frame(nil, wrapped)), s01ProjectionSchema); err == nil {
		t.Fatal("S01 joined a contribution represented as a group target")
	}
	s02 := append(append([]byte(nil), group...), 1)
	s02 = append(s02, make([]byte, 129)...)
	s02 = frame(frame(s02, []byte("NAM3\x02")), []byte{2})
	if got, n, err := a7EntryControl(types.Tx(frame(nil, s02)), s02ProjectionSchema); err != nil || len(got) != 0 || n != 2 {
		t.Fatal("S02 failed to count a target and its contribution", err)
	}
	for _, raw := range [][]byte{contributed, direct, wrapped} {
		if _, _, err := a7EntryControl(types.Tx(frame(nil, raw)), s02ProjectionSchema); err == nil {
			t.Fatal("S02 accepted a wrong-kind or standalone fee contribution")
		}
	}

}

func TestS02OptionalProtectedOwnerBinding(t *testing.T) {
	root := "/local-work/.local/dpos-s02/fixture"
	key := sha([]byte("selected payer"))
	binding := func() map[string]any {
		roles := map[string]string{
			"provider":          "pndr-s17-provider-request-file-v1",
			"archive":           "pndr-s17-archive-request-file-v1",
			"envelope":          "pndr-nd1-open-stdio-v1",
			"seal":              "pndr-nd1-seal-stdio-v1",
			"contact":           "pndr-contact-history-stdio-v1",
			"verifier":          "pndr-native-archive-private-root-stdio-v1",
			"current_discovery": "pndr-current-discovery-request-file-v1",
		}
		workers := map[string]map[string]string{}
		for role, abi := range roles {
			workers[role] = map[string]string{
				"path": "/pins/" + role, "sha256_hex": sha([]byte(role)), "abi": abi,
			}
		}
		return map[string]any{
			"schema_version":      "cec-dpos-s02-protected-owner-binding-v1",
			"restored_owner_root": root + "/recovered/account",
			"capacity_id_hex":     "355016fdfc09e9f46c95edfc167ff0375e28a48204e1982f4724cc691a62c807",
			"owners": []map[string]string{{
				"owner": "payer", "owner_key_hex": key,
				"owner_root": root + "/owner/account", "endpoint_root": root + "/p",
			}},
			"workers": workers,
		}
	}
	check := func(schema, field string, value any) bool {
		raw, err := json.Marshal(map[string]any{field: value})
		if err != nil {
			t.Fatal(err)
		}
		var permit struct {
			Binding json.RawMessage `json:"pndr_binding"`
		}
		return strictJSON(raw, &permit) == nil &&
			optionalS02ProtectedOwnerBinding(schema, raw, permit.Binding, root, key)
	}
	if !optionalS02ProtectedOwnerBinding(s02DescriptorSchema, []byte("{}"), nil, root, key) ||
		!check(s02DescriptorSchema, "pndr_binding", binding()) {
		t.Fatal("S02 rejected an engine-only or exact protected owner permit")
	}
	if check(s01DescriptorSchema, "pndr_binding", binding()) ||
		check(a8DescriptorSchema, "pndr_binding", binding()) ||
		check(s02DescriptorSchema, "PNDR_BINDING", binding()) ||
		check(s02DescriptorSchema, "pndr_binding", nil) {
		t.Fatal("crossed, misspelled, or null protected binding accepted")
	}
	for _, change := range []func(map[string]any){
		func(v map[string]any) { v["capacity_id_hex"] = sha([]byte("other capacity")) },
		func(v map[string]any) { v["restored_owner_root"] = root + "/owner/account" },
		func(v map[string]any) {
			v["owners"].([]map[string]string)[0]["owner_key_hex"] = sha([]byte("other payer"))
		},
		func(v map[string]any) {
			v["workers"].(map[string]map[string]string)["provider"]["path"] = "/pins/./provider"
		},
		func(v map[string]any) {
			v["workers"].(map[string]map[string]string)["seal"]["abi"] = "pndr-nd1-open-stdio-v1"
		},
		func(v map[string]any) {
			workers := v["workers"].(map[string]map[string]string)
			workers["seal"]["sha256_hex"] = workers["envelope"]["sha256_hex"]
		},
	} {
		changed := binding()
		change(changed)
		if check(s02DescriptorSchema, "pndr_binding", changed) {
			t.Fatal("invalid protected owner/worker binding accepted")
		}
	}
}

func TestS01ExactResourceOnlyExecutionPolicy(t *testing.T) {
	valid := []byte(`{"min_free_bytes":1,"min_free_inodes":1}`)
	execution, err := liveExecution(valid, true)
	if err != nil {
		t.Fatal(err)
	}
	selection := a7Authorization{Synthetic: true, Root: t.TempDir(), Execution: execution}
	if err := selection.check(time.Unix(-1, 0), nativeMaxHeight); err != nil {
		t.Fatal("S01 failed a representable height without a lease deadline", err)
	}
	if err := selection.check(time.Now(), nativeMaxHeight+1); err == nil {
		t.Fatal("S01 accepted an unrepresentable native height")
	}
	selection.Execution.MinFreeBytes = ^uint64(0)
	if err := selection.check(time.Now(), 1); err == nil {
		t.Fatal("S01 accepted an unavailable resource reserve")
	}
	if _, err := liveExecution(valid, false); err == nil {
		t.Fatal("A8 accepted a resource-only permit")
	}
	bounded := []byte(`{"not_before_unix":5,"expires_unix":10,"max_native_height":10,"max_fresh_work":1,"min_free_bytes":1,"min_free_inodes":1}`)
	if _, err := liveExecution(bounded, false); err != nil {
		t.Fatal("A8 exact bounded permit rejected", err)
	}
	for _, raw := range []string{
		string(bounded), `{"min_free_bytes":0,"min_free_inodes":1}`, `{"min_free_bytes":1}`,
		`{"MIN_FREE_BYTES":1,"min_free_inodes":1}`,
		`{"min_free_bytes":1,"min_free_bytes":1,"min_free_inodes":1}`,
	} {
		if _, err := liveExecution([]byte(raw), true); err == nil {
			t.Fatalf("S01 accepted a different execution policy %s", raw)
		}
	}
}

func TestA8RetainedPossessionBeforeEntry(t *testing.T) {
	p, _, _ := a7TestRecords(t, 4)
	p.Schema, p.ProfileHex = a8ProjectionSchema, a8Profile
	ctx := bytes.Repeat([]byte{7}, 128)
	contextID := continuityDigest("NAM/context", ctx)
	operator, financial := ed25519.GenPrivKey(), ed25519.GenPrivKey()
	operatorKey, financialKey := operator.PubKey().Bytes(), financial.PubKey().Bytes()
	network, _ := hex.DecodeString(p.NetworkHex)
	pool := continuityDigest("NAM/DPoS/stable-pool/v1", network, operatorKey)
	poolHex := hex.EncodeToString(pool)
	fold, err := newContinuityFold(p, nil)
	if err != nil {
		t.Fatal(err)
	}

	statement := func(action byte, sequence uint64, payload []byte) []byte {
		tag := "CECLIVE3"
		if action == 1 {
			tag = "CECLIVE2"
		}
		raw := []byte(tag)
		for _, field := range []string{p.NetworkHex, p.GenesisHex, p.ConfigHex, p.ProofHex, p.StateBindingHex} {
			b, _ := hex.DecodeString(field)
			raw = append(raw, b...)
		}
		raw = append(raw, contextID...)
		raw = append(raw, pool...)
		raw = append(raw, bytes.Repeat([]byte{8}, 32)...)
		raw = binary.LittleEndian.AppendUint64(raw, sequence)
		return append(append(raw, action), payload...)
	}

	type verifiedControl struct {
		coordinate continuityControl
		candidate  []byte
	}
	var controls []verifiedControl
	apply := func(height int64, raw, possession []byte) {
		t.Helper()
		raw = append(bytes.Clone(raw), possession...)
		body := append([]byte("NAM3\x0a"), ctx...)
		body = append(body, make([]byte, 43)...)
		body = binary.LittleEndian.AppendUint32(body, uint32(len(raw)))
		body = append(body, raw...)
		sig, err := operator.Sign(continuityDigest("NAM/authorization", body, nil))
		if err != nil {
			t.Fatal(err)
		}
		candidate := append(append(body, 0, 0, 0, 0), sig...)
		coordinate := continuityControl{AcceptedHeight: height}
		if err := fold.apply(p, coordinate, candidate, true); err != nil {
			t.Fatal(err)
		}
		controls = append(controls, verifiedControl{coordinate, candidate})
	}

	newCustody := func(action byte, preceding string) (identity, genesisPopRequest, genesisPopResult) {
		t.Helper()
		root := testDirectory(t)
		home, directory := filepath.Join(root, "native"), filepath.Join(root, "guard")
		id, err := provision(home, directory)
		if err != nil {
			t.Fatal(err)
		}
		pub, _ := hex.DecodeString(id.PublicKey)
		var body []byte
		if action == 1 {
			registration := b03Registration(pool, operatorKey, pub)
			p.LiveCandidates = append(p.LiveCandidates, continuityRegistration{poolHex, hex.EncodeToString(registration)})
			body = statement(action, 1, registration)
		} else {
			old, _ := hex.DecodeString(preceding)
			body = statement(action, 3, append(old, pub...))
		}
		pop := genesisPopRequest{Schema: continuityLivePopSchema, Context: hex.EncodeToString(contextID),
			ContinuityHex: hex.EncodeToString(body), Registration: genesisRegistration{Pool: poolHex,
				Operator: hex.EncodeToString(operatorKey), Consensus: id.PublicKey}}
		result, err := signGenesisPop(home, directory, pop)
		if err != nil {
			t.Fatal(err)
		}
		return id, pop, result
	}
	entrant, entrantPop, entrantResult := newCustody(1, "")
	successor, successorPop, successorResult := newCustody(8, entrant.PublicKey)
	applyPop := func(height int64, pop genesisPopRequest, result genesisPopResult) {
		t.Helper()
		request, _ := hex.DecodeString(pop.ContinuityHex)
		signature, _ := hex.DecodeString(result.Signature)
		apply(height, request, signature)
	}
	applyPop(1, entrantPop, entrantResult)
	financialEnroll := statement(7, 2, financialKey)
	enrollmentProof, err := financial.Sign(continuityDigest("CEC/DPoS/financial-enrollment-possession/NOT-A-VOTE/v1", financialEnroll))
	if err != nil {
		t.Fatal(err)
	}
	apply(2, financialEnroll, enrollmentProof)
	p.FinancialMapping = append(p.FinancialMapping, continuityFinancial{poolHex, hex.EncodeToString(financialKey)})
	applyPop(8, successorPop, successorResult)
	if err := fold.matchProjection(p); err != nil {
		t.Fatal(err)
	}
	for schema, profile := range map[string]string{s01ProjectionSchema: s01Profile, s02ProjectionSchema: s02Profile} {
		t.Run(schema, func(t *testing.T) {
			candidate := p
			candidate.Schema, candidate.ProfileHex = schema, profile
			selected := syntheticMembership{
				Entrant: entrant.PublicKey, Financial: hex.EncodeToString(financialKey),
				Successor: successor.PublicKey, Operator: hex.EncodeToString(operatorKey),
			}
			if _, err := newContinuityFold(candidate, nil); err == nil {
				t.Fatal("synthetic control fold accepted missing role selection")
			}
			checked, err := newContinuityFold(candidate, &selected)
			if err != nil {
				t.Fatal(err)
			}
			for i, control := range controls {
				wrong := selected
				switch i {
				case 0:
					wrong.Entrant = successor.PublicKey
				case 1:
					wrong.Financial = p.Roster[0].FinancialHex
				case 2:
					wrong.Successor = p.Roster[0].ConsensusHex
				}
				checked.synthetic = &wrong
				if err := checked.apply(candidate, control.coordinate, control.candidate, true); err == nil {
					t.Fatalf("synthetic control fold accepted genuine signed control at height %d with crossed role", control.coordinate.AcceptedHeight)
				}
				checked.synthetic = &selected
				if err := checked.apply(candidate, control.coordinate, control.candidate, true); err != nil {
					t.Fatal(err)
				}
			}
			if err := checked.matchProjection(candidate); err != nil {
				t.Fatal(err)
			}
		})
	}
	descriptor := &dposP3DescriptorData{Schema: a8DescriptorSchema, Genesis: p.GenesisHex, Profile: p.ProofHex}
	bound := binding{ValidatorIndex: -1, A8AuthorizationSHA256: p.NetworkHex, CECConfigHash: p.ConfigHex}
	variants := []struct {
		id          identity
		pop         genesisPopRequest
		result      genesisPopResult
		predecessor string
		action      byte
		entryHeight int64
	}{
		{entrant, entrantPop, entrantResult, "", 1, 7},
		{successor, successorPop, successorResult, entrant.PublicKey, 8, 12},
	}
	val := func(key string) *types.Validator {
		b, _ := hex.DecodeString(key)
		return types.NewValidator(ed25519.PubKey(b), 3)
	}
	for _, test := range variants {
		t.Run(fmt.Sprint(test.action), func(t *testing.T) {
			exact, err := retainedLivePossession(descriptor, bound, test.id, &test.pop, &test.result)
			if err != nil {
				t.Fatal(err)
			}
			member := &a8Member{Key: test.id.PublicKey, Financial: hex.EncodeToString(financialKey),
				Action: test.action, Predecessor: test.predecessor}
			if !member.matchesRequest(p.NetworkHex, &test.pop) {
				t.Fatal("selected native role refused")
			}
			floor := operationalFloor{Height: test.entryHeight - 1, BlockHashHex: p.NetworkHex,
				PartSetTotal: 1, PartSetHashHex: p.GenesisHex, AppHashHex: p.ConfigHex, NextValidatorsHashHex: p.ProofHex}
			view := &operationalView{floor: floor, a7History: &a7CheckedControls{fold: fold, firstNative: map[string]int64{member.Key: 0}}}
			view.state.Validators = types.NewValidatorSet([]*types.Validator{val(member.Key)})
			lastKey := p.Roster[0].ConsensusHex
			if test.predecessor != "" {
				lastKey = test.predecessor
				view.a7History.firstNative[lastKey] = 7
			}
			view.state.LastValidators = types.NewValidatorSet([]*types.Validator{val(lastKey)})
			db := dbm.NewMemDB()
			t.Cleanup(func() { db.Close() })
			blocks := store.NewBlockStore(db)
			for h := int64(1); h <= floor.Height; h++ {
				block := types.MakeBlock(h, nil, &types.Commit{}, nil)
				parts, err := block.MakePartSet(types.BlockPartSizeBytes)
				if err != nil {
					t.Fatal(err)
				}
				blocks.SaveBlock(block, parts, &types.Commit{Height: h, BlockID: types.BlockID{Hash: block.Hash(), PartSetHeader: parts.Header()}})
			}
			selection := &a7Authorization{Network: p.NetworkHex, Member: member}
			g := &guard{id: test.id, genesisPopIntent: &test.pop, genesisPopResult: &test.result,
				operational: &operationalAuthority{a7: selection, logger: log.NewNopLogger(), blocks: blocks}}
			encoded, _ := json.Marshal(floor)
			if _, err = member.checkedPossession(view, exact); err != nil {
				t.Fatal(err)
			}
			if err := g.installA8MemberFloor(view, string(encoded)); err != nil {
				t.Fatal("authenticated components refused at E-1 without either future commit", err)
			}
			if test.predecessor != "" {
				valid := view.state.Validators
				view.state.Validators = types.NewValidatorSet([]*types.Validator{val(member.Key), val(test.predecessor)})
				if err := g.installA8MemberFloor(view, string(encoded)); err == nil {
					t.Fatal("successor opened while predecessor could still sign")
				}
				view.state.Validators = valid
			}
			if err := g.installA8MemberFloor(view, ""); err == nil {
				t.Fatal("missing first-entry floor accepted")
			}
			if _, err := member.checkedPossession(view, p.GenesisHex); err == nil {
				t.Fatal("crossed retained possession accepted")
			}
			otherRole := *member
			otherRole.Financial = p.Roster[0].FinancialHex
			if _, err := otherRole.checkedPossession(view, exact); err == nil {
				t.Fatal("crossed financial enrollment accepted")
			}
			view.a7History.firstNative[member.Key] = test.entryHeight
			if err := g.installA8MemberFloor(view, string(encoded)); err == nil {
				t.Fatal("prior native membership recovered private signing history")
			}
		})
	}
}
