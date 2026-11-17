package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/cometbft/cometbft/crypto/ed25519"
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
		fold, err := newContinuityFold(p)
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
	got, n, err := a7EntryControl(types.Tx(frame(nil, body)))
	if err != nil || n != 1 || !bytes.Equal(got, candidate) {
		t.Fatal("ordinary control receipt failed native extraction", err)
	}
	for _, marker := range []string{"CECADM01", "CECADM02", "CECRSG01"} {
		got, n, err = a7EntryControl(types.Tx(frame(nil, append([]byte(marker), body...))))
		if err != nil || len(got) != 0 || n != 0 {
			t.Fatal("admission DATA counted as an accepted control", err)
		}
	}
	if _, _, err := a7EntryControl(types.Tx(frame(nil, append(body, 1)))); err == nil {
		t.Fatal("corrupt receipt tail accepted")
	}
	group := []byte("CEC-NAM-FEE-GROUP\x00")
	for i := 0; i < 3; i++ {
		group = frame(group, []byte{1})
	}
	group = append(group, 1)
	group = append(group, make([]byte, 129)...)
	group = frame(group, []byte{1})
	group = frame(group, []byte{2})
	got, n, err = a7EntryControl(types.Tx(frame(nil, group)))
	if err != nil || len(got) != 0 || n != 2 {
		t.Fatal("fee group did not advance flattened operation position", err)
	}
}
