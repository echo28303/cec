package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	sm "github.com/cometbft/cometbft/state"
	"github.com/cometbft/cometbft/types"
)

const (
	a7ProjectionSchema  = "cec-native-authority-b10-a7-live-v1"
	a8ProjectionSchema  = "cec-native-authority-b10-a8-live-v1"
	s01ProjectionSchema = "cec-native-authority-dpos-s01-v1"
	s02ProjectionSchema = "cec-native-authority-dpos-s02-v1"
	a7ControlsDir       = "cec-native-controls-a7"
	a7ControlRows       = 32
	a7CandidateBytes    = 67000
	a7ControlFileBytes  = 84 + a7ControlRows*(16+a7CandidateBytes)
	zeroHash            = "0000000000000000000000000000000000000000000000000000000000000000"
)

var errA7Controls = errors.New("A7 retained controls disagree with authenticated native history")

type a7ControlRow struct {
	coordinate continuityControl
	candidate  []byte
}

type a7ControlStream struct {
	directory string
	config    string
	next      uint64
	tip       string
	rows      []a7ControlRow
}

func (s *a7ControlStream) take(through uint64) (a7ControlRow, error) {
	if s.next >= through {
		return a7ControlRow{}, errA7Controls
	}
	if len(s.rows) == 0 {
		if privateDir(s.directory) != nil {
			return a7ControlRow{}, errA7Controls
		}
		path := filepath.Join(s.directory, fmt.Sprintf("%016x.bin", s.next))
		raw, err := readFile(path, true, a7ControlFileBytes)
		if err != nil {
			return a7ControlRow{}, errA7Controls
		}
		rows, err := decodeA7ControlChunk(raw, s.config, s.tip, s.next, through)
		if err != nil {
			return a7ControlRow{}, err
		}
		s.rows, s.tip = rows, sha(raw)
	}
	row := s.rows[0]
	s.rows = s.rows[1:]
	s.next++
	return row, nil
}

func decodeA7ControlChunk(raw []byte, config, predecessor string, first, through uint64) ([]a7ControlRow, error) {
	if len(raw) < 84 || len(raw) > a7ControlFileBytes || string(raw[:8]) != "CECA7CT1" ||
		hex.EncodeToString(raw[8:40]) != config || hex.EncodeToString(raw[40:72]) != predecessor ||
		binary.LittleEndian.Uint64(raw[72:80]) != first {
		return nil, errA7Controls
	}
	n := uint64(binary.LittleEndian.Uint32(raw[80:84]))
	if first > through || n == 0 || n > a7ControlRows || n > through-first {
		return nil, errA7Controls
	}
	rows := make([]a7ControlRow, 0, n)
	raw = raw[84:]
	var block uint64
	var lastOperation uint32
	for i := uint64(0); i < n; i++ {
		if len(raw) < 16 {
			return nil, errA7Controls
		}
		h := binary.LittleEndian.Uint64(raw[:8])
		op := binary.LittleEndian.Uint32(raw[8:12])
		l := int(binary.LittleEndian.Uint32(raw[12:16]))
		raw = raw[16:]
		if h == 0 || h > (1<<63)-8 || i != 0 && (h != block || op <= lastOperation) ||
			l == 0 || l > a7CandidateBytes || l > len(raw) {
			return nil, errA7Controls
		}
		rows = append(rows, a7ControlRow{continuityControl{AcceptedHeight: int64(h), AcceptedOperation: op}, raw[:l]})
		raw = raw[l:]
		block, lastOperation = h, op
	}
	if len(raw) != 0 {
		return nil, errA7Controls
	}
	return rows, nil
}

type a7CheckedControls struct {
	fold        *continuityFold
	firstNative map[string]int64
	stream      a7ControlStream
	floor       operationalFloor
	root        string
}

// Scan only the extension of the last accepted native cut. The caller consumes
// this cache while checking a new view and retains it only after the complete
// native, application and signer join succeeds.
func (a *operationalAuthority) a7Keys(p operationalProjection, st sm.State, previous *a7CheckedControls) (operationalKeys, *a7CheckedControls, error) {
	if p.ControlCount == nil || !nonzeroRotationID(p.ControlRootHex) && *p.ControlCount != 0 ||
		!lowerHex(p.ControlTipHex, 32) || (*p.ControlCount == 0) != (p.ControlTipHex == zeroHash) {
		return operationalKeys{}, nil, errA7Controls
	}
	current, found := a.a7NativeCut(p, st)
	if !found {
		return operationalKeys{}, nil, errA7Controls
	}
	c := previous
	if c == nil {
		var selection *syntheticMembership
		if a.descriptor != nil {
			selection = a.descriptor.syntheticMembership
		}
		fold, err := newContinuityFold(p, selection)
		if err != nil {
			return operationalKeys{}, nil, err
		}
		validators := a.genesis.ValidatorHash()
		c = &a7CheckedControls{
			fold: fold,
			stream: a7ControlStream{
				directory: filepath.Join(a.home, "config", a7ControlsDir),
				config:    p.ConfigHex, tip: zeroHash,
			},
			floor: operationalFloor{
				AppHashHex:            hex.EncodeToString(a.genesis.AppHash),
				NextValidatorsHashHex: hex.EncodeToString(validators),
			},
		}
		if membershipProjection(p.Schema) && a.a7 != nil && a.a7.Member != nil {
			// Track only the selected keys whose previous membership is
			// needed to distinguish pristine entry from a later return.
			c.firstNative = map[string]int64{a.a7.Member.Key: 0}
			if a.a7.Member.Predecessor != "" {
				c.firstNative[a.a7.Member.Predecessor] = 0
			}
		}
	}
	if *p.ControlCount < c.stream.next || !a.extends(c.floor, current) ||
		(*p.ControlCount == c.stream.next && c.root != "" && c.root != p.ControlRootHex) {
		return operationalKeys{}, nil, errA7Controls
	}
	started := time.Now()
	from, before := c.floor.Height, c.stream.next
	for h := c.floor.Height + 1; h <= current.Height; h++ {
		if err := a.a7CheckBlockControls(p, st, h, c); err != nil {
			return operationalKeys{}, nil, err
		}
	}
	if c.stream.next != *p.ControlCount || len(c.stream.rows) != 0 || c.stream.tip != p.ControlTipHex ||
		c.fold.matchProjection(p) != nil {
		return operationalKeys{}, nil, errA7Controls
	}
	c.floor, c.root = current, p.ControlRootHex
	if a.logger != nil && (previous == nil || c.stream.next != before) {
		event := "CEC_A7_CONTROL_HISTORY_CHECKED"
		switch p.Schema {
		case a8ProjectionSchema:
			event = "CEC_A8_CONTROL_HISTORY_CHECKED"
		case s01ProjectionSchema:
			event = "CEC_S01_CONTROL_HISTORY_CHECKED"
		case s02ProjectionSchema:
			event = "CEC_S02_CONTROL_HISTORY_CHECKED"
		}
		a.logger.Info(event, "from", from, "through", current.Height,
			"controls", c.stream.next-before, "elapsed_ms", time.Since(started).Milliseconds())
	}
	return c.fold.keys, c, nil
}

func (a *operationalAuthority) a7NativeCut(p operationalProjection, st sm.State) (operationalFloor, bool) {
	if st.Validators == nil {
		return operationalFloor{}, false
	}
	f := operationalFloor{Height: p.Height, AppHashHex: p.AppHashHex, NextValidatorsHashHex: hex.EncodeToString(st.Validators.Hash())}
	if p.Height == 0 {
		return f, st.LastBlockID.IsZero() && bytes.Equal(st.AppHash, a.genesis.AppHash)
	}
	meta := a.blocks.LoadBlockMeta(p.Height)
	if meta == nil || !meta.BlockID.Equals(st.LastBlockID) || meta.Header.Height != p.Height ||
		!bytes.Equal(meta.Header.Hash(), st.LastBlockID.Hash) || p.BlockHashHex != hex.EncodeToString(st.LastBlockID.Hash) {
		return operationalFloor{}, false
	}
	f.BlockHashHex = p.BlockHashHex
	f.PartSetTotal = st.LastBlockID.PartSetHeader.Total
	f.PartSetHashHex = hex.EncodeToString(st.LastBlockID.PartSetHeader.Hash)
	return f, true
}

func (a *operationalAuthority) a7CheckBlockControls(p operationalProjection, st sm.State, h int64, c *a7CheckedControls) error {
	block := a.blocks.LoadBlock(h)
	meta := a.blocks.LoadBlockMeta(h)
	if block == nil || meta == nil || block.ValidateBasic() != nil || block.Height != h || block.ChainID != p.ChainID ||
		!bytes.Equal(block.Hash(), meta.BlockID.Hash) {
		return errA7Controls
	}
	current := st.LastValidators
	if h < p.Height {
		var err error
		current, err = a.state.LoadValidators(h)
		if err != nil || current == nil || current.ValidateBasic() != nil || len(current.Validators) > 32 ||
			!bytes.Equal(current.Hash(), block.ValidatorsHash) {
			return errA7Controls
		}
		for _, member := range current.Validators {
			if member.PubKey.Type() != "ed25519" ||
				!c.fold.keys.continuity.eligible(hex.EncodeToString(member.PubKey.Bytes()), h) {
				return errA7Controls
			}
		}
		commit := a.blocks.LoadBlockCommit(h)
		if operationalVerifyCommit(block, current, meta.BlockID, commit) != nil {
			return errA7Controls
		}
	}

	if len(c.firstNative) != 0 {
		if current == nil || current.ValidateBasic() != nil {
			return errA7Controls
		}
		for _, member := range current.Validators {
			key := hex.EncodeToString(member.PubKey.Bytes())
			if first, tracked := c.firstNative[key]; tracked && first == 0 {
				c.firstNative[key] = h
			}
		}
	}

	result, err := a.state.LoadFinalizeBlockResponse(h)
	if err != nil || result == nil || len(result.TxResults) != len(block.Data.Txs) {
		return errA7Controls
	}
	appHash, resultHash := st.AppHash, st.LastResultsHash
	if h != p.Height {
		next := a.blocks.LoadBlockMeta(h + 1)
		if next == nil || !meta.BlockID.Equals(next.Header.LastBlockID) ||
			!bytes.Equal(block.NextValidatorsHash, next.Header.ValidatorsHash) {
			return errA7Controls
		}
		appHash, resultHash = next.Header.AppHash, next.Header.LastResultsHash
	}
	if !bytes.Equal(result.AppHash, appHash) || !bytes.Equal(sm.TxResultsHash(result.TxResults), resultHash) {
		return errA7Controls
	}
	var position uint32
	for i, entry := range block.Data.Txs {
		if result.TxResults[i] == nil || result.TxResults[i].Code != 0 {
			return errA7Controls
		}
		candidate, operations, err := a7EntryControl(entry, p.Schema)
		if err != nil || operations > ^uint32(0)-position {
			return errA7Controls
		}
		if len(candidate) != 0 {
			row, err := c.stream.take(*p.ControlCount)
			if err != nil || row.coordinate.AcceptedHeight != h || row.coordinate.AcceptedOperation != position ||
				!bytes.Equal(row.candidate, candidate) || c.fold.apply(p, row.coordinate, row.candidate, true) != nil {
				return errA7Controls
			}
		}
		position += operations
	}
	return nil
}

func a7WireBytes(raw []byte) (part, tail []byte, ok bool) {
	if len(raw) < 4 {
		return nil, nil, false
	}
	n := uint64(binary.LittleEndian.Uint32(raw[:4]))
	tail = raw[4:]
	if n > uint64(len(tail)) {
		return nil, nil, false
	}
	return tail[:n], tail[n:], true
}

// Count flattened operations as the evaluator does. Admission markers and
// retained segment controls are bookkeeping entries. A fee group contains
// exactly one Transfer and its FeeContributions, with no administrative row.
func a7EntryControl(raw types.Tx, schema string) ([]byte, uint32, error) {
	body, tail, ok := a7WireBytes(raw)
	if !ok || len(tail) != 0 || len(body) < 8 {
		return nil, 0, errA7Controls
	}
	switch string(body[:8]) {
	case "CECADM01", "CECADM02", "CECRSG01":
		return nil, 0, nil
	}
	const group = "CEC-NAM-FEE-GROUP\x00"
	if bytes.HasPrefix(body, []byte(group)) {
		tail := body[len(group):]
		for i := 0; i < 3; i++ {
			var part []byte
			part, tail, ok = a7WireBytes(tail)
			if !ok {
				return nil, 0, errA7Controls
			}
			if syntheticProjection(schema) && i == 0 && (len(part) < 5 || string(part[:4]) != "NAM3" || part[4] != 1) {
				return nil, 0, errA7Controls
			}
		}
		if len(tail) == 0 || tail[0] > 8 || (schema == s01ProjectionSchema && tail[0] != 0) {
			return nil, 0, errA7Controls
		}
		n := uint32(tail[0])
		tail = tail[1:]
		for i := uint32(0); i < n; i++ {
			if len(tail) < 129 {
				return nil, 0, errA7Controls
			}
			tail = tail[129:]
			var payment []byte
			payment, tail, ok = a7WireBytes(tail)
			if !ok || (schema == s02ProjectionSchema && (len(payment) < 5 || string(payment[:4]) != "NAM3" || payment[4] != 2)) {
				return nil, 0, errA7Controls
			}
			var certificate []byte
			certificate, tail, ok = a7WireBytes(tail)
			if !ok || (schema == s02ProjectionSchema && len(certificate) == 0) {
				return nil, 0, errA7Controls
			}
		}
		if len(tail) != 0 {
			return nil, 0, errA7Controls
		}
		return nil, n + 1, nil
	}
	candidate, tail, ok := a7WireBytes(body)
	if !ok || len(candidate) < 5 || string(candidate[:4]) != "NAM3" || (syntheticProjection(schema) && candidate[4] == 2) {
		return nil, 0, errA7Controls
	}
	for i := 0; i < 2; i++ {
		var certificate []byte
		certificate, tail, ok = a7WireBytes(tail)
		if !ok || len(certificate) == 0 {
			return nil, 0, errA7Controls
		}
	}
	if len(tail) != 0 {
		return nil, 0, errA7Controls
	}
	if candidate[4] == 10 {
		return candidate, 1, nil
	}
	return nil, 1, nil
}
