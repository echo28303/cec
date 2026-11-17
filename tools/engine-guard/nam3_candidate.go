package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"unicode/utf8"

	"github.com/oasisprotocol/curve25519-voi/curve"
)

const (
	nam3CandidateMax    = 67000
	nam3ProofMax        = 65536
	nam3ContextStart    = 5
	nam3ContextEnd      = nam3ContextStart + 4*32
	nam3FieldsStart     = nam3ContextEnd + 32
	nam3ControlHead     = 8 + 8*32 + 8 + 1
	nam3MetadataMax     = 256
	nam3OriginMin       = 190
	nam3ControlMax      = nam3ControlHead + nam3OriginMin + nam3MetadataMax + 64
	nam3CommissionScale = 1_000_000
)

// Pasta Fp's modulus in the little-endian representation used by NAM fields.
var nam3FieldModulus = [32]byte{
	0x01, 0x00, 0x00, 0x00, 0xed, 0x30, 0x2d, 0x99,
	0x1b, 0xf9, 0x4c, 0x09, 0xfc, 0x98, 0x46, 0x22,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40,
}

var nam3ZeroID [32]byte

func nam3CanonicalField(field []byte) bool {
	for i := len(nam3FieldModulus) - 1; i >= 0; i-- {
		if field[i] != nam3FieldModulus[i] {
			return field[i] < nam3FieldModulus[i]
		}
	}
	return false
}

func nam3CanonicalKey(public []byte) bool {
	if len(public) != 32 {
		return false
	}
	encoded := curve.CompressedEdwardsY(public)
	var point curve.EdwardsPoint
	if _, err := point.SetCompressedY(&encoded); err != nil || point.IsSmallOrder() {
		return false
	}
	var canonical curve.CompressedEdwardsY
	return *canonical.SetEdwardsPoint(&point) == encoded
}

func verifyNAM3AdministrativeSignature(public, message, signature []byte) bool {
	return nam3CanonicalKey(public) && verifyRotationSignature(public, message, signature)
}

func nam3FieldList(raw []byte, maximum int, ordered bool) (fields, rest []byte, ok bool) {
	if len(raw) == 0 {
		return nil, nil, false
	}
	count := int(raw[0])
	if count > maximum || count*32 > len(raw)-1 {
		return nil, nil, false
	}
	fields, rest = raw[1:1+count*32], raw[1+count*32:]
	for i := 0; i < count; i++ {
		field := fields[i*32 : (i+1)*32]
		if bytes.Equal(field, nam3ZeroID[:]) || !nam3CanonicalField(field) {
			return nil, nil, false
		}
		if ordered {
			if i > 0 && bytes.Compare(fields[(i-1)*32:i*32], field) >= 0 {
				return nil, nil, false
			}
		} else {
			for j := 0; j < i; j++ {
				if bytes.Equal(fields[j*32:(j+1)*32], field) {
					return nil, nil, false
				}
			}
		}
	}
	return fields, rest, true
}

// Decode the current NAM administration grammar. The verified history supplies
// the trusted operator and accepted position. Admission is first-reserve consent,
// so decoding it does not impose a new deadline on a committed control.
func decodeNAM3AdministrativeCandidate(raw []byte) (statement, message, signature []byte, err error) {
	fail := func() ([]byte, []byte, []byte, error) {
		return nil, nil, nil, errors.New("canonical NAM3 administration candidate refused")
	}
	const minSize = nam3FieldsStart + 2 + 8 + 1 + 4 + nam3ControlHead + 4 + 64
	if len(raw) < minSize || len(raw) > nam3CandidateMax || string(raw[:4]) != "NAM3" || raw[4] != 10 {
		return fail()
	}
	root := raw[nam3ContextEnd:nam3FieldsStart]
	nullifiers, rest, ok := nam3FieldList(raw[nam3FieldsStart:], 3, true)
	if !ok {
		return fail()
	}
	outputs, rest, ok := nam3FieldList(rest, 7, false)
	if !ok || len(rest) < 9 || !nam3CanonicalField(root) {
		return fail()
	}
	fee := binary.LittleEndian.Uint64(rest[:8])
	zeroRoot := bytes.Equal(root, nam3ZeroID[:])
	if fee == 0 {
		if !zeroRoot || len(nullifiers) != 0 || len(outputs) != 0 {
			return fail()
		}
	} else if zeroRoot || len(nullifiers) == 0 {
		return fail()
	}

	switch rest[8] {
	case 0:
		rest = rest[9:]
	case 1:
		if len(rest) < 17 || binary.LittleEndian.Uint64(rest[9:17]) == 0 {
			return fail()
		}
		rest = rest[17:]
	default:
		return fail()
	}
	if len(rest) < 4 {
		return fail()
	}
	statementLen := binary.LittleEndian.Uint32(rest[:4])
	rest = rest[4:]
	if statementLen < nam3ControlHead || statementLen > nam3ControlMax || uint32(len(rest)) < statementLen+4+64 {
		return fail()
	}
	statement, rest = rest[:statementLen], rest[statementLen:]
	body := raw[:len(raw)-len(rest)]
	proofLen := binary.LittleEndian.Uint32(rest[:4])
	rest = rest[4:]
	if proofLen > nam3ProofMax || uint32(len(rest)) != proofLen+64 || (fee == 0) != (proofLen == 0) {
		return fail()
	}
	context := continuityDigest("NAM/context", raw[nam3ContextStart:nam3ContextEnd])
	if !bytes.Equal(statement[168:200], context) || !nam3CanonicalControl(statement) {
		return fail()
	}
	return statement, continuityDigest("NAM/authorization", body, rest[:proofLen]), rest[proofLen:], nil
}

func nam3CanonicalControl(statement []byte) bool {
	action := statement[nam3ControlHead-1]
	tag := "CECLIVE2"
	if action >= 7 {
		tag = "CECLIVE3"
	}
	if string(statement[:8]) != tag || binary.LittleEndian.Uint64(statement[264:272]) == 0 {
		return false
	}
	for i := 8; i < 264; i += 32 {
		if bytes.Equal(statement[i:i+32], nam3ZeroID[:]) {
			return false
		}
	}
	payload := statement[nam3ControlHead:]
	switch action {
	case 1:
		if len(payload) < nam3OriginMin+64 {
			return false
		}
		return nam3CanonicalOrigin(payload[:len(payload)-64], statement[8:40], statement[200:232])
	case 2:
		return len(payload) >= 4 && len(payload)-4 <= nam3MetadataMax &&
			binary.LittleEndian.Uint32(payload[:4]) == uint32(len(payload)-4) && utf8.Valid(payload[4:])
	case 3, 4, 9:
		return len(payload) == 0
	case 5:
		return len(payload) == 8 && binary.LittleEndian.Uint64(payload) != 0
	case 6:
		return len(payload) == 8 && binary.LittleEndian.Uint32(payload[:4]) <= binary.LittleEndian.Uint32(payload[4:]) &&
			binary.LittleEndian.Uint32(payload[4:]) <= nam3CommissionScale
	case 7:
		return len(payload) == 32+64 && nam3CanonicalKey(payload[:32])
	case 8:
		return len(payload) == 2*32+64 && nam3CanonicalKey(payload[:32]) && nam3CanonicalKey(payload[32:64]) &&
			!bytes.Equal(payload[:32], payload[32:64])
	default:
		return false
	}
}

func nam3CanonicalOrigin(origin, network, pool []byte) bool {
	metadataLen := len(origin) - nam3OriginMin
	if metadataLen < 0 || metadataLen > nam3MetadataMax {
		return false
	}
	operator, consensus, owner := origin[32:64], origin[64:96], origin[96:128]
	if !bytes.Equal(origin[:32], pool) || !bytes.Equal(pool, continuityDigest("NAM/DPoS/stable-pool/v1", network, operator)) ||
		!nam3CanonicalKey(operator) || !nam3CanonicalKey(consensus) || bytes.Equal(operator, consensus) ||
		bytes.Equal(owner, nam3ZeroID[:]) || !nam3CanonicalField(owner) ||
		!bytes.Equal(origin[128:160], continuityDigest("NAM/DPoS/genesis-financial-owner/v1", pool, owner)) {
		return false
	}
	current := binary.LittleEndian.Uint32(origin[164:168])
	maximum := binary.LittleEndian.Uint32(origin[168:172])
	return current == binary.LittleEndian.Uint32(origin[160:164]) && current <= maximum && maximum <= nam3CommissionScale &&
		binary.LittleEndian.Uint32(origin[172:176]) == 0 && binary.LittleEndian.Uint64(origin[176:184]) != 0 &&
		binary.LittleEndian.Uint32(origin[184:188]) == uint32(metadataLen) && utf8.Valid(origin[188:len(origin)-2]) &&
		origin[len(origin)-2] == 0 && origin[len(origin)-1] == 0
}
