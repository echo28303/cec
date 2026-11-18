package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
)

// Regenerate the fixture below with cargo run --locked -p cec-nam --example
// nam3_guard_vectors. Each line carries name, public key, Rust authorization
// digest, and canonical Rust candidate bytes.
const nam3RustVectors = `
no_expiration e28a8970753332bd72fef413e6b0b2ef1b4aadda7aa2c141f233712a6876b351 c6e735c4f2462610f8486a050c67554b88f35ca3f78f149d7fbfffaacd23a1bb 4e414d330a010101010101010101010101010101010101010101010101010101010101010102020202020202020202020202020202020202020202020202020202020202020303030303030303030303030303030303030303030303030303030303030303040404040404040404040404040404040404040404040404040404040404040400000000000000000000000000000000000000000000000000000000000000000000000000000000000000710100004345434c4956453305050505050505050505050505050505050505050505050505050505050505050606060606060606060606060606060606060606060606060606060606060606070707070707070707070707070707070707070707070707070707070707070708080808080808080808080808080808080808080808080808080808080808080909090909090909090909090909090909090909090909090909090909090909423afb2b210bd95e5b302b7daad7def9847c5d022dac9565c8f896ee3fa8f2767844fb11496202a46e1c9d67467a01d1f7c600adba40008e6bd48b3fbe65c1160b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b020000000000000007772c8a442b7db06e166cfbc1ccbcbcde6f3eba76a4e98ef3ffc519502237d6ef133a42adf3ca3ac53aaca97cc1bfd91ce00c7c307418bd5a5caddedd8a9c1b5b7eb3f8121e104339a8e33923dbe902ebe9368fef4bcc25af68cdad627bf34108000000006203d3f4a58748240dda075e2d72e0dc4d2c25c9b963cf6f96bb34b5a51ab42ed15fd5a6a132eb5a32523b817edcba8bec0512dd2b3bed5404680cac5d1c570b
through_height e28a8970753332bd72fef413e6b0b2ef1b4aadda7aa2c141f233712a6876b351 9d776a43accef883e1d94d15aa0b54753e89c818f7cf2057fcba04dee5da00ed 4e414d330a0101010101010101010101010101010101010101010101010101010101010101020202020202020202020202020202020202020202020202020202020202020203030303030303030303030303030303030303030303030303030303030303030404040404040404040404040404040404040404040404040404040404040404000000000000000000000000000000000000000000000000000000000000000000000000000000000000010700000000000000710100004345434c4956453305050505050505050505050505050505050505050505050505050505050505050606060606060606060606060606060606060606060606060606060606060606070707070707070707070707070707070707070707070707070707070707070708080808080808080808080808080808080808080808080808080808080808080909090909090909090909090909090909090909090909090909090909090909423afb2b210bd95e5b302b7daad7def9847c5d022dac9565c8f896ee3fa8f2767844fb11496202a46e1c9d67467a01d1f7c600adba40008e6bd48b3fbe65c1160b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b020000000000000007772c8a442b7db06e166cfbc1ccbcbcde6f3eba76a4e98ef3ffc519502237d6ef133a42adf3ca3ac53aaca97cc1bfd91ce00c7c307418bd5a5caddedd8a9c1b5b7eb3f8121e104339a8e33923dbe902ebe9368fef4bcc25af68cdad627bf3410800000000e674ff6cf409cf4c6cde222392cfa9541e4498d8a7026dbff28370cdf34570a503ec79a468a22865f45f91eccc3b119ca5880a076596820fd597bb576b67e508
funded_registration e28a8970753332bd72fef413e6b0b2ef1b4aadda7aa2c141f233712a6876b351 351e491d3257b70090d06fe977166a203e80775ffcf62dc67902d8fff61ee07b 4e414d330a0101010101010101010101010101010101010101010101010101010101010101020202020202020202020202020202020202020202020202020202020202020203030303030303030303030303030303030303030303030303030303030303030404040404040404040404040404040404040404040404040404040404040404050000000000000000000000000000000000000000000000000000000000000002010000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000204000000000000000000000000000000000000000000000000000000000000000300000000000000000000000000000000000000000000000000000000000000010000000000000001ffffffffffffffff200200004345434c4956453205050505050505050505050505050505050505050505050505050505050505050606060606060606060606060606060606060606060606060606060606060606070707070707070707070707070707070707070707070707070707070707070708080808080808080808080808080808080808080808080808080808080808080909090909090909090909090909090909090909090909090909090909090909423afb2b210bd95e5b302b7daad7def9847c5d022dac9565c8f896ee3fa8f2767844fb11496202a46e1c9d67467a01d1f7c600adba40008e6bd48b3fbe65c1160a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0100000000000000017844fb11496202a46e1c9d67467a01d1f7c600adba40008e6bd48b3fbe65c116e28a8970753332bd72fef413e6b0b2ef1b4aadda7aa2c141f233712a6876b351d4eec1869fb1b8a4e817516ad5a931557cb56805c3eb16e8f3a803d647df7869010000000000000000000000000000000000000000000000000000000000000096770b4f4fd452ee3bf30cfed6490838ff291526cccee97948cd230bb7b3ac73a0860100a0860100400d03000000000040420f0000000000110000004e414d3320677561726420766563746f7200009725613844ad31a9a1bc4b4bb2115442e1505e51119d0f7095dc26847d85f9fe279629ee7f29514675dad136ba867ad1aeb6f2185088376df1eaa7e5a997e90904000000610062ff9b3b5653e4ffc0f86b9bad27488cdde1a6841d5df109b06e9f4c2cb21790f3806796eb3409339fa02f50af48a1f2987b34aa6f98414d0bc95f7e362185c9330e
historical_nam2 e28a8970753332bd72fef413e6b0b2ef1b4aadda7aa2c141f233712a6876b351 a7bb9e61684af6d91f9d506c19f0c850f11234cfea3af0c4b9991cb250fad10b 4e414d320a0101010101010101010101010101010101010101010101010101010101010101020202020202020202020202020202020202020202020202020202020202020203030303030303030303030303030303030303030303030303030303030303030404040404040404040404040404040404040404040404040404040404040404000000000000000000000000000000000000000000000000000000000000000000000000000000000000710100004345434c4956453305050505050505050505050505050505050505050505050505050505050505050606060606060606060606060606060606060606060606060606060606060606070707070707070707070707070707070707070707070707070707070707070708080808080808080808080808080808080808080808080808080808080808080909090909090909090909090909090909090909090909090909090909090909423afb2b210bd95e5b302b7daad7def9847c5d022dac9565c8f896ee3fa8f2767844fb11496202a46e1c9d67467a01d1f7c600adba40008e6bd48b3fbe65c1160b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b020000000000000007772c8a442b7db06e166cfbc1ccbcbcde6f3eba76a4e98ef3ffc519502237d6ef133a42adf3ca3ac53aaca97cc1bfd91ce00c7c307418bd5a5caddedd8a9c1b5b7eb3f8121e104339a8e33923dbe902ebe9368fef4bcc25af68cdad627bf341080000000092d9220ad27948f6433e231612cf8cca0207cfe479824162acef0d3b63de56e517e6488cba021a95c828edcd89f2da5b644769e9a3fa1be146a59ce67902a30d
`

type nam3Vector struct {
	public, message, raw []byte
}

func readNAM3RustVectors(t *testing.T) map[string]nam3Vector {
	t.Helper()
	decode := func(raw string) []byte {
		b, err := hex.DecodeString(raw)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	vectors := make(map[string]nam3Vector)
	for _, line := range strings.Split(strings.TrimSpace(nam3RustVectors), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 4 {
			t.Fatal("invalid Rust vector row")
		}
		vectors[fields[0]] = nam3Vector{decode(fields[1]), decode(fields[2]), decode(fields[3])}
	}
	return vectors
}

func TestNAM3RustSignedAdministrativeVectors(t *testing.T) {
	vectors := readNAM3RustVectors(t)
	for _, name := range []string{"no_expiration", "through_height", "funded_registration"} {
		t.Run(name, func(t *testing.T) {
			v := vectors[name]
			statement, message, signature, err := decodeNAM3AdministrativeCandidate(v.raw)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(v.message, message) || !verifyNAM3AdministrativeSignature(v.public, message, signature) {
				t.Fatal("Go authorization digest or signature disagrees with Rust")
			}
			if name == "funded_registration" {
				body := statement[:len(statement)-64]
				if !verifyRotationSignature(body[nam3ControlHead+64:nam3ControlHead+96],
					continuityDigest("CEC/DPoS/live-registration-possession/NOT-A-VOTE/v1", body), statement[len(body):]) {
					t.Fatal("Rust registration possession refused")
				}
			} else if !verifyRotationSignature(statement[nam3ControlHead:nam3ControlHead+32],
				continuityDigest("CEC/DPoS/financial-enrollment-possession/NOT-A-VOTE/v1", statement[:nam3ControlHead+32]),
				statement[nam3ControlHead+32:]) {
				t.Fatal("Rust financial enrollment possession refused")
			}
		})
	}

	noExpiration := vectors["no_expiration"]
	throughHeight := vectors["through_height"]
	s1, m1, sig1, _ := decodeNAM3AdministrativeCandidate(noExpiration.raw)
	s2, m2, sig2, _ := decodeNAM3AdministrativeCandidate(throughHeight.raw)
	if !bytes.Equal(s1, s2) || bytes.Equal(m1, m2) ||
		verifyNAM3AdministrativeSignature(noExpiration.public, m1, sig2) ||
		verifyNAM3AdministrativeSignature(noExpiration.public, m2, sig1) {
		t.Fatal("crossed policy signature accepted or vector statements differ")
	}

	historical := vectors["historical_nam2"]
	_, historicalMessage, historicalSignature, err := continuityCandidate(historical.raw)
	if err != nil || !bytes.Equal(historicalMessage, historical.message) ||
		!verifyRotationSignature(historical.public, historicalMessage, historicalSignature) {
		t.Fatal("explicit historical parser disagrees with Rust", err)
	}
	if _, _, _, err := decodeNAM3AdministrativeCandidate(historical.raw); err == nil {
		t.Fatal("historical NAM2 admitted by current NAM3 decoder")
	}
}

func TestNAM3AdministrativeEncodingAndSignatureRefusals(t *testing.T) {
	vectors := readNAM3RustVectors(t)
	const noFeePolicy = nam3FieldsStart + 2 + 8
	const fundedPolicy = nam3FieldsStart + 2 + 4*32 + 8
	noExpiration := vectors["no_expiration"]
	throughHeight := vectors["through_height"]
	funded := vectors["funded_registration"]
	for _, tc := range []struct {
		name        string
		vector      nam3Vector
		change      func([]byte) []byte
		syntaxValid bool
	}{
		{"missing policy", noExpiration, func(b []byte) []byte {
			return append(b[:noFeePolicy], b[noFeePolicy+1:]...)
		}, false},
		{"unknown policy", noExpiration, func(b []byte) []byte {
			b[noFeePolicy] = 2
			return b
		}, false},
		{"truncated finite height", throughHeight, func(b []byte) []byte {
			return append(b[:noFeePolicy+5], b[noFeePolicy+9:]...)
		}, false},
		{"zero finite height", throughHeight, func(b []byte) []byte {
			clear(b[noFeePolicy+1 : noFeePolicy+9])
			return b
		}, false},
		{"changed finite height", throughHeight, func(b []byte) []byte {
			binary.LittleEndian.PutUint64(b[noFeePolicy+1:], 8)
			return b
		}, true},
		{"retagged historical NAM2", vectors["historical_nam2"], func(b []byte) []byte {
			b[3] = '3'
			return b
		}, false},
		{"crossed NAM context", noExpiration, func(b []byte) []byte {
			b[nam3ContextStart] ^= 1
			return b
		}, false},
		{"field at the modulus", funded, func(b []byte) []byte {
			copy(b[nam3ContextEnd:], nam3FieldModulus[:])
			return b
		}, false},
		{"repeated nullifiers", funded, func(b []byte) []byte {
			copy(b[nam3FieldsStart+1+32:], b[nam3FieldsStart+1:nam3FieldsStart+1+32])
			return b
		}, false},
		{"repeated outputs", funded, func(b []byte) []byte {
			start := nam3FieldsStart + 2 + 2*32
			copy(b[start+32:], b[start:start+32])
			return b
		}, false},
		{"fee-free funding", funded, func(b []byte) []byte {
			clear(b[fundedPolicy-8 : fundedPolicy])
			return b
		}, false},
		{"omitted funded proof", funded, func(b []byte) []byte {
			start := len(b) - 64 - 4 - 4
			clear(b[start : start+4])
			return append(b[:start+4], b[start+8:]...)
		}, false},
		{"changed proof bytes", funded, func(b []byte) []byte {
			b[len(b)-65] ^= 1
			return b
		}, true},
		{"crossed control version", noExpiration, func(b []byte) []byte {
			b[noFeePolicy+5+7] = '2'
			return b
		}, false},
		{"changed administrator signature", throughHeight, func(b []byte) []byte {
			b[len(b)-1] ^= 1
			return b
		}, true},
		{"trailing byte", noExpiration, func(b []byte) []byte {
			return append(b, 0)
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tampered := tc.change(bytes.Clone(tc.vector.raw))
			_, message, signature, err := decodeNAM3AdministrativeCandidate(tampered)
			if (err == nil) != tc.syntaxValid {
				t.Fatalf("unexpected encoding decision: %v", err)
			}
			if tc.syntaxValid && verifyNAM3AdministrativeSignature(tc.vector.public, message, signature) {
				t.Fatal("tampered signed bytes accepted")
			}
		})
	}

	for end := range funded.raw {
		if _, _, _, err := decodeNAM3AdministrativeCandidate(funded.raw[:end]); err == nil {
			t.Fatalf("truncated candidate accepted at byte %d", end)
		}
	}
}
