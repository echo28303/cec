package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"sort"
	"syscall"

	strictEd25519 "github.com/oasisprotocol/curve25519-voi/primitives/ed25519"
)

const (
	rotationCustodyRole        = "rotation-successor"
	rotationBodyBytes          = 8 + 9*32 + 1 + 8
	rotationAuthorizationBytes = rotationBodyBytes + 64
	rotationRequestBytes       = rotationAuthorizationBytes + 64
	rotationResultSchema       = "cec-native-rotation-pop-result-v1"
	successorBindingSchema     = "cec-native-rotation-successor-binding-v1"
)

type rotationOriginal struct {
	Binding                 binding              `json:"binding"`
	OriginalHome            string               `json:"original_home"`
	OriginalGuardDirectory  string               `json:"original_guard_directory"`
	OriginalNodeID          string               `json:"original_node_id"`
	OriginalNodeKeySHA256   string               `json:"original_node_key_sha256"`
	OriginalNativeKey       string               `json:"original_native_key_hex"`
	OriginalNativeKeySHA256 string               `json:"original_native_key_sha256"`
	OriginalIdentityNonce   string               `json:"original_identity_nonce"`
	LeaseDevice             uint64               `json:"lease_device"`
	LeaseInode              uint64               `json:"lease_inode"`
	NetworkHex              string               `json:"network_hex"`
	GenesisHex              string               `json:"genesis_hex"`
	ProofHex                string               `json:"proof_hex"`
	StateBindingHex         string               `json:"state_binding_hex"`
	Roster                  [4]operationalMember `json:"roster"`
}

type rotationCustodyIntent struct {
	Original         rotationOriginal `json:"original"`
	AuthorizationHex string           `json:"authorization_hex"`
}

type rotationCustodyResult struct {
	Schema     string `json:"schema"`
	RequestHex string `json:"request_hex"`
	IDHex      string `json:"id_hex"`
}

type rotationSuccessorBinding struct {
	rotationOriginal
	Schema            string `json:"schema"`
	RequestIdentity   string `json:"request_identity"`
	AcceptedHeight    uint64 `json:"accepted_height"`
	AcceptedOperation uint32 `json:"accepted_operation"`
}

func verifyRotationSignature(public, message, signature []byte) bool {
	if len(public) != strictEd25519.PublicKeySize || len(signature) != strictEd25519.SignatureSize {
		return false
	}
	// Match dalek verify_strict: canonical S, reject small-order A and R,
	// and compare canonical R using the cofactorless equation. The original
	// registration supplies the exact public-key bytes, including A's encoding.
	return strictEd25519.VerifyWithOptions(strictEd25519.PublicKey(public), message, signature,
		&strictEd25519.Options{Verify: &strictEd25519.VerifyOptions{
			AllowNonCanonicalA: true, CofactorlessVerify: true,
		}})
}

func nonzeroRotationID(raw string) bool {
	return lowerHex(raw, 32) && raw != hex.EncodeToString(make([]byte, 32))
}

func rotationPathsDisjoint(paths ...string) bool {
	for i, p := range paths {
		if _, err := absolute(p); err != nil {
			return false
		}
		for _, other := range paths[:i] {
			if p == other || stringsWithin(p, other) || stringsWithin(other, p) {
				return false
			}
		}
	}
	return true
}

func (original rotationOriginal) valid(id identity) bool {
	b := original.Binding
	if id.CustodyRole != rotationCustodyRole || !b.Operational || b.ValidatorIndex != -1 ||
		b.LeaseDevice != original.LeaseDevice || b.LeaseInode != original.LeaseInode || original.LeaseInode == 0 ||
		!lowerHex(b.RunID, 16) || !nonzeroRotationID(b.CECConfigHash) || b.ChainID != "cec0-"+b.CECConfigHash[:40] ||
		!nonzeroRotationID(b.GenesisSHA256) || !nonzeroRotationID(b.NativeConfigSHA256) ||
		!lowerHex(original.OriginalNodeID, 20) || !nonzeroRotationID(original.OriginalNodeKeySHA256) ||
		!nonzeroRotationID(original.OriginalNativeKeySHA256) || !nonzeroRotationID(original.OriginalIdentityNonce) ||
		!nonzeroRotationID(original.NetworkHex) || !nonzeroRotationID(original.GenesisHex) ||
		!nonzeroRotationID(original.ProofHex) || !nonzeroRotationID(original.StateBindingHex) ||
		!rotationPathsDisjoint(original.OriginalHome, original.OriginalGuardDirectory, id.Home, id.GuardDirectory) {
		return false
	}
	network, _ := hex.DecodeString(original.NetworkHex)
	pools, natives, operators, financial := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i, m := range original.Roster {
		if !nonzeroRotationID(m.PoolHex) || !nonzeroRotationID(m.ConsensusHex) ||
			!nonzeroRotationID(m.OperatorHex) || !nonzeroRotationID(m.FinancialHex) ||
			m.OperatorHex == m.ConsensusHex || pools[m.PoolHex] || natives[m.ConsensusHex] ||
			operators[m.OperatorHex] || financial[m.FinancialHex] ||
			(i > 0 && original.Roster[i-1].PoolHex >= m.PoolHex) {
			return false
		}
		operator, _ := hex.DecodeString(m.OperatorHex)
		if m.PoolHex != hex.EncodeToString(namGenesisDigest("NAM/DPoS/stable-pool/v1", network, operator)) {
			return false
		}
		pools[m.PoolHex], natives[m.ConsensusHex], operators[m.OperatorHex], financial[m.FinancialHex] = true, true, true, true
	}
	return natives[original.OriginalNativeKey] && nonzeroRotationID(id.PublicKey) &&
		!natives[id.PublicKey] && !operators[id.PublicKey] && !financial[id.PublicKey]
}

func validateRotationAuthorization(raw []byte, original rotationOriginal, id identity) error {
	if len(raw) != rotationAuthorizationBytes || string(raw[:8]) != "CECROT01" ||
		raw[rotationBodyBytes-9] != 2 || binary.LittleEndian.Uint64(raw[rotationBodyBytes-8:]) != 1 ||
		!original.valid(id) {
		return errors.New("rotation possession authorization shape")
	}
	var fields [9]string
	for i := range fields {
		at := 8 + i*32
		fields[i] = hex.EncodeToString(raw[at : at+32])
		if !nonzeroRotationID(fields[i]) {
			return errors.New("rotation possession zero field")
		}
	}
	if fields[0] != original.NetworkHex || fields[1] != original.GenesisHex ||
		fields[2] != original.Binding.CECConfigHash || fields[3] != original.ProofHex ||
		fields[4] != original.StateBindingHex || fields[6] != original.OriginalNativeKey ||
		fields[7] != id.PublicKey {
		return errors.New("rotation possession authorization context")
	}
	for _, m := range original.Roster {
		if m.PoolHex == fields[5] && m.ConsensusHex == fields[6] {
			admin, _ := hex.DecodeString(m.OperatorHex)
			message := namGenesisDigest("CEC/DPoS/operator-rotation/v1", raw[:rotationBodyBytes])
			if verifyRotationSignature(admin, message, raw[rotationBodyBytes:]) {
				return nil
			}
		}
	}
	return errors.New("rotation possession administrator authentication")
}

func validateRotationResult(in rotationCustodyIntent, out rotationCustodyResult, id identity) error {
	if out.Schema != rotationResultSchema || !lowerHex(out.RequestHex, rotationRequestBytes) || !nonzeroRotationID(out.IDHex) ||
		!lowerHex(in.AuthorizationHex, rotationAuthorizationBytes) {
		return errors.New("rotation possession result shape")
	}
	raw, _ := hex.DecodeString(out.RequestHex)
	auth, _ := hex.DecodeString(in.AuthorizationHex)
	key, _ := hex.DecodeString(id.PublicKey)
	if !bytes.Equal(raw[:rotationAuthorizationBytes], auth) ||
		validateRotationAuthorization(auth, in.Original, id) != nil ||
		!verifyRotationSignature(key, namGenesisDigest("CEC/DPoS/rotation-new-key-possession/v1", raw[:rotationBodyBytes]), raw[rotationAuthorizationBytes:]) ||
		out.IDHex != hex.EncodeToString(namGenesisDigest("CEC/DPoS/rotation-request/v1", raw)) {
		return errors.New("rotation possession result authentication")
	}
	return nil
}

func decodeRotationRecord(raw []byte, target interface{}) bool {
	if strictJSON(raw, target) != nil {
		return false
	}
	encoded, err := json.Marshal(target)
	return err == nil && bytes.Equal(raw, encoded)
}

func (g *guard) acceptRotationCustodyRecord(r record) error {
	if g.id.CustodyRole != rotationCustodyRole || g.bound != nil || g.pending != nil ||
		g.genesisPopIntent != nil || g.genesisPopResult != nil {
		return errors.New("rotation custody journal role")
	}
	switch r.Kind {
	case "ROTATION_POP_INTENT":
		if r.Sequence != 2 || g.rotationIntent != nil || g.rotationResult != nil ||
			g.successor != nil {
			return errors.New("rotation possession intent sequence")
		}
		var in rotationCustodyIntent
		if !decodeRotationRecord(r.Data, &in) || !lowerHex(in.AuthorizationHex, rotationAuthorizationBytes) {
			return errors.New("rotation possession intent encoding")
		}
		auth, _ := hex.DecodeString(in.AuthorizationHex)
		if err := validateRotationAuthorization(auth, in.Original, g.id); err != nil {
			return err
		}
		_, h, _, _, err := stateFields(g.expectedState)
		if err != nil || h != 0 {
			return errors.New("rotation possession requires pristine native state")
		}
		g.rotationIntent = &in
	case "ROTATION_POP_RESULT":
		if r.Sequence != 3 || g.rotationIntent == nil || g.rotationResult != nil || g.successor != nil {
			return errors.New("rotation possession result sequence")
		}
		var out rotationCustodyResult
		if !decodeRotationRecord(r.Data, &out) || validateRotationResult(*g.rotationIntent, out, g.id) != nil {
			return errors.New("retained rotation possession refused")
		}
		g.rotationResult = &out
	case "SUCCESSOR_BIND":
		if r.Sequence != 4 || g.rotationIntent == nil || g.rotationResult == nil || g.successor != nil {
			return errors.New("rotation successor binding sequence")
		}
		var successor rotationSuccessorBinding
		if !decodeRotationRecord(r.Data, &successor) || successor.Schema != successorBindingSchema ||
			successor.rotationOriginal != g.rotationIntent.Original ||
			successor.RequestIdentity != g.rotationResult.IDHex || successor.AcceptedHeight == 0 {
			return errors.New("retained rotation successor binding refused")
		}
		g.successor = &successor
		g.bound = &successor.Binding
	default:
		return errors.New("rotation custody journal kind")
	}
	return nil
}

var errRotationOriginalBound = errors.New("original immutable binding read")

func readRotationOriginalBinding(home, directory string) (identity, binding, genesisPopRequest, error) {
	var emptyID identity
	var emptyBinding binding
	var emptyPoP genesisPopRequest
	if privateDir(home) != nil || privateDir(filepath.Join(home, "config")) != nil || privateDir(directory) != nil {
		return emptyID, emptyBinding, emptyPoP, errors.New("original rotation paths unavailable")
	}
	f, err := openRegular(filepath.Join(directory, "journal.bin"), syscall.O_RDONLY, true, maxJournal)
	if err != nil {
		return emptyID, emptyBinding, emptyPoP, err
	}
	defer f.Close()
	var scratch guard
	j := newJournal(f, osDisk{})
	// The original signer can still be running. Read only its immutable
	// CREATE/PoP/BIND prefix, using the same checksum and sequence parser.
	err = j.read(func(r record) error {
		switch r.Kind {
		case "CREATE", "GENESIS_POP_INTENT", "GENESIS_POP_RESULT", "BIND":
			if err := scratch.acceptRecord(r); err != nil {
				return err
			}
			if r.Kind == "BIND" {
				return errRotationOriginalBound
			}
			return nil
		default:
			return errors.New("missing original immutable rotation binding")
		}
	})
	if err != errRotationOriginalBound || sameNamedFile(f) != nil || scratch.bound == nil ||
		scratch.id.Home != home || scratch.id.GuardDirectory != directory || scratch.id.CustodyRole != "" ||
		!scratch.bound.Operational || scratch.bound.LeaseInode == 0 ||
		scratch.genesisPopIntent == nil || scratch.genesisPopResult == nil {
		return emptyID, emptyBinding, emptyPoP, errors.New("original operational binding unavailable")
	}
	return scratch.id, *scratch.bound, *scratch.genesisPopIntent, nil
}

func rotationFileMatches(path string, expectedHash string, node bool, expectedIdentity string) bool {
	raw, err := readFile(path, true, maxPrivateFile)
	if err != nil {
		return false
	}
	defer clear(raw)
	if sha(raw) != expectedHash {
		return false
	}
	public, err := keyPublic(raw, node)
	if err != nil {
		return false
	}
	if node {
		digest := sha256.Sum256(public)
		public = digest[:20]
	}
	return hex.EncodeToString(public) == expectedIdentity
}

func rotationLeaseIdentity(f *os.File, dev, inode uint64) bool {
	if sameNamedFile(f) != nil {
		return false
	}
	s, err := f.Stat()
	if err != nil {
		return false
	}
	st, ok := s.Sys().(*syscall.Stat_t)
	return ok && uint64(st.Dev) == dev && uint64(st.Ino) == inode
}

func loadRotationOriginal(o launchOptions) (rotationOriginal, operationalProjection, error) {
	var original rotationOriginal
	var projection operationalProjection
	id, retained, pop, err := readRotationOriginalBinding(o.Home, o.GuardDirectory)
	if err != nil {
		return original, projection, err
	}
	key, _, node := nativePaths(o.Home)
	if !rotationFileMatches(key, id.KeySHA256, false, id.PublicKey) ||
		!rotationFileMatches(node, id.NodeKeySHA256, true, id.NodeID) {
		return original, projection, errors.New("original rotation identity files changed")
	}
	gen, expected, err := validatedGenesis(o.Home, id, o)
	if err != nil || !expected.Operational {
		return original, projection, errors.New("rotation requires exact operational genesis")
	}
	expected.LeaseDevice, expected.LeaseInode = retained.LeaseDevice, retained.LeaseInode
	if retained != expected {
		return original, projection, errors.New("original rotation context changed")
	}
	f, err := openRegular(filepath.Join(o.GuardDirectory, "owner.lock"), syscall.O_RDONLY, true, 1)
	if err != nil {
		return original, projection, err
	}
	defer f.Close()
	if !rotationLeaseIdentity(f, retained.LeaseDevice, retained.LeaseInode) {
		return original, projection, errors.New("original rotation lease changed")
	}
	projection, err = readOperationalProjection(o.Home)
	if err != nil || projection.ChainID != expected.ChainID ||
		projection.ConfigHex != expected.CECConfigHash || projection.EngineGenesisSHA256 != expected.GenesisSHA256 ||
		projection.Terminal || len(projection.Roster) != len(original.Roster) {
		return original, projection, errors.New("committed operational rotation projection unavailable")
	}
	descriptor, err := readDposP3Descriptor(gen, o.CECConfigHash)
	if err != nil || projection.matchContext(gen, descriptor, expected) != nil {
		return original, projection, errors.New("operational projection genesis context mismatch")
	}
	originalRegistration := false
	for _, m := range projection.Roster {
		if m.ConsensusHex == id.PublicKey && m.ConsensusHex == pop.Registration.Consensus &&
			m.OperatorHex == pop.Registration.Operator && m.PoolHex == pop.Registration.Pool {
			originalRegistration = true
		}
	}
	if !originalRegistration {
		return original, projection, errors.New("projection does not retain original possession registration")
	}
	expected.ValidatorIndex = -1 // No successor genesis validator index.
	original = rotationOriginal{
		Binding: expected, OriginalHome: o.Home, OriginalGuardDirectory: o.GuardDirectory,
		OriginalNodeID: id.NodeID, OriginalNodeKeySHA256: id.NodeKeySHA256,
		OriginalNativeKey: id.PublicKey, OriginalNativeKeySHA256: id.KeySHA256, OriginalIdentityNonce: id.Nonce,
		LeaseDevice: retained.LeaseDevice, LeaseInode: retained.LeaseInode,
		NetworkHex: projection.NetworkHex, GenesisHex: projection.GenesisHex, ProofHex: projection.ProofHex,
		StateBindingHex: projection.StateBindingHex,
	}
	copy(original.Roster[:], projection.Roster)
	sort.Slice(original.Roster[:], func(i, j int) bool { return original.Roster[i].PoolHex < original.Roster[j].PoolHex })
	return original, projection, nil
}

func retainRotationPossession(g *guard, original rotationOriginal, p operationalProjection, authorization []byte) (rotationCustodyResult, error) {
	var empty rotationCustodyResult
	if g.closed || g.halted || g.pending != nil || g.terminalFence != nil ||
		g.genesisPopIntent != nil || g.genesisPopResult != nil {
		return empty, errors.New("rotation possession guard unavailable")
	}
	if err := validateRotationAuthorization(authorization, original, g.id); err != nil {
		return empty, err
	}
	if err := g.currentState(); err != nil {
		return empty, err
	}
	in := rotationCustodyIntent{Original: original, AuthorizationHex: hex.EncodeToString(authorization)}
	if g.rotationResult != nil {
		if g.rotationIntent == nil || *g.rotationIntent != in {
			return empty, errors.New("conflicting retained rotation possession")
		}
		if p.Rotation != nil && (p.Rotation.RequestHex != g.rotationResult.RequestHex || p.Rotation.IDHex != g.rotationResult.IDHex) {
			return empty, errors.New("committed rotation differs from retained possession")
		}
		if g.successor != nil {
			existing, err := rotationBindingFromProjection(g, original, p)
			if err != nil || existing != *g.successor {
				return empty, errors.New("retained successor rotation context changed")
			}
		}
		return *g.rotationResult, nil
	}
	if g.journal.sequence != 1 || g.bound != nil || g.rotationIntent != nil || p.Rotation != nil {
		return empty, errors.New("rotation possession requires unused custody and rotation")
	}
	_, h, _, _, err := stateFields(g.expectedState)
	if err != nil || h != 0 {
		return empty, errors.New("rotation possession requires pristine state")
	}
	if _, err = g.journal.append("ROTATION_POP_INTENT", in, "rotation_pop_intent"); err != nil {
		g.halted = true
		return empty, err
	}
	g.rotationIntent = &in
	message := namGenesisDigest("CEC/DPoS/rotation-new-key-possession/v1", authorization[:rotationBodyBytes])
	signature, err := g.pv.Key.PrivKey.Sign(message)
	if err != nil {
		g.halted = true
		return empty, errors.New("rotation possession signature failed")
	}
	request := append(bytes.Clone(authorization), signature...)
	out := rotationCustodyResult{
		Schema: rotationResultSchema, RequestHex: hex.EncodeToString(request),
		IDHex: hex.EncodeToString(namGenesisDigest("CEC/DPoS/rotation-request/v1", request)),
	}
	if err = validateRotationResult(in, out, g.id); err != nil {
		g.halted = true
		return empty, err
	}
	if _, err = g.journal.append("ROTATION_POP_RESULT", out, "rotation_pop_result"); err != nil {
		g.halted = true
		return empty, err
	}
	g.rotationResult = &out
	return out, nil
}

func rotationBindingFromProjection(g *guard, original rotationOriginal, p operationalProjection) (rotationSuccessorBinding, error) {
	r := p.Rotation
	if g.rotationIntent == nil || g.rotationResult == nil || g.rotationIntent.Original != original ||
		p.Terminal || r == nil || r.AcceptedHeight <= 0 || p.Height < r.AcceptedHeight ||
		r.RequestHex != g.rotationResult.RequestHex || r.IDHex != g.rotationResult.IDHex {
		return rotationSuccessorBinding{}, errors.New("checked committed rotation receipt mismatch")
	}
	return rotationSuccessorBinding{
		rotationOriginal: original, Schema: successorBindingSchema, RequestIdentity: r.IDHex,
		AcceptedHeight: uint64(r.AcceptedHeight), AcceptedOperation: r.AcceptedOperation,
	}, nil
}

func retainRotationBinding(g *guard, original rotationOriginal, p operationalProjection) (rotationSuccessorBinding, error) {
	var empty rotationSuccessorBinding
	if g.closed || g.halted || g.pending != nil || g.terminalFence != nil {
		return empty, errors.New("rotation successor binding guard unavailable")
	}
	if err := g.currentState(); err != nil {
		return empty, err
	}
	bound, err := rotationBindingFromProjection(g, original, p)
	if err != nil {
		return empty, err
	}
	if g.successor != nil {
		if *g.successor != bound {
			return empty, errors.New("conflicting rotation successor binding")
		}
		return *g.successor, nil
	}
	if g.journal.sequence != 3 || g.bound != nil {
		return empty, errors.New("rotation successor binding requires exact retained possession")
	}
	if _, err = g.journal.append("SUCCESSOR_BIND", bound, "rotation_successor_bind"); err != nil {
		g.halted = true
		return empty, err
	}
	g.successor, g.bound = &bound, &bound.Binding
	return bound, nil
}

func (g *guard) checkRotationSuccessorOriginal(opts launchOptions) error {
	if g.successor == nil {
		return errors.New("rotation successor binding missing")
	}
	// The managed native-home options refer to the original slot, never
	// to the separately provisioned successor FilePV directory.
	original, p, err := loadRotationOriginal(launchOptions{
		Home: opts.Home, GuardDirectory: opts.GuardDirectory,
		RunID: opts.RunID, CECConfigHash: opts.CECConfigHash, GenesisSHA256: opts.GenesisSHA256,
	})
	if err != nil {
		return err
	}
	expected, err := rotationBindingFromProjection(g, original, p)
	if err != nil || expected != *g.successor {
		return errors.New("original slot or checked rotation binding changed")
	}
	return nil
}

func (g *guard) successorLease() (*os.File, error) {
	if g.successor == nil {
		return nil, errors.New("rotation successor binding missing")
	}
	pin := g.successor
	if privateDir(pin.OriginalGuardDirectory) != nil {
		return nil, errors.New("rotation original guard directory unavailable")
	}
	f, err := openRegular(filepath.Join(pin.OriginalGuardDirectory, "owner.lock"), syscall.O_RDWR, true, 1)
	if err != nil {
		return nil, err
	}
	if !rotationLeaseIdentity(f, pin.LeaseDevice, pin.LeaseInode) ||
		syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil ||
		!rotationLeaseIdentity(f, pin.LeaseDevice, pin.LeaseInode) {
		f.Close()
		return nil, errors.New("rotation original slot already owned or lease changed")
	}
	return f, nil
}

func runRotationCustody(command string, args []string) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	home := flags.String("home", "", "")
	directory := flags.String("guard-dir", "", "")
	var original launchOptions
	var input string
	if command != "successor-provision" {
		flags.StringVar(&original.Home, "original-home", "", "")
		flags.StringVar(&original.GuardDirectory, "original-guard-dir", "", "")
		flags.StringVar(&original.RunID, "run-id", "", "")
		flags.StringVar(&original.CECConfigHash, "cec-config-hash", "", "")
		flags.StringVar(&original.GenesisSHA256, "genesis-sha256", "", "")
	}
	if command == "rotation-pop" {
		flags.StringVar(&input, "input", "", "")
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || !rotationPathsDisjoint(*home, *directory) {
		return errors.New("rotation custody arguments")
	}
	output := json.NewEncoder(os.Stdout)
	if command == "successor-provision" {
		id, err := provisionIdentity(*home, *directory, true)
		if err != nil {
			return err
		}
		return output.Encode(map[string]string{"schema": "cec-native-rotation-successor-provision-v1", "public_key_hex": id.PublicKey})
	}
	if !rotationPathsDisjoint(*home, *directory, original.Home, original.GuardDirectory) {
		return errors.New("separate original and successor paths required")
	}
	g, err := openGuard(*home, *directory, true)
	if err != nil {
		return err
	}
	defer g.Close()
	if g.id.CustodyRole != rotationCustodyRole {
		return errors.New("successor custody required")
	}
	pinned, p, err := loadRotationOriginal(original)
	if err != nil {
		return err
	}
	switch command {
	case "rotation-pop":
		auth, err := readFile(input, true, rotationAuthorizationBytes)
		if err != nil {
			return err
		}
		out, err := retainRotationPossession(g, pinned, p, auth)
		if err != nil {
			return err
		}
		return output.Encode(out)
	case "successor-bind":
		bound, err := retainRotationBinding(g, pinned, p)
		if err != nil {
			return err
		}
		return output.Encode(struct {
			Schema            string `json:"schema"`
			Status            string `json:"status"`
			RequestIdentity   string `json:"request_identity"`
			AcceptedHeight    uint64 `json:"accepted_height"`
			AcceptedOperation uint32 `json:"accepted_operation"`
			RunID             string `json:"run_id"`
		}{
			Schema: bound.Schema, Status: "BOUND", RequestIdentity: bound.RequestIdentity,
			AcceptedHeight: bound.AcceptedHeight, AcceptedOperation: bound.AcceptedOperation, RunID: bound.Binding.RunID,
		})
	}
	return errors.New("unsupported rotation custody command")
}
