package main

// Fresh Phase 3 PNDR history DATA only. These explicit roles preserve the
// ordinary/swap fixture gates. Native signatures are verified here; the real
// Rust candidate evaluator and protected publication establish CEC authority.
import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	"github.com/cometbft/cometbft/types"
)

//go:embed phase3_pndr_fixture_test.go
var phase3PndrSource []byte

const phase3PndrProfile = "cae1080bac14d28a3706d7a0b50ceda2eec7311ecc2ef94ac1b47c27e2acb394"
const phase3PndrBaseProfile = "46e87f98e94c915325a07887a0661765f8148ecad2ab6c1dbaa7defe7cd8dafb"
const phase3PndrPaymentBytes = 7936

type phase3PndrGenesisRequest struct {
	Schema       string          `json:"schema"`
	Output       string          `json:"output"`
	ChainID      string          `json:"chain_id"`
	AppHash      string          `json:"app_hash_hex"`
	AppState     json.RawMessage `json:"app_state"`
	NativePublic []string        `json:"native_public_keys_hex"`
}

type phase3PndrDescriptor struct {
	Schema      string `json:"schema_version"`
	Protocol    uint32 `json:"protocol_version"`
	Epoch       uint64 `json:"epoch"`
	Nonce       string `json:"network_nonce_hex"`
	Mode        string `json:"mode"`
	Profile     string `json:"profile_id_hex"`
	BaseProfile string `json:"base_profile_id_hex"`
	Fee         string `json:"fixed_fee_atomic"`
	Limits      struct {
		Transaction uint64 `json:"max_transaction_bytes"`
		Frame       uint64 `json:"max_frame_bytes"`
		Checkpoint  uint64 `json:"max_checkpoint_bytes"`
		Count       uint64 `json:"max_checkpoint_transactions"`
	} `json:"consensus_limits"`
	Roster []struct {
		CEC   string `json:"cec_public_key_hex"`
		Comet string `json:"comet_public_key_hex"`
		Peer  string `json:"transport_peer_id"`
	} `json:"roster"`
}

func phase3PndrCheckDescriptor(raw []byte, public []string) error {
	var d phase3PndrDescriptor
	if llwrDecode(raw, &d) != nil || d.Schema != "cec-network-descriptor-pndr-public-v1" ||
		d.Protocol != 0 || d.Epoch != 0 || d.Mode != "cec" || d.Fee != "1" ||
		d.Profile != phase3PndrProfile || d.BaseProfile != phase3PndrBaseProfile ||
		d.Limits.Transaction != phase3PndrPaymentBytes || d.Limits.Frame != 65536 ||
		d.Limits.Checkpoint != 16777216 || d.Limits.Count != 1024 || len(d.Roster) != 4 || len(public) != 4 {
		return errors.New("P3_PNDR_DESCRIPTOR")
	}
	if _, err := llwrHash(d.Nonce); err != nil {
		return errors.New("P3_PNDR_NONCE")
	}
	seenCEC, seenNative, seenPeer := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i, member := range d.Roster {
		if _, err := llwrHash(member.CEC); err != nil {
			return errors.New("P3_PNDR_CEC_KEY")
		}
		if _, err := llwrHash(member.Comet); err != nil || member.Comet != public[i] ||
			seenCEC[member.CEC] || seenNative[member.Comet] || seenPeer[member.Peer] || len(member.Peer) == 0 || len(member.Peer) > 128 {
			return errors.New("P3_PNDR_ROSTER")
		}
		seenCEC[member.CEC], seenNative[member.Comet], seenPeer[member.Peer] = true, true, true
	}
	return nil
}

func phase3PndrBaseIdentity(raw []byte) string {
	h := sha256.New()
	h.Write([]byte("CEC\x00"))
	_ = binary.Write(h, binary.LittleEndian, uint16(len("PROFILE")))
	h.Write([]byte("PROFILE"))
	_ = binary.Write(h, binary.LittleEndian, uint16(1))
	_ = binary.Write(h, binary.LittleEndian, uint64(len(raw)))
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}

func phase3PndrWrap(raw []byte, requestPath string) ([]byte, string, error) {
	var r phase3PndrGenesisRequest
	if llwrDecode(raw, &r) != nil || r.Schema != "cec-phase3-pndr-genesis-wrapper-v1" ||
		r.Output != filepath.Join(filepath.Dir(requestPath), "engine-genesis.json") || llwrCanonical(r.Output, true) != nil ||
		len(r.NativePublic) != 4 || len(r.ChainID) > 50 {
		return nil, "", errors.New("P3_PNDR_GENESIS_REQUEST")
	}
	initial, err := llwrHash(r.AppHash)
	if err != nil {
		return nil, "", errors.New("P3_PNDR_APP_HASH")
	}
	var app llwrFairnessApp
	if llwrDecode(r.AppState, &app) != nil || app.Schema != "cec-engine-app-state-v0" {
		return nil, "", errors.New("P3_PNDR_APP_STATE")
	}
	if _, err = llwrHash(app.Config); err != nil || r.ChainID != "cec0-"+app.Config[:min(len(app.Config), 40)] {
		return nil, "", errors.New("P3_PNDR_CONFIG")
	}
	descriptor, err := llwrHex(app.Descriptor, 1024*1024)
	if err != nil || phase3PndrCheckDescriptor(descriptor, r.NativePublic) != nil {
		return nil, "", errors.New("P3_PNDR_DESCRIPTOR")
	}
	profile, err := llwrHex(app.Profile, 1024*1024)
	if err != nil || phase3PndrBaseIdentity(profile) != phase3PndrBaseProfile {
		return nil, "", errors.New("P3_PNDR_BASE_PROFILE")
	}
	metadata, e1 := llwrHex(app.Metadata, 1024*1024)
	bundles, e2 := llwrHex(app.Bundles, 8*1024*1024)
	if e1 != nil || e2 != nil || len(metadata) == 0 || len(bundles) == 0 {
		return nil, "", errors.New("P3_PNDR_GENESIS_DATA")
	}
	validators := make([]types.GenesisValidator, 4)
	for i, public := range r.NativePublic {
		key, _ := llwrHash(public) // Checked with the exact descriptor above.
		pub := ed25519.PubKey(key)
		validators[i] = types.GenesisValidator{Address: pub.Address(), PubKey: pub, Power: 10}
	}
	params := types.DefaultConsensusParams()
	params.Block.MaxBytes = 32 * 1024 * 1024
	params.ABCI.VoteExtensionsEnableHeight = 0
	genesis := &types.GenesisDoc{GenesisTime: time.Unix(1700000000, 0).UTC(), ChainID: r.ChainID,
		InitialHeight: 1, ConsensusParams: params, Validators: validators, AppHash: initial, AppState: r.AppState}
	encoded, err := cmtjson.Marshal(genesis)
	if err != nil || len(encoded) > 8*1024*1024 {
		return nil, "", errors.New("P3_PNDR_GENESIS_ENCODING")
	}
	checked, roster, err := loadGenesis(encoded)
	if err != nil || len(roster.Validators) != 4 || checked.ChainID != r.ChainID || !bytes.Equal(checked.AppHash, initial) {
		return nil, "", errors.New("P3_PNDR_NATIVE_GENESIS")
	}
	return encoded, r.Output, nil
}

func phase3PndrPrivateParent(path string) error {
	if llwrCanonical(path, true) != nil {
		return errors.New("P3_PNDR_PATH")
	}
	parent, err := os.Lstat(filepath.Dir(path))
	if err != nil || !parent.IsDir() || parent.Mode().Perm() != 0700 {
		return errors.New("P3_PNDR_PRIVATE_PARENT")
	}
	owner, ok := parent.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Getuid()) {
		return errors.New("P3_PNDR_PARENT_OWNER")
	}
	return nil
}

// Framing/role validation only. Rust must still verify both certificates and
// every proof/effect; a native signer cannot establish monetary validity.
func phase3PndrEntry(raw []byte) bool {
	take := func(rest *[]byte) ([]byte, bool) {
		if len(*rest) < 4 {
			return nil, false
		}
		n := uint64(binary.LittleEndian.Uint32((*rest)[:4]))
		*rest = (*rest)[4:]
		if n > uint64(len(*rest)) {
			return nil, false
		}
		value := (*rest)[:int(n)]
		*rest = (*rest)[int(n):]
		return value, true
	}
	receipt, ok := take(&raw)
	if !ok || len(raw) != 0 {
		return false
	}
	payment, ok := take(&receipt)
	if !ok || len(payment) != phase3PndrPaymentBytes || !bytes.HasPrefix(payment, []byte("CEC-PNDR-PUB-T\x01")) {
		return false
	}
	for i := 0; i < 2; i++ {
		certificate, ok := take(&receipt)
		if !ok || len(certificate) == 0 || len(certificate) > 65536 {
			return false
		}
	}
	return len(receipt) == 0
}

func phase3PndrSignedPacket(raw []byte, requestPath string, seedInput io.Reader) error {
	var request llwrSwapSignedRequest
	if llwrDecode(raw, &request) != nil || request.Schema != "cec-phase3-pndr-signed-prefix-request-v1" ||
		len(request.Rows) < 1 || len(request.Rows) > 2 || request.Genesis != filepath.Join(filepath.Dir(requestPath), "engine-genesis.json") ||
		request.Output == request.Genesis || filepath.Dir(request.Output) != filepath.Dir(requestPath) || phase3PndrPrivateParent(request.Output) != nil {
		return errors.New("P3_PNDR_SIGNED_REQUEST")
	}
	if _, err := os.Lstat(request.Output); !os.IsNotExist(err) {
		return errors.New("P3_PNDR_FRESH_OUTPUT")
	}
	genesisRaw, err := llwrFairnessRead(request.Genesis)
	if err != nil || digest(genesisRaw) != request.GenesisSHA {
		return errors.New("P3_PNDR_GENESIS_PIN")
	}
	genesis, roster, err := loadGenesis(genesisRaw)
	if err != nil {
		return errors.New("P3_PNDR_SIGNED_GENESIS")
	}
	wrapped, err := json.Marshal(phase3PndrGenesisRequest{Schema: "cec-phase3-pndr-genesis-wrapper-v1", Output: request.Genesis,
		ChainID: genesis.ChainID, AppHash: hex.EncodeToString(genesis.AppHash), AppState: genesis.AppState, NativePublic: request.NativePublic})
	if err != nil {
		return errors.New("P3_PNDR_SIGNED_GENESIS")
	}
	canonical, _, err := phase3PndrWrap(wrapped, requestPath)
	if err != nil || !bytes.Equal(canonical, genesisRaw) {
		return errors.New("P3_PNDR_GENESIS_BINDING")
	}
	rows := make([]llwrScheduleRow, len(request.Rows))
	times := make([]time.Time, len(rows))
	previous := hex.EncodeToString(genesis.AppHash)
	for i, row := range request.Rows {
		if row.Schema != "cec-phase3-pndr-signed-schedule-row-v1" || row.Height != int64(i+1) || row.HeaderAppHashHex != previous ||
			row.Seconds == nil || row.Nanos == nil || *row.Seconds < 0 || *row.Seconds > 253402300798 || *row.Nanos < 0 || *row.Nanos >= 1000000000 || len(row.EntriesHex) != 1 {
			return errors.New("P3_PNDR_SIGNED_ROW")
		}
		if _, err := llwrHash(row.PostAppHashHex); err != nil {
			return errors.New("P3_PNDR_SIGNED_HASH")
		}
		entry, err := llwrHex(row.EntriesHex[0], 65536)
		if err != nil || !phase3PndrEntry(entry) {
			return errors.New("P3_PNDR_SIGNED_ENTRY")
		}
		times[i] = time.Unix(*row.Seconds, int64(*row.Nanos)).UTC()
		if (i == 0 && !times[i].Equal(genesis.GenesisTime)) || (i > 0 && !times[i].After(times[i-1])) {
			return errors.New("P3_PNDR_SIGNED_TIME")
		}
		rows[i] = llwrScheduleRow{Schema: "cec-llwr-signed-schedule-row-v1", Height: row.Height,
			HeaderAppHashHex: row.HeaderAppHashHex, PostAppHashHex: row.PostAppHashHex, EntriesHex: row.EntriesHex}
		previous = row.PostAppHashHex
	}
	seeds, err := io.ReadAll(io.LimitReader(seedInput, 129))
	defer func() {
		for i := range seeds {
			seeds[i] = 0
		}
	}()
	if err != nil || len(seeds) != 128 {
		return errors.New("P3_PNDR_RAM_SEED_BOUND")
	}
	keys, err := llwrFairnessNativeKeys(seeds, request.NativePublic)
	if err != nil {
		return errors.New("P3_PNDR_RAM_PUBLIC_BINDING")
	}
	defer llwrFairnessClearKeys(keys)
	if os.Mkdir(request.Output, 0700) != nil {
		return errors.New("P3_PNDR_OUTPUT_CREATE")
	}
	manifest, err := llwrBuildBlocksWithTimes(genesis, roster, keys, rows, times, request.Output)
	if err != nil {
		return errors.New("P3_PNDR_SIGNED_BUILD")
	}
	var verified bytes.Buffer
	if runFrom(request.Genesis, request.GenesisSHA, request.Output, int64(len(rows)), nil, &verified) != nil {
		return errors.New("P3_PNDR_NATIVE_VERIFICATION")
	}
	manifest["schema"] = "cec-phase3-pndr-signed-native-prefix-fixture-v1"
	manifest["status"] = "NATIVE_SIGNED_VERIFIED_CEC_NOT_EVALUATED"
	manifest["request_sha256"] = digest(raw)
	manifest["engine_genesis_sha256"] = request.GenesisSHA
	manifest["request_builder_source_sha256"] = digest(phase3PndrSource)
	manifest["authenticated_prefix_stream_sha256"] = digest(verified.Bytes())
	encoded, err := json.Marshal(manifest)
	if err != nil || llwrWrite(filepath.Join(request.Output, "signed-pndr-prefix-manifest.json"), encoded) != nil {
		return errors.New("P3_PNDR_MANIFEST")
	}
	if err := phase3PndrSync(request.Output, filepath.Dir(request.Output)); err != nil {
		return err
	}
	again, err := llwrFairnessRead(request.Genesis)
	if err != nil || !bytes.Equal(again, genesisRaw) {
		return errors.New("P3_PNDR_GENESIS_CHANGED")
	}
	return nil
}

func phase3PndrSync(paths ...string) error {
	for _, path := range paths {
		f, err := os.Open(path)
		if err != nil {
			return errors.New("P3_PNDR_DIRECTORY")
		}
		err, closeErr := f.Sync(), f.Close()
		if err != nil || closeErr != nil {
			return errors.New("P3_PNDR_DIRECTORY_SYNC")
		}
	}
	return nil
}

func phase3PndrRequest(t *testing.T) (string, []byte) {
	t.Helper()
	path := os.Getenv("CEC_PHASE3_PNDR_REQUEST")
	if path == "" {
		t.Skip("explicit fresh Phase3 PNDR fixture request absent")
	}
	if digest(phase3PndrSource) != os.Getenv("CEC_PHASE3_PNDR_SOURCE_SHA256") {
		t.Fatal("P3_PNDR_SOURCE_PIN")
	}
	raw, err := llwrFairnessRead(path)
	if err != nil || digest(raw) != os.Getenv("CEC_PHASE3_PNDR_REQUEST_SHA256") {
		t.Fatal("P3_PNDR_REQUEST_PIN")
	}
	if phase3PndrPrivateParent(path) != nil {
		t.Fatal("P3_PNDR_REQUEST_PARENT")
	}
	return path, raw
}

func phase3PndrRequestUnchanged(t *testing.T, path string, raw []byte) {
	t.Helper()
	again, err := llwrFairnessRead(path)
	if err != nil || !bytes.Equal(raw, again) {
		t.Fatal("P3_PNDR_REQUEST_CHANGED")
	}
}

func TestPhase3PndrGenesisWrapper(t *testing.T) {
	path, raw := phase3PndrRequest(t)
	encoded, target, err := phase3PndrWrap(raw, path)
	if err != nil {
		t.Fatal(err.Error())
	}
	if _, err = os.Lstat(target); !os.IsNotExist(err) {
		t.Fatal("P3_PNDR_FRESH_GENESIS")
	}
	if llwrWrite(target, encoded) != nil || phase3PndrSync(filepath.Dir(target)) != nil {
		t.Fatal("P3_PNDR_GENESIS_WRITE")
	}
	actual, err := llwrFairnessRead(target)
	if err != nil || !bytes.Equal(actual, encoded) {
		t.Fatal("P3_PNDR_GENESIS_CHANGED")
	}
	phase3PndrRequestUnchanged(t, path, raw)
}

func TestPhase3PndrSignedReplayFixture(t *testing.T) {
	path, raw := phase3PndrRequest(t)
	if err := phase3PndrSignedPacket(raw, path, os.Stdin); err != nil {
		t.Fatal(err.Error())
	}
	phase3PndrRequestUnchanged(t, path, raw)
}

func TestPhase3PndrEntryRoleAndFraming(t *testing.T) {
	framed := func(raw []byte) []byte {
		out := make([]byte, 4)
		binary.LittleEndian.PutUint32(out, uint32(len(raw)))
		return append(out, raw...)
	}
	payment := make([]byte, phase3PndrPaymentBytes)
	copy(payment, []byte("CEC-PNDR-PUB-T\x01"))
	receipt := append(framed(payment), framed([]byte{1})...)
	receipt = append(receipt, framed([]byte{2})...)
	entry := framed(receipt)
	if !phase3PndrEntry(entry) {
		t.Fatal("P3_PNDR_ENTRY_POSITIVE")
	}
	for _, bad := range [][]byte{entry[:len(entry)-1], append(append([]byte{}, entry...), 0), framed(framed(payment))} {
		if phase3PndrEntry(bad) {
			t.Fatal("P3_PNDR_ENTRY_FRAMING")
		}
	}
	entry[8] ^= 1
	if phase3PndrEntry(entry) {
		t.Fatal("P3_PNDR_ENTRY_LEGACY_ROLE")
	}
}

func TestPhase3PndrDescriptorRoleAndProfile(t *testing.T) {
	validators, keys := llwrKeys()
	defer llwrFairnessClearKeys(keys)
	public, members := make([]string, 4), make([]map[string]interface{}, 4)
	for i, validator := range validators {
		public[i] = hex.EncodeToString(validator.PubKey.Bytes())
		members[i] = map[string]interface{}{"cec_public_key_hex": public[i], "comet_public_key_hex": public[i], "transport_peer_id": public[i]}
	}
	value := map[string]interface{}{"schema_version": "cec-network-descriptor-pndr-public-v1", "protocol_version": 0, "epoch": 0,
		"network_nonce_hex": public[0], "mode": "cec", "profile_id_hex": phase3PndrProfile, "base_profile_id_hex": phase3PndrBaseProfile,
		"fixed_fee_atomic": "1", "consensus_limits": map[string]interface{}{"max_transaction_bytes": phase3PndrPaymentBytes,
			"max_frame_bytes": 65536, "max_checkpoint_bytes": 16777216, "max_checkpoint_transactions": 1024}, "roster": members}
	encoded, _ := json.Marshal(value)
	if phase3PndrCheckDescriptor(encoded, public) != nil {
		t.Fatal("P3_PNDR_DESCRIPTOR_POSITIVE")
	}
	for _, mutation := range []struct {
		key   string
		value interface{}
	}{
		{"schema_version", "cec-network-descriptor-v2"}, {"profile_id_hex", phase3PndrBaseProfile},
		{"base_profile_id_hex", phase3PndrProfile}, {"recovery_contract", "cec-recovery-convergence-v2"},
		{"swap_contract", "cec-frozen-native-swaps-v1.1"},
	} {
		var bad map[string]interface{}
		_ = json.Unmarshal(encoded, &bad)
		bad[mutation.key] = mutation.value
		raw, _ := json.Marshal(bad)
		if phase3PndrCheckDescriptor(raw, public) == nil {
			t.Fatal("P3_PNDR_DESCRIPTOR_ROLE")
		}
	}
}
