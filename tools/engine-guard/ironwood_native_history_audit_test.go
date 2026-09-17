package main

// Test-only offline peer-receipt auditor. The production candidate's explicit
// source list excludes this file. It never loads FilePV or invokes a signer.
import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"syscall"
	"testing"
	"time"

	dbm "github.com/cometbft/cometbft-db"
	"github.com/cometbft/cometbft/consensus"
	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/cometbft/cometbft/store"
	"github.com/cometbft/cometbft/types"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

const auditCandidate = "0e30afedccc3c8f1fd22ecb2d902d11aa2b51d2486a829d6de42c870b68c71e1"
const auditLauncher = "ccd6952ddffccb2799f82ff2fea4c289349db2d4a0a1217725351fe97bce6e4a"
const auditWALBound = 32 * 1024 * 1024
const auditFrameBound = 1024*1024 + 24 // upstream consensus maxMsgSizeBytes

type historyJob struct {
	Schema         string `json:"schema"`
	Run            string `json:"run"`
	RunID          string `json:"run_id"`
	ManifestSHA256 string `json:"manifest_sha256"`
	Sender         string `json:"sender"`
	Receiver       string `json:"receiver"`
	Output         string `json:"output"`
}

type historyVote struct {
	Sequence uint64 `json:"guard_commit_sequence"`
	Record   string `json:"guard_record_sha256"`
	VoteHex  string `json:"vote_protobuf_hex"`
}

type historyIdentity struct {
	guard     *guard
	locks     []*os.File
	votes     map[string]historyVote
	stateHash string
	journal   string
	stateSame bool
}

func (h *historyIdentity) close() {
	for i := len(h.locks) - 1; i >= 0; i-- {
		h.locks[i].Close()
	}
}

func historyMap(raw []byte) (map[string]json.RawMessage, error) {
	var m map[string]json.RawMessage
	err := strictJSON(raw, &m)
	if err != nil || m == nil {
		return nil, errors.New("audit object required")
	}
	return m, nil
}

func historyString(m map[string]json.RawMessage, name string) (string, error) {
	var s string
	if strictJSON(m[name], &s) != nil || s == "" {
		return "", errors.New("audit context field required")
	}
	return s, nil
}

func historyOpen(home, directory string, opts launchOptions, immutable map[string]string, run string) (_ *historyIdentity, err error) {
	h := &historyIdentity{guard: &guard{}, votes: make(map[string]historyVote)}
	ok := false
	defer func() {
		if !ok {
			h.close()
		}
	}()
	for _, p := range []string{home, filepath.Join(home, "config"), filepath.Join(home, "data"), directory} {
		if err = privateDir(p); err != nil {
			return nil, err
		}
	}
	key, state, node := nativePaths(home)
	for _, p := range []string{filepath.Join(directory, "owner.lock"), key} {
		f, e := openRegular(p, syscall.O_RDONLY, true, maxPrivateFile)
		if e != nil {
			return nil, e
		}
		h.locks = append(h.locks, f)
		if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
			return nil, errors.New("audit requires stopped native writer")
		}
	}
	f, err := openRegular(filepath.Join(directory, "journal.bin"), syscall.O_RDONLY, true, maxJournal)
	if err != nil {
		return nil, err
	}
	h.locks = append(h.locks, f)
	g := h.guard
	g.journal = newJournal(f, osDisk{})
	err = g.journal.read(func(r record) error {
		vote := r.Kind == "COMMIT" && g.pending != nil && g.pending.Kind == "vote"
		if e := g.acceptRecord(r); e != nil {
			return e
		}
		if vote {
			var out result
			if e := strictJSON(r.Data, &out); e != nil {
				return e
			}
			raw, _ := hex.DecodeString(out.Response)
			var v cmtproto.Vote
			if e := v.Unmarshal(raw); e != nil || len(v.Extension) != 0 {
				return errors.New("audit committed vote encoding")
			}
			// Unchanged FilePV signs the empty extension on non-nil precommits.
			// acceptRecord verified it above. Native consensus strips this field
			// before gossip when extensions are disabled by the pinned genesis.
			v.ExtensionSignature = nil
			canonical, e := v.Marshal()
			if e != nil {
				return e
			}
			encoded, _ := json.Marshal(r)
			h.votes[string(canonical)] = historyVote{r.Sequence, sha(encoded), hex.EncodeToString(canonical)}
		}
		return nil
	})
	if err != nil || g.bound == nil || g.id.Home != home || g.id.GuardDirectory != directory {
		return nil, errors.New("audit retained private journal invalid")
	}
	for i, p := range []string{key, node} {
		raw, e := readFile(p, true, maxPrivateFile)
		if e != nil {
			return nil, e
		}
		public, e := keyPublic(raw, i == 1)
		rel, _ := filepath.Rel(run, p)
		digest := sha(raw)
		clear(raw)
		if e != nil || immutable[rel] != digest {
			return nil, errors.New("audit pinned native key mismatch")
		}
		if i == 0 && (g.id.KeySHA256 != digest || g.id.PublicKey != hex.EncodeToString(public)) {
			return nil, errors.New("audit native signer mismatch")
		}
		if i == 1 && (g.id.NodeKeySHA256 != digest || g.id.NodeID != sha(public)[:40]) {
			return nil, errors.New("audit native peer mismatch")
		}
	}
	gen, b, err := validatedGenesis(home, g.id, opts)
	if err != nil || len(gen.Validators) != 4 || *g.bound != b {
		return nil, errors.New("audit native genesis binding mismatch")
	}
	actual, err := readFile(state, true, maxPrivateFile)
	if err != nil {
		return nil, err
	}
	h.stateSame = bytes.Equal(actual, g.expectedState)
	if _, _, _, _, err = stateFields(actual); err != nil || (g.pending == nil && !h.stateSame) {
		return nil, errors.New("audit native last-sign state mismatch")
	}
	h.stateHash = sha(actual)
	journalRaw, err := readFile(f.Name(), true, maxJournal)
	if err != nil {
		return nil, err
	}
	h.journal = sha(journalRaw)
	clear(journalRaw)
	ok = true
	return h, nil
}

// The native decoder assumes complete Read calls. Preframe first so it cannot
// silently accept a short header/body from bytes.Reader or a partial WAL tail.
func historyDecode(raw []byte) (*consensus.TimedWALMessage, int, error) {
	if len(raw) < 8 {
		return nil, 0, errors.New("audit incomplete WAL header")
	}
	n := binary.BigEndian.Uint32(raw[4:8])
	if n == 0 || n > auditFrameBound || uint64(n)+8 > uint64(len(raw)) {
		return nil, 0, errors.New("audit WAL frame bound or truncation")
	}
	length := int(n) + 8
	r := bytes.NewReader(raw[:length])
	m, err := consensus.NewWALDecoder(r).Decode()
	if err != nil || r.Len() != 0 {
		return nil, 0, errors.New("audit native WAL decode failed")
	}
	return m, length, nil
}

func historyDBFiles(directory string) (map[string]string, error) {
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) == 0 || len(entries) > 128 {
		return nil, errors.New("audit block store files bound")
	}
	out := map[string]string{}
	total := 0
	for _, item := range entries {
		raw, e := readFile(filepath.Join(directory, item.Name()), false, 64*1024*1024)
		if e != nil {
			return nil, e
		}
		total += len(raw)
		if total > 256*1024*1024 {
			return nil, errors.New("audit block store byte bound")
		}
		out[item.Name()] = sha(raw)
	}
	return out, nil
}

func historyHeight(home string) (int64, error) {
	directory := filepath.Join(home, "data", "blockstore.db")
	if err := privateDir(directory); err != nil {
		return -1, err
	}
	// LevelDB ReadOnly still creates a missing LOCK. Require the existing file
	// before opening; hashes below also reject any read-side content change.
	if _, err := readFile(filepath.Join(directory, "LOCK"), false, 1); err != nil {
		return -1, err
	}
	before, err := historyDBFiles(directory)
	if err != nil {
		return -1, err
	}
	db, err := dbm.NewGoLevelDBWithOpts("blockstore", filepath.Join(home, "data"), &opt.Options{
		ReadOnly: true, ErrorIfMissing: true, OpenFilesCacheCapacity: 8, BlockCacheCapacity: 1024 * 1024,
	})
	if err != nil {
		return -1, errors.New("audit read-only block store unavailable")
	}
	closed := false
	defer func() {
		if !closed {
			db.Close()
		}
	}()
	bs := store.NewBlockStore(db)
	height := bs.Height()
	if height != 0 || bs.LoadBlockMeta(1) != nil {
		return -1, errors.New("audit expected no committed native block")
	}
	if err = db.Close(); err != nil {
		return -1, errors.New("audit read-only block store close")
	}
	closed = true
	after, err := historyDBFiles(directory)
	if err != nil || !reflect.DeepEqual(before, after) {
		return -1, errors.New("audit read-only block store changed")
	}
	return height, nil
}

func historyMatch(sender *historyIdentity, peer string, v *cmtproto.Vote) (historyVote, bool) {
	if peer != sender.guard.id.NodeID || v == nil || len(v.Extension) != 0 || len(v.ExtensionSignature) != 0 || v.Height != 1 || v.ValidatorIndex != sender.guard.bound.ValidatorIndex {
		return historyVote{}, false
	}
	native, err := types.VoteFromProto(v)
	pub, _ := hex.DecodeString(sender.guard.id.PublicKey)
	if err != nil || native.ValidateBasic() != nil || native.Verify(sender.guard.bound.ChainID, ed25519.PubKey(pub)) != nil {
		return historyVote{}, false
	}
	raw, err := v.Marshal()
	if err != nil {
		return historyVote{}, false
	}
	match, ok := sender.votes[string(raw)]
	return match, ok
}

func auditHistory(job historyJob) (map[string]interface{}, error) {
	if job.Schema != "cec-native-history-audit-job-v0" || job.Sender != "v000" || job.Receiver != "v001" || !lowerHex(job.RunID, 16) || !lowerHex(job.ManifestSHA256, 32) {
		return nil, errors.New("audit job context")
	}
	if err := privateDir(job.Run); err != nil {
		return nil, err
	}
	manifestRaw, err := readFile(filepath.Join(job.Run, "manifest.json"), false, 4*1024*1024)
	if err != nil || sha(manifestRaw) != job.ManifestSHA256 {
		return nil, errors.New("audit manifest digest")
	}
	m, err := historyMap(manifestRaw)
	if err != nil {
		return nil, err
	}
	for key, want := range map[string]string{"schema": "cec-lab-manifest-v0", "run_id": job.RunID, "mode": "cec"} {
		got, e := historyString(m, key)
		if e != nil || got != want {
			return nil, errors.New("audit manifest context")
		}
	}
	provenance, err := historyMap(m["guarded_engine"])
	if err != nil {
		return nil, err
	}
	for key, want := range map[string]string{"candidate_lock_sha256": auditCandidate, "launcher_binary_sha256": auditLauncher} {
		got, e := historyString(provenance, key)
		if e != nil || got != want {
			return nil, errors.New("audit reviewed candidate required")
		}
	}
	var immutable map[string]string
	var operators []json.RawMessage
	if strictJSON(m["immutable_files_sha256"], &immutable) != nil || strictJSON(m["validators"], &operators) != nil || len(operators) != 4 {
		return nil, errors.New("audit four-validator manifest")
	}
	config, e1 := historyString(m, "config_hash_hex")
	genesis, e2 := historyString(m, "engine_genesis_sha256")
	if e1 != nil || e2 != nil {
		return nil, errors.New("audit manifest binding")
	}
	identities := make([]*historyIdentity, 0, 2)
	defer func() {
		for _, h := range identities {
			h.close()
		}
	}()
	for i, name := range []string{job.Sender, job.Receiver} {
		op, e := historyMap(operators[i])
		if e != nil {
			return nil, e
		}
		for key, want := range map[string]string{"operator_id": name, "engine_home": "validators/" + name + "/comet-home", "native_guard_directory": "validators/" + name + "/native-guard"} {
			got, e := historyString(op, key)
			if e != nil || got != want {
				return nil, errors.New("audit operator paths")
			}
		}
		home := filepath.Join(job.Run, "validators", name, "comet-home")
		directory := filepath.Join(job.Run, "validators", name, "native-guard")
		h, e := historyOpen(home, directory, launchOptions{home, directory, job.RunID, config, genesis}, immutable, job.Run)
		if e != nil {
			return nil, e
		}
		identities = append(identities, h)
		nodeID, e := historyString(op, "engine_node_id")
		if e != nil || nodeID != h.guard.id.NodeID {
			return nil, errors.New("audit pinned peer identity")
		}
		if _, e = historyHeight(home); e != nil {
			return nil, e
		}
	}
	sender, receiver := identities[0], identities[1]
	if receiver.guard.pending != nil || sender.guard.bound.ChainID != receiver.guard.bound.ChainID {
		return nil, errors.New("audit normal peer stop or chain mismatch")
	}
	directory := filepath.Join(receiver.guard.id.Home, "data", "cs.wal")
	if err = privateDir(directory); err != nil {
		return nil, err
	}
	files, err := os.ReadDir(directory)
	if err != nil || len(files) == 0 || len(files) > 32 {
		return nil, errors.New("audit WAL file bound")
	}
	validName := regexp.MustCompile(`^wal(?:\.[0-9]{3,6})?$`)
	sort.Slice(files, func(i, j int) bool {
		if files[i].Name() == "wal" {
			return false
		}
		if files[j].Name() == "wal" {
			return true
		}
		return files[i].Name() < files[j].Name()
	})
	total, frames := 0, 0
	walHashes := map[string]string{}
	var witness map[string]interface{}
	for _, f := range files {
		if !validName.MatchString(f.Name()) {
			return nil, errors.New("audit unexpected WAL file")
		}
		raw, e := readFile(filepath.Join(directory, f.Name()), false, auditWALBound)
		if e != nil {
			return nil, e
		}
		total += len(raw)
		if total > auditWALBound {
			return nil, errors.New("audit cumulative WAL bound")
		}
		walHashes[f.Name()] = sha(raw)
		for offset := 0; offset < len(raw); {
			m, n, e := historyDecode(raw[offset:])
			if e != nil {
				return nil, e
			}
			frames++
			if frames > 65536 {
				return nil, errors.New("audit WAL frame count bound")
			}
			pb, e := consensus.WALToProto(m.Msg)
			if e != nil {
				return nil, errors.New("audit native WAL conversion")
			}
			if end := pb.GetEndHeight(); end != nil && end.Height != 0 {
				return nil, errors.New("audit unexpected completed height")
			}
			if info := pb.GetMsgInfo(); info != nil && info.Msg.GetVote() != nil {
				v := info.Msg.GetVote().Vote
				if match, ok := historyMatch(sender, info.PeerID, v); ok && witness == nil {
					bad := *v
					bad.Signature = append([]byte(nil), v.Signature...)
					bad.Signature[0] ^= 1
					_, wrongSig := historyMatch(sender, info.PeerID, &bad)
					_, wrongPeer := historyMatch(sender, receiver.guard.id.NodeID, v)
					if wrongSig || wrongPeer {
						return nil, errors.New("audit witness negative controls")
					}
					witness = map[string]interface{}{"sender": job.Sender, "receiver": job.Receiver, "peer_id": info.PeerID,
						"height": v.Height, "round": v.Round, "type": int32(v.Type), "validator_index": v.ValidatorIndex,
						"sender_public_key_hex": sender.guard.id.PublicKey,
						"validator_address_hex": hex.EncodeToString(v.ValidatorAddress), "signed_vote": match,
						"wal_file": f.Name(), "wal_offset": offset, "wal_frame_sha256": sha(raw[offset : offset+n]),
						"signature_and_exact_guard_result_verified": true, "wrong_peer_and_mutated_signature_rejected": true}
				}
			}
			offset += n
		}
	}
	if witness == nil {
		return nil, errors.New("audit peer-received private partial vote not found")
	}
	return map[string]interface{}{"schema": "cec-native-history-audit-v0", "status": "PASS", "run_id": job.RunID,
		"manifest_sha256": job.ManifestSHA256, "candidate_lock_sha256": auditCandidate, "launcher_binary_sha256": auditLauncher,
		"chain_id": sender.guard.bound.ChainID, "cec_config_hash": config, "engine_genesis_sha256": genesis,
		"committed_heights": []int64{0, 0}, "witness": witness, "wal_sha256": walHashes, "wal_frames": frames,
		"sender_pending_refusal_required": sender.guard.pending != nil, "sender_state_matches_last_commit": sender.stateSame,
		"sender_state_sha256": sender.stateHash, "sender_journal_sha256": sender.journal,
		"sender_journal_records": sender.guard.journal.sequence, "receiver_journal_sha256": receiver.journal,
		"sender_complete_native_vote_results": len(sender.votes), "blockstore_read_only_unchanged": true,
		"scope": "test-only offline native peer WAL receipt and retained private journal; no signing, recovery, committed checkpoint or power-loss claim"}, nil
}

func TestNativeHistoryAudit(t *testing.T) {
	path := os.Getenv("CEC_NATIVE_HISTORY_JOB")
	if path == "" {
		t.Skip("offline private job not supplied")
	}
	defer func() {
		if recover() != nil {
			t.Fatal("AUDIT_PANIC_REDACTED")
		}
	}()
	raw, err := readFile(path, true, maxPrivateFile)
	var job historyJob
	if err != nil || strictJSON(raw, &job) != nil {
		t.Fatal("AUDIT_JOB_INVALID")
	}
	if !stringsWithin(filepath.Join(job.Run, "evidence"), job.Output) || privateDir(filepath.Dir(job.Output)) != nil {
		t.Fatal("AUDIT_OUTPUT_INVALID")
	}
	out, err := auditHistory(job)
	if err != nil {
		// Underlying native/decoder errors can include input. Never print them.
		t.Fatal("AUDIT_RETAINED_HISTORY_OR_PEER_WITNESS_INVALID")
	}
	encoded, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		t.Fatal("AUDIT_OUTPUT_ENCODING")
	}
	f, err := createPrivate(job.Output)
	if err != nil {
		t.Fatal("AUDIT_OUTPUT_CREATE")
	}
	defer f.Close()
	if n, e := f.Write(append(encoded, '\n')); e != nil || n != len(encoded)+1 {
		t.Fatal("AUDIT_OUTPUT_WRITE")
	}
	if f.Sync() != nil || syncDirectory(filepath.Dir(job.Output), osDisk{}, "audit_output") != nil {
		t.Fatal("AUDIT_OUTPUT_SYNC")
	}
}

func TestNativeHistoryFrameBounds(t *testing.T) {
	var b bytes.Buffer
	err := consensus.NewWALEncoder(&b).Encode(&consensus.TimedWALMessage{Time: time.Unix(1, 0).UTC(), Msg: consensus.EndHeightMessage{Height: 0}})
	if err != nil {
		t.Fatal("native frame fixture")
	}
	raw := b.Bytes()
	if _, n, e := historyDecode(raw); e != nil || n != len(raw) {
		t.Fatal("complete frame rejected")
	}
	for i := 0; i < len(raw); i++ {
		if _, _, e := historyDecode(raw[:i]); e == nil {
			t.Fatal("partial frame accepted")
		}
	}
	bad := append([]byte(nil), raw...)
	bad[0] ^= 1
	if _, _, e := historyDecode(bad); e == nil {
		t.Fatal("bad checksum accepted")
	}
	for _, n := range []uint32{0, auditFrameBound + 1, ^uint32(0)} {
		binary.BigEndian.PutUint32(bad[4:8], n)
		if _, _, e := historyDecode(bad); e == nil {
			t.Fatal("bad length accepted")
		}
	}
}
