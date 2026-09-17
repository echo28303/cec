//go:build linux

package main

// This file is a separate test-helper target, deliberately absent from the
// production candidate builder. It opens only stopped, already-bound histories;
// it never provisions, binds, signs, repairs or starts a native node.
import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

const nativeSyncAuditCandidate = "0e30afedccc3c8f1fd22ecb2d902d11aa2b51d2486a829d6de42c870b68c71e1"
const nativeSyncAuditLocal = "/media/echo/WD4TB1/privacy_coin/cec/.local"

var nativeSyncAuditInput = flag.String("cec-native-sync-audit-input", "", "private bounded test job")

type nativeSyncAuditPrefix struct {
	Operator string `json:"operator"`
	Bytes    int64  `json:"bytes"`
	SHA256   string `json:"sha256"`
}
type nativeSyncAuditJob struct {
	Schema         string                  `json:"schema"`
	Run            string                  `json:"run"`
	RunID          string                  `json:"run_id"`
	ManifestSHA256 string                  `json:"manifest_sha256"`
	Action         string                  `json:"action"`
	Output         string                  `json:"output"`
	Prefixes       []nativeSyncAuditPrefix `json:"prefixes"`
}

func auditPrivatePath(path string, directory bool) error {
	if _, err := absolute(path); err != nil || !strings.HasPrefix(path, nativeSyncAuditLocal+"/") {
		return errors.New("NATIVE_SYNC_AUDIT_PRIVATE_PATH")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != path {
		return errors.New("NATIVE_SYNC_AUDIT_PATH_IDENTITY")
	}
	if directory {
		return privateDir(path)
	}
	return nil
}
func auditOpenPath(path string, directory bool) (*os.File, error) {
	if _, err := absolute(path); err != nil || len(path) > 4096 {
		return nil, errors.New("NATIVE_SYNC_AUDIT_PATH")
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) == 0 || len(parts) > 64 {
		return nil, errors.New("NATIVE_SYNC_AUDIT_PATH_BOUND")
	}
	parent, err := os.Open("/")
	if err != nil {
		return nil, errors.New("NATIVE_SYNC_AUDIT_ROOT")
	}
	for index, part := range parts {
		if part == "" || part == "." || part == ".." {
			parent.Close()
			return nil, errors.New("NATIVE_SYNC_AUDIT_COMPONENT")
		}
		flags := syscall.O_RDONLY | syscall.O_CLOEXEC | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
		if directory || index+1 < len(parts) {
			flags |= syscall.O_DIRECTORY
		}
		fd, openErr := syscall.Openat(int(parent.Fd()), part, flags, 0)
		parent.Close()
		if openErr != nil {
			return nil, errors.New("NATIVE_SYNC_AUDIT_NOFOLLOW")
		}
		parent = os.NewFile(uintptr(fd), path)
	}
	return parent, nil
}
func auditRegular(path string, private bool, limit int64) (*os.File, error) {
	if err := auditPrivatePath(path, false); err != nil {
		return nil, err
	}
	file, err := auditOpenPath(path, false)
	if err != nil {
		return nil, err
	}
	meta, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, errors.New("NATIVE_SYNC_AUDIT_INPUT_STAT")
	}
	st, ok := meta.Sys().(*syscall.Stat_t)
	if !ok || !meta.Mode().IsRegular() || meta.Mode().Perm()&0077 != 0 || (private && meta.Mode().Perm() != 0600) || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || meta.Size() < 0 || meta.Size() > limit {
		file.Close()
		return nil, errors.New("NATIVE_SYNC_AUDIT_INPUT_BOUND")
	}
	return file, nil
}
func auditRead(path string, private bool, limit int64) ([]byte, error) {
	file, err := auditRegular(path, private, limit)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	meta, err := file.Stat()
	if err != nil {
		return nil, errors.New("NATIVE_SYNC_AUDIT_INPUT_STAT")
	}
	if meta.Size() < 0 || meta.Size() > limit {
		return nil, errors.New("NATIVE_SYNC_AUDIT_INPUT_GREW_BEFORE_READ")
	}
	raw, err := io.ReadAll(io.LimitReader(file, meta.Size()+1))
	after, statErr := file.Stat()
	named, namedErr := os.Lstat(path)
	if err != nil || statErr != nil || namedErr != nil || !os.SameFile(meta, named) || !named.Mode().IsRegular() || named.Mode() != meta.Mode() || int64(len(raw)) != meta.Size() || !meta.ModTime().Equal(after.ModTime()) || after.Size() != meta.Size() {
		return nil, errors.New("NATIVE_SYNC_AUDIT_INPUT")
	}
	return raw, nil
}
func auditReadJSON(path string, value interface{}, limit int64) ([]byte, error) {
	raw, err := auditRead(path, false, limit)
	if err != nil {
		return nil, err
	}
	if strictJSON(raw, value) != nil {
		return nil, errors.New("NATIVE_SYNC_AUDIT_JSON")
	}
	return raw, nil
}
func auditProcessIdentity(start, boot string) bool {
	ticks, err := strconv.ParseUint(start, 10, 64)
	return err == nil && ticks > 0 && strconv.FormatUint(ticks, 10) == start && len(boot) == 36 && boot[8] == '-' && boot[13] == '-' && boot[18] == '-' && boot[23] == '-' && lowerHex(strings.ReplaceAll(boot, "-", ""), 16)
}
func auditPrefixBoundary(raw []byte, length int64) bool {
	var offset int64
	for offset < length {
		if int64(len(raw))-offset < 4 {
			return false
		}
		n := int64(binary.BigEndian.Uint32(raw[offset : offset+4]))
		if n <= 0 || n > maxPrivateFile || offset+4+n+32 > int64(len(raw)) {
			return false
		}
		var item record
		if strictJSON(raw[offset+4:offset+4+n], &item) != nil {
			return false
		}
		offset += 4 + n + 32
		if offset == length {
			return item.Kind == "BIND" || item.Kind == "COMMIT" || item.Kind == "REJECT"
		}
	}
	return false
}
func auditStopped(job nativeSyncAuditJob) error {
	var record struct {
		RunID          string                       `json:"run_id"`
		ManifestSHA256 string                       `json:"manifest_sha256"`
		Processes      []map[string]json.RawMessage `json:"processes"`
	}
	if _, err := auditReadJSON(filepath.Join(job.Run, "processes.json"), &record, 16*1024*1024); err != nil {
		return err
	}
	if record.RunID != job.RunID || record.ManifestSHA256 != job.ManifestSHA256 || len(record.Processes) > 32 {
		return errors.New("NATIVE_SYNC_AUDIT_PROCESS_CONTEXT")
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return errors.New("NATIVE_SYNC_AUDIT_BOOT")
	}
	for _, row := range record.Processes {
		var pid int
		var start, previousBoot string
		if json.Unmarshal(row["pid"], &pid) != nil || json.Unmarshal(row["start_ticks"], &start) != nil ||
			json.Unmarshal(row["boot_id"], &previousBoot) != nil || pid <= 1 || pid > 1<<30 || !auditProcessIdentity(start, previousBoot) {
			return errors.New("NATIVE_SYNC_AUDIT_PROCESS_RECORD")
		}
		if previousBoot != strings.TrimSpace(string(boot)) {
			continue
		}
		stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if os.IsNotExist(err) {
			continue
		}
		index := strings.LastIndexByte(string(stat), ')')
		if err != nil || index < 0 {
			return errors.New("NATIVE_SYNC_AUDIT_PROCESS_READ")
		}
		fields := strings.Fields(string(stat[index+1:]))
		if len(fields) <= 19 || fields[19] == start {
			return errors.New("NATIVE_SYNC_AUDIT_PROCESS_STILL_PRESENT")
		}
	}
	return nil
}
func auditNativeRun(input string) error {
	var job nativeSyncAuditJob
	if _, err := auditReadJSON(input, &job, 65536); err != nil {
		return err
	}
	if job.Schema != "cec-native-sync-audit-v0" || !lowerHex(job.RunID, 16) || !lowerHex(job.ManifestSHA256, 32) ||
		(job.Action != "initial" && job.Action != "final") || (job.Action == "initial" && len(job.Prefixes) != 0) ||
		(job.Action == "final" && len(job.Prefixes) != 4) {
		return errors.New("NATIVE_SYNC_AUDIT_JOB")
	}
	if err := auditPrivatePath(job.Run, true); err != nil {
		return err
	}
	if _, err := absolute(job.Output); err != nil || auditPrivatePath(filepath.Dir(job.Output), true) != nil {
		return errors.New("NATIVE_SYNC_AUDIT_OUTPUT_PATH")
	}
	operation, err := auditRegular(filepath.Join(job.Run, "operation.lock"), true, 1)
	if err != nil {
		return errors.New("NATIVE_SYNC_AUDIT_OPERATION_OPEN")
	}
	defer operation.Close()
	if syscall.Flock(int(operation.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errors.New("NATIVE_SYNC_AUDIT_OPERATION_OWNED")
	}
	var manifest map[string]json.RawMessage
	raw, err := auditReadJSON(filepath.Join(job.Run, "manifest.json"), &manifest, 4*1024*1024)
	if err != nil || sha(raw) != job.ManifestSHA256 {
		return errors.New("NATIVE_SYNC_AUDIT_MANIFEST")
	}
	stringField := func(name string) string { var value string; _ = json.Unmarshal(manifest[name], &value); return value }
	if stringField("run_id") != job.RunID || stringField("canonical_path") != job.Run || !lowerHex(stringField("config_hash_hex"), 32) || !lowerHex(stringField("engine_genesis_sha256"), 32) {
		return errors.New("NATIVE_SYNC_AUDIT_MANIFEST_CONTEXT")
	}
	var candidate map[string]json.RawMessage
	var candidateSHA string
	if json.Unmarshal(manifest["guarded_engine"], &candidate) != nil || json.Unmarshal(candidate["candidate_lock_sha256"], &candidateSHA) != nil || candidateSHA != nativeSyncAuditCandidate {
		return errors.New("NATIVE_SYNC_AUDIT_CANDIDATE")
	}
	var validators []struct {
		Operator string `json:"operator_id"`
		Home     string `json:"engine_home"`
		Guard    string `json:"native_guard_directory"`
		NodeID   string `json:"engine_node_id"`
	}
	var immutable map[string]string
	if json.Unmarshal(manifest["validators"], &validators) != nil || len(validators) != 4 || json.Unmarshal(manifest["immutable_files_sha256"], &immutable) != nil {
		return errors.New("NATIVE_SYNC_AUDIT_ROSTER")
	}
	for index, validator := range validators {
		name := fmt.Sprintf("v%03d", index)
		if validator.Operator != name || validator.Home != "validators/"+name+"/comet-home" || validator.Guard != "validators/"+name+"/native-guard" || !lowerHex(validator.NodeID, 20) {
			return errors.New("NATIVE_SYNC_AUDIT_ROSTER")
		}
	}
	var marker struct {
		Schema         string `json:"schema"`
		RunID          string `json:"run_id"`
		ManifestSHA256 string `json:"manifest_sha256"`
	}
	if _, err = auditReadJSON(filepath.Join(job.Run, "NATIVE-SYNC-TEST.json"), &marker, 65536); err != nil ||
		marker.Schema != "cec-native-sync-test-v0" || marker.RunID != job.RunID || marker.ManifestSHA256 != job.ManifestSHA256 {
		return errors.New("NATIVE_SYNC_AUDIT_MARKER")
	}
	if _, err = os.Lstat(filepath.Join(job.Run, "LOCAL-APP-TEST.json")); !os.IsNotExist(err) {
		return errors.New("NATIVE_SYNC_AUDIT_APPLICATION_ONLY_REFUSED")
	}
	if err = auditStopped(job); err != nil {
		return err
	}
	prefixes := map[string]nativeSyncAuditPrefix{}
	for _, prefix := range job.Prefixes {
		if prefix.Operator < "v000" || prefix.Operator > "v003" || len(prefix.Operator) != 4 || prefix.Bytes <= 0 || prefix.Bytes > maxJournal || !lowerHex(prefix.SHA256, 32) || prefixes[prefix.Operator].Bytes != 0 {
			return errors.New("NATIVE_SYNC_AUDIT_PREFIX")
		}
		prefixes[prefix.Operator] = prefix
	}
	rows := make([]map[string]interface{}, 0, 4)
	for index := 0; index < 4; index++ {
		name := fmt.Sprintf("v%03d", index)
		home := filepath.Join(job.Run, "validators", name, "comet-home")
		directory := filepath.Join(job.Run, "validators", name, "native-guard")
		before, err := auditRead(filepath.Join(directory, "journal.bin"), true, maxJournal)
		if err != nil {
			return errors.New("NATIVE_SYNC_AUDIT_JOURNAL")
		}
		state, err := auditRead(filepath.Join(home, "data", "priv_validator_state.json"), true, maxPrivateFile)
		if err != nil {
			return errors.New("NATIVE_SYNC_AUDIT_STATE")
		}
		if prefix, ok := prefixes[name]; ok {
			if prefix.Bytes > int64(len(before)) || sha(before[:prefix.Bytes]) != prefix.SHA256 || !auditPrefixBoundary(before, prefix.Bytes) {
				return errors.New("NATIVE_SYNC_AUDIT_PREFIX_CHANGED")
			}
		}

		// Preflight every path the unchanged guard will open, under the exclusive
		// run operation lock. Existing FIFOs/symlink ancestors refuse before a
		// blocking production open. No concurrent run lifecycle may replace them.
		for _, dir := range []string{home, filepath.Join(home, "config"), filepath.Join(home, "data"), directory} {
			if auditPrivatePath(dir, true) != nil {
				return errors.New("NATIVE_SYNC_AUDIT_PRIVATE_DIRECTORIES")
			}
		}
		for _, path := range []string{filepath.Join(directory, "owner.lock"), filepath.Join(home, "config", "priv_validator_key.json"), filepath.Join(home, "config", "node_key.json")} {
			f, e := auditRegular(path, true, maxPrivateFile)
			if e != nil {
				return errors.New("NATIVE_SYNC_AUDIT_REQUIRED_REGULAR_FILE")
			}
			f.Close()
		}
		g, err := openGuard(home, directory, false)
		if err != nil {
			return errors.New("NATIVE_SYNC_AUDIT_STRICT_PRIVATE_HISTORY")
		}
		if g.bound == nil || g.pending != nil || g.halted || g.bound.RunID != job.RunID || g.bound.CECConfigHash != stringField("config_hash_hex") || g.bound.GenesisSHA256 != stringField("engine_genesis_sha256") {
			g.Close()
			return errors.New("NATIVE_SYNC_AUDIT_BOUND_IDENTITY")
		}
		config, configErr := auditRead(filepath.Join(home, "config", "config.toml"), false, 1024*1024)
		if configErr != nil || g.id.NodeID != validators[index].NodeID || g.id.KeySHA256 != immutable[validators[index].Home+"/config/priv_validator_key.json"] ||
			g.id.NodeKeySHA256 != immutable[validators[index].Home+"/config/node_key.json"] || g.bound.NativeConfigSHA256 != sha(config) || sha(config) != immutable[validators[index].Home+"/config/config.toml"] {
			g.Close()
			return errors.New("NATIVE_SYNC_AUDIT_IMMUTABLE_IDENTITY")
		}
		height := g.pv.LastSignState.Height
		if (job.Action == "initial" && (height != 0 || g.journal.sequence != 2)) || (job.Action == "final" && height <= 0) {
			g.Close()
			return errors.New("NATIVE_SYNC_AUDIT_PHASE_HISTORY")
		}
		row := map[string]interface{}{"operator": name, "height": strconv.FormatInt(height, 10), "journal_bytes": len(before), "journal_sha256": sha(before),
			"journal_sequence": g.journal.sequence, "state_sha256": sha(state), "key_sha256": g.id.KeySHA256, "node_key_sha256": g.id.NodeKeySHA256,
			"node_id": g.id.NodeID, "complete_private_history_verified": true, "prefix_preserved": job.Action == "final"}
		if g.Close() != nil {
			return errors.New("NATIVE_SYNC_AUDIT_CLOSE")
		}
		after, err := auditRead(filepath.Join(directory, "journal.bin"), true, maxJournal)
		if err != nil || sha(after) != sha(before) {
			return errors.New("NATIVE_SYNC_AUDIT_CHANGED_JOURNAL")
		}
		afterState, err := auditRead(filepath.Join(home, "data", "priv_validator_state.json"), true, maxPrivateFile)
		if err != nil || sha(afterState) != sha(state) {
			return errors.New("NATIVE_SYNC_AUDIT_CHANGED_STATE")
		}
		rows = append(rows, row)
	}
	output := map[string]interface{}{"schema": "cec-native-sync-audit-result-v0", "status": "PASS", "action": job.Action, "run_id": job.RunID,
		"manifest_sha256": job.ManifestSHA256, "validators": rows, "no_signing_or_history_change": true}
	encoded, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		return errors.New("NATIVE_SYNC_AUDIT_OUTPUT_ENCODING")
	}
	parent, err := auditOpenPath(filepath.Dir(job.Output), true)
	if err != nil {
		return err
	}
	defer parent.Close()
	fd, err := syscall.Openat(int(parent.Fd()), filepath.Base(job.Output), syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return errors.New("NATIVE_SYNC_AUDIT_NEW_OUTPUT")
	}
	file := os.NewFile(uintptr(fd), job.Output)
	_, writeErr := file.Write(encoded)
	syncErr, closeErr := file.Sync(), file.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil || parent.Sync() != nil {
		return errors.New("NATIVE_SYNC_AUDIT_OUTPUT_DURABILITY")
	}
	return nil
}

func TestNativeSyncAuditJob(t *testing.T) {
	if *nativeSyncAuditInput == "" {
		t.Skip("separate stopped-run audit target requires an explicit private job")
	}
	if err := auditNativeRun(*nativeSyncAuditInput); err != nil {
		t.Fatal("NATIVE_SYNC_AUDIT_FAILED_PRIVATE_HISTORY_RETAINED")
	}
}

func TestNativeSyncAuditPrefixBoundary(t *testing.T) {
	frame := func(kind string) []byte {
		raw, _ := json.Marshal(record{Sequence: 1, Previous: strings.Repeat("0", 64), Kind: kind, Data: json.RawMessage("{}")})
		out := make([]byte, 4+len(raw)+32)
		binary.BigEndian.PutUint32(out, uint32(len(raw)))
		copy(out[4:], raw)
		return out
	}
	for _, kind := range []string{"BIND", "COMMIT", "REJECT"} {
		raw := frame(kind)
		if !auditPrefixBoundary(raw, int64(len(raw))) || auditPrefixBoundary(raw, int64(len(raw)-1)) {
			t.Fatal("NATIVE_SYNC_AUDIT_PREFIX_BOUNDARY_TEST")
		}
	}
	raw := frame("PREPARE")
	if auditPrefixBoundary(raw, int64(len(raw))) || auditPrefixBoundary(raw[:3], 3) {
		t.Fatal("NATIVE_SYNC_AUDIT_INCOMPLETE_PREFIX_TEST")
	}
}

func TestNativeSyncAuditOwnershipEncoding(t *testing.T) {
	good := "12345678-1234-1234-1234-123456789abc"
	if !auditProcessIdentity("123", good) {
		t.Fatal("VALID_OWNERSHIP_REFUSED")
	}
	for _, start := range []string{"", "0", "01", "-1", "18446744073709551616", "x"} {
		if auditProcessIdentity(start, good) {
			t.Fatal("MALFORMED_START_ACCEPTED")
		}
	}
	for _, boot := range []string{"", "x", strings.ReplaceAll(good, "-", ""), strings.ToUpper(good), good + "x"} {
		if auditProcessIdentity("123", boot) {
			t.Fatal("MALFORMED_BOOT_ACCEPTED")
		}
	}
}
func TestNativeSyncAuditRejectsFIFOAndSymlinkWithoutOpening(t *testing.T) {
	root, err := os.MkdirTemp(nativeSyncAuditLocal, "sync-audit-public-test-")
	if err != nil {
		t.Fatal("AUDIT_TEST_ROOT")
	}
	// Only public synthetic names/bytes; retain the bounded fixture for review.
	if os.Chmod(root, 0700) != nil {
		t.Fatal("AUDIT_TEST_MODE")
	}
	fifo := filepath.Join(root, "pipe")
	if syscall.Mkfifo(fifo, 0600) != nil {
		t.Fatal("AUDIT_TEST_FIFO")
	}
	if _, err = auditRead(fifo, true, 65536); err == nil {
		t.Fatal("FIFO_ACCEPTED")
	}
	file := filepath.Join(root, "regular")
	if os.WriteFile(file, []byte("public"), 0600) != nil {
		t.Fatal("AUDIT_TEST_FILE")
	}
	link := filepath.Join(root, "link")
	if os.Symlink(file, link) != nil {
		t.Fatal("AUDIT_TEST_LINK")
	}
	if _, err = auditRead(link, true, 65536); err == nil {
		t.Fatal("SYMLINK_ACCEPTED")
	}
	ancestor := filepath.Join(root, "ancestor")
	if os.Symlink(root, ancestor) != nil {
		t.Fatal("AUDIT_TEST_ANCESTOR")
	}
	if _, err = auditRead(filepath.Join(ancestor, "regular"), true, 65536); err == nil {
		t.Fatal("ANCESTOR_SYMLINK_ACCEPTED")
	}
	if raw, e := auditRead(file, true, 65536); e != nil || string(raw) != "public" {
		t.Fatal("AUDIT_TEST_REGULAR")
	}
	if _, e := auditRead(file, true, 5); e == nil {
		t.Fatal("AUDIT_TEST_DECLARED_SIZE_BOUND")
	}
}
