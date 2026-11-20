// cec-dpos-export-native-history is a finite read-only producer of public DATA.
// Its only dispatch calls the stopped reader; linked guard services are unreachable.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"time"

	coretypes "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/types"
)

const s12Usage = "cec-dpos-export-native-history --home ABS_HOME --guard-dir ABS_GUARD --output ABS_NEW_DIRECTORY --height F --run-id HEX16 --genesis-sha256 HEX32 --config-hash HEX32 --profile-hash HEX32 --native-config-sha256 HEX32 --provision-receipt ABS_RECEIPT --provision-receipt-sha256 HEX32 [--effective-rotation-id NONZERO_HEX32]\n"
const a7ExportUsage = "cec-dpos-export-native-history --a7-live-local [S12 pins with A7 profile] --a7-authorization-sha256 HEX32 --a7-source-commit HEX40\n"
const a8ExportUsage = "cec-dpos-export-native-history --a8-live-membership [S12 pins with A8 profile] --a8-authorization-sha256 HEX32 --a8-source-commit HEX40 [--a8-first-signature-height E]\n"
const s12Scope = "native closure only; tip header does not authenticate its post-state"

type s12Options struct {
	EffectiveRotationID                                        string
	A7AuthorizationSHA256, A7SourceCommit                      string
	A8AuthorizationSHA256, A8SourceCommit                      string
	A8FirstSignatureHeight                                     int64
	Home, Guard, Output, Receipt                               string
	Height                                                     int64
	RunID, Genesis, Config, Profile, NativeConfig, ReceiptHash string
}

func s12Parse(args []string) (s12Options, error) {
	var o s12Options
	a7 := len(args) > 0 && args[0] == "--a7-live-local"
	a8 := len(args) > 0 && args[0] == "--a8-live-membership"
	if a7 || a8 {
		args = args[1:]
	}
	fields := map[string]*string{"--home": &o.Home, "--guard-dir": &o.Guard, "--output": &o.Output, "--provision-receipt": &o.Receipt, "--run-id": &o.RunID, "--genesis-sha256": &o.Genesis, "--config-hash": &o.Config, "--profile-hash": &o.Profile, "--native-config-sha256": &o.NativeConfig, "--provision-receipt-sha256": &o.ReceiptHash}
	var height, firstSignature string
	fields["--height"] = &height
	if a8 {
		if len(args) != 26 && len(args) != 28 {
			return o, errors.New("A8_EXPORT_OPTIONS")
		}
		fields["--a8-authorization-sha256"] = &o.A8AuthorizationSHA256
		fields["--a8-source-commit"] = &o.A8SourceCommit
		if len(args) == 28 {
			fields["--a8-first-signature-height"] = &firstSignature
		}
	} else if a7 {
		if len(args) != 26 {
			return o, errors.New("A7_EXPORT_OPTIONS")
		}
		fields["--a7-authorization-sha256"] = &o.A7AuthorizationSHA256
		fields["--a7-source-commit"] = &o.A7SourceCommit
	} else {
		if len(args) != 22 && len(args) != 24 {
			return o, errors.New("S12_OPTIONS")
		}
		if len(args) == 24 {
			fields["--effective-rotation-id"] = &o.EffectiveRotationID
		}
	}
	seen := map[string]bool{}
	for i := 0; i < len(args); i += 2 {
		target, ok := fields[args[i]]
		if !ok || seen[args[i]] || args[i+1] == "" {
			return o, errors.New("S12_OPTIONS")
		}
		seen[args[i]] = true
		*target = args[i+1]
	}
	if len(seen) != len(fields) {
		return o, errors.New("S12_OPTIONS")
	}
	if len(args) == 24 && (!lowerHex(o.EffectiveRotationID, 32) || o.EffectiveRotationID == strings.Repeat("0", 64)) {
		return o, errors.New("S13_ROTATION_PIN")
	}
	h, e := strconv.ParseInt(height, 10, 64)
	if e != nil || h < 1 || h > s12MaxHeight || strconv.FormatInt(h, 10) != height {
		return o, errors.New("S12_HEIGHT")
	}
	o.Height = h
	profile := operationalProfile
	if a8 {
		profile = a8Profile
		if !nonzeroRotationID(o.A8AuthorizationSHA256) || !lowerHex(o.A8SourceCommit, 20) {
			return o, errors.New("A8_EXPORT_PINS")
		}
		if firstSignature != "" {
			e, err := strconv.ParseInt(firstSignature, 10, 64)
			if err != nil || e < 2 || e >= o.Height || strconv.FormatInt(e, 10) != firstSignature {
				return o, errors.New("A8_EXPORT_SIGNATURE_HEIGHT")
			}
			o.A8FirstSignatureHeight = e
		}
	} else if a7 {
		profile = a7Profile
		if !nonzeroRotationID(o.A7AuthorizationSHA256) || !lowerHex(o.A7SourceCommit, 20) {
			return o, errors.New("A7_EXPORT_PINS")
		}
	}
	if !lowerHex(o.RunID, 16) || !lowerHex(o.Genesis, 32) || !lowerHex(o.Config, 32) || o.Profile != profile || !lowerHex(o.NativeConfig, 32) || !lowerHex(o.ReceiptHash, 32) {
		return o, errors.New("S12_PINS")
	}
	for _, p := range []string{o.Home, o.Guard, o.Output, o.Receipt} {
		if _, e := absolute(p); e != nil || p == "/" {
			return o, errors.New("S12_PATH")
		}
	}
	return o, nil
}

func s12Overlap(a, b string) bool { return a == b || stringsWithin(a, b) || stringsWithin(b, a) }
func s12Paths(o s12Options) error {
	for _, p := range []string{o.Home, filepath.Join(o.Home, "config"), filepath.Join(o.Home, "data"), o.Guard, filepath.Dir(o.Output)} {
		if privateDir(p) != nil {
			return errors.New("S12_PRIVATE_DIRECTORY")
		}
	}
	if s12Overlap(o.Home, o.Guard) || s12Overlap(o.Output, o.Home) || s12Overlap(o.Output, o.Guard) || s12Overlap(o.Output, o.Receipt) {
		return errors.New("S12_PATH_SEPARATION")
	}
	resolved, e := filepath.EvalSymlinks(o.Receipt)
	if e != nil || resolved != o.Receipt {
		return errors.New("S12_RECEIPT_PATH")
	}
	if _, e = os.Lstat(o.Output); !os.IsNotExist(e) {
		return errors.New("S12_FRESH_OUTPUT")
	}
	return nil
}

// A stamp includes named path identity and metadata, not just content. Prefix
// stamps hash only the four immutable records; later private records are unread.
type s12Stamp struct {
	Device, Inode, Links uint64
	UID, Mode            uint32
	Size, MTime, CTime   int64
	Digest               string
}

func s12FileStamp(info os.FileInfo, digest string) (s12Stamp, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		return s12Stamp{}, errors.New("S12_CONTEXT_METADATA")
	}
	return s12Stamp{uint64(st.Dev), st.Ino, uint64(st.Nlink), st.Uid, uint32(info.Mode()), info.Size(), info.ModTime().UnixNano(), st.Ctim.Sec*1e9 + st.Ctim.Nsec, digest}, nil
}
func s12CheckTime(deadline time.Time) error {
	if !time.Now().Before(deadline) {
		return s12ErrTimeout
	}
	return nil
}

// Reuses the maintained bounded public-receipt reader's historical mode rule.
// Public receipts may predate the private umask; their independent hash pins
// bytes, while inode/owner/mode/ctime checks detect replacement during this read.
func s12ReadContextFile(path string, limit int64, receipt bool, deadline time.Time) (raw []byte, stamp s12Stamp, err error) {
	if err = s12CheckTime(deadline); err != nil {
		return
	}
	if resolved, e := filepath.EvalSymlinks(path); e != nil || resolved != path {
		err = errors.New("S12_CONTEXT_PATH")
		return
	}
	var f *os.File
	if receipt {
		var fd int
		fd, err = syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err == nil {
			f = os.NewFile(uintptr(fd), path)
		}
	} else {
		f, err = openRegular(path, syscall.O_RDONLY, false, limit)
	}
	if err != nil {
		return nil, stamp, errors.New("S12_CONTEXT_OPEN")
	}
	before, e := f.Stat()
	if e != nil {
		return nil, stamp, errors.Join(e, f.Close())
	}
	first, e := s12FileStamp(before, "")
	if e != nil || before.Size() < 0 || before.Size() > limit {
		return nil, stamp, errors.Join(errors.New("S12_CONTEXT_BOUND"), f.Close())
	}
	raw, e = io.ReadAll(io.LimitReader(f, limit+1))
	after, se := f.Stat()
	ce := f.Close()
	named, ne := os.Lstat(path)
	if e != nil || se != nil || ce != nil || ne != nil || int64(len(raw)) != before.Size() || int64(len(raw)) > limit {
		return nil, stamp, errors.New("S12_CONTEXT_READ")
	}
	second, e := s12FileStamp(after, "")
	third, te := s12FileStamp(named, "")
	if e != nil || te != nil || first != second || second != third || named.Mode()&os.ModeSymlink != 0 {
		return nil, stamp, errors.New("S12_CONTEXT_CHANGED")
	}
	second.Digest = sha(raw)
	return raw, second, s12CheckTime(deadline)
}

func s12Prefix(home, guardDir string, deadline time.Time, possession *genesisPopRequest, result *genesisPopResult) (identity, binding, s12Stamp, error) {
	var empty identity
	var eb binding
	var es s12Stamp
	if e := s12CheckTime(deadline); e != nil {
		return empty, eb, es, e
	}
	f, e := openRegular(filepath.Join(guardDir, "journal.bin"), syscall.O_RDONLY, true, maxJournal)
	if e != nil {
		return empty, eb, es, errors.New("S12_ORIGINAL_PREFIX_OPEN")
	}
	before, e := f.Stat()
	if e != nil {
		return empty, eb, es, errors.Join(e, f.Close())
	}
	first, e := s12FileStamp(before, "")
	if e != nil {
		return empty, eb, es, errors.Join(e, f.Close())
	}
	var scratch guard
	j := newJournal(f, osDisk{})
	kinds := []string{"CREATE", "GENESIS_POP_INTENT", "GENESIS_POP_RESULT", "BIND"}
	count := 0
	e = j.read(func(r record) error {
		if e := s12CheckTime(deadline); e != nil {
			return e
		}
		if count >= len(kinds) || r.Kind != kinds[count] {
			return errors.New("S12_ORIGINAL_PREFIX_ORDER")
		}
		count++
		if e := scratch.acceptRecord(r); e != nil {
			return e
		}
		if count == 4 {
			return errRotationOriginalBound
		}
		return nil
	})
	length, le := f.Seek(0, io.SeekCurrent)
	if e != errRotationOriginalBound || le != nil || count != 4 || length < 1 || length > 4*(maxPrivateFile+36) || scratch.bound == nil || scratch.genesisPopIntent == nil || scratch.genesisPopResult == nil || scratch.id.Home != home || scratch.id.GuardDirectory != guardDir || scratch.id.CustodyRole != "" || !scratch.bound.Operational {
		return empty, eb, es, errors.Join(e, errors.New("S12_ORIGINAL_PREFIX"), f.Close())
	}
	// ReadAt is bounded to the immutable prefix, never the private signing tail.
	prefix := make([]byte, length)
	n, re := f.ReadAt(prefix, 0)
	after, se := f.Stat()
	ce := f.Close()
	named, ne := os.Lstat(filepath.Join(guardDir, "journal.bin"))
	if re != nil || int64(n) != length || se != nil || ce != nil || ne != nil {
		return empty, eb, es, errors.New("S12_ORIGINAL_PREFIX_READ")
	}
	second, se := s12FileStamp(after, "")
	third, te := s12FileStamp(named, "")
	if se != nil || te != nil || first != second || second != third {
		return empty, eb, es, errors.New("S12_ORIGINAL_PREFIX_CHANGED")
	}
	second.Digest = sha(prefix)
	if e = s12CheckTime(deadline); e != nil {
		return empty, eb, es, e
	}
	*possession = *scratch.genesisPopIntent
	*result = *scratch.genesisPopResult
	return scratch.id, *scratch.bound, second, nil
}

type s12Context struct {
	id         identity
	bound      binding
	possession genesisPopRequest
	result     genesisPopResult
	genesis    []byte
	stamps     []s12Stamp
}

type s12ContextPath struct {
	path    string
	limit   int64
	receipt bool
}

func s12ContextPaths(o s12Options) []s12ContextPath {
	return []s12ContextPath{
		{filepath.Join(o.Home, "config", "genesis.json"), 64 * 1024 * 1024, false},
		{filepath.Join(o.Home, "config", "config.toml"), 1024 * 1024, false},
		{filepath.Join(o.Home, "config", "cec-native-authority.json"), 32 * 1024, false},
		{o.Receipt, 64 * 1024, true},
	}
}

func s12ContextInputs(o s12Options, deadline time.Time) (s12Context, error) {
	var c s12Context
	for i, p := range s12ContextPaths(o) {
		if i == 2 && o.retainedLive() {
			stamp, err := a7CaptureNamed(p.path)
			if err != nil {
				return c, err
			}
			c.stamps = append(c.stamps, stamp)
			continue
		}
		raw, stamp, e := s12ReadContextFile(p.path, p.limit, p.receipt, deadline)
		if e != nil {
			return c, e
		}
		c.stamps = append(c.stamps, stamp)
		switch i {
		case 0:
			c.genesis = raw
		case 1:
			if sha(raw) != o.NativeConfig {
				return c, errors.New("S12_NATIVE_CONFIG_PIN")
			}
		case 2:
			if o.EffectiveRotationID != "" {
				if e := s13OperationShape(raw); e != nil {
					return c, e
				}
			}
		case 3:
			var receipt struct {
				Schema    string `json:"schema"`
				PublicKey string `json:"public_key_hex"`
				NodeID    string `json:"node_id"`
			}
			if sha(raw) != o.ReceiptHash || strictJSON(raw, &receipt) != nil || receipt.Schema != "cec-native-guard-provision-v0" || !lowerHex(receipt.PublicKey, 32) || !lowerHex(receipt.NodeID, 20) {
				return c, errors.New("S12_RECEIPT_PIN")
			}
			c.id.PublicKey = receipt.PublicKey
			c.id.NodeID = receipt.NodeID
		}
	}
	return c, nil
}

func s12Snapshot(o s12Options, deadline time.Time) (s12Context, error) {
	c, err := s12ContextInputs(o, deadline)
	if err != nil {
		return c, err
	}
	id, b, stamp, e := s12Prefix(o.Home, o.Guard, deadline, &c.possession, &c.result)
	if e != nil {
		return c, e
	}
	if id.PublicKey != c.id.PublicKey || id.NodeID != c.id.NodeID || b.RunID != o.RunID || b.CECConfigHash != o.Config || b.GenesisSHA256 != o.Genesis || b.NativeConfigSHA256 != o.NativeConfig || sha(c.genesis) != o.Genesis {
		return c, errors.New("S12_ORIGINAL_CONTEXT_PINS")
	}
	c.id = id
	c.bound = b
	c.stamps = append(c.stamps, stamp)
	return c, nil
}

func s12Validate(c *s12CaptureStore, o s12Options, ctx s12Context) (*types.GenesisDoc, operationalProjection, error) {
	var p operationalProjection
	device, inode, e := lockIdentity(c.owner)
	if e != nil || device != ctx.bound.LeaseDevice || inode != ctx.bound.LeaseInode {
		return nil, p, errors.New("S12_ORIGINAL_LEASE")
	}
	gen, b, e := validatedGenesis(o.Home, ctx.id, launchOptions{Home: o.Home, RunID: o.RunID, CECConfigHash: o.Config, GenesisSHA256: o.Genesis})
	if e != nil || b.ChainID != ctx.bound.ChainID || b.ValidatorIndex != ctx.bound.ValidatorIndex || b.NativeConfigSHA256 != o.NativeConfig || !b.Operational || len(gen.Validators) != 4 || gen.ConsensusParams.Block.MaxBytes != 2*1024*1024 {
		return nil, p, errors.New("S12_GENESIS_CONFIG")
	}
	if _, e = dposP3SyncKeys(gen, ctx.bound, ctx.id, &ctx.possession, &ctx.result); e != nil {
		return nil, p, errors.New("S12_ORIGINAL_POSSESSION_CONTEXT")
	}
	cfg, e := loadConfiguration(o.Home)
	if e != nil || checkConfiguration(cfg, o.Home) != nil || checkOperationalConfig(cfg) != nil {
		return nil, p, errors.New("S12_CONFIGURATION")
	}
	d, e := readDposP3Descriptor(gen, o.Config)
	p, pe := readOperationalProjection(o.Home)
	if e != nil || pe != nil || p.matchContext(gen, d, ctx.bound) != nil || p.Height != o.Height || p.Terminal {
		return nil, p, errors.New("S12_PROJECTION")
	}
	// The original lane keeps its unconditional rotation refusal. Only the
	// explicit independently pinned lane can select checked successor authority.
	var keys operationalKeys
	if o.EffectiveRotationID == "" {
		if p.Rotation != nil {
			return nil, p, errors.New("S12_PROJECTION")
		}
	} else {
		keys, e = s13Rotation(p, o, ctx.id.PublicKey)
		if e != nil {
			return nil, p, e
		}
	}
	st, e := c.state.Load()
	if e != nil || st.LastBlockHeight != o.Height || st.ChainID != p.ChainID || st.InitialHeight != 1 || !reflect.DeepEqual(st.ConsensusParams, *gen.ConsensusParams) || p.AppHashHex != hex.EncodeToString(st.AppHash) || c.blocks.Height() != o.Height || c.blocks.Base() != 1 {
		return nil, p, errors.New("S12_SAME_TIP")
	}
	if o.EffectiveRotationID == "" {
		e = s12OriginalSets(c, &p, o.Height)
	} else {
		e = s13EffectiveSets(c, keys, o.Height)
	}
	if e != nil {
		return nil, p, e
	}
	if e = s12ScheduledSets(c, st); e != nil {
		return nil, p, e
	}
	// verifyView deliberately allows a canonical fallback. The exporter requires
	// a genuine seen certificate independently before using that maintained join.
	tip, meta := c.blocks.LoadBlock(o.Height), c.blocks.LoadBlockMeta(o.Height)
	if tip == nil || meta == nil || operationalVerifyCommit(tip, st.LastValidators, meta.BlockID, c.blocks.LoadSeenCommit(o.Height)) != nil {
		return nil, p, errors.New("S12_GENUINE_SEEN_TIP")
	}
	a := &operationalAuthority{home: o.Home, genesis: gen, descriptor: d, state: c.state, blocks: c.blocks}
	if _, e = a.verifyView(p, st); e != nil {
		return nil, p, errors.New("S12_OPERATIONAL_JOIN")
	}
	return gen, p, nil
}

// Go's uint32 decoder maps absent/null to zero. Preserve legitimate index zero
// but require an actual integer in the new lane's existing public receipt.
func s13OperationShape(raw []byte) error {
	var shape struct {
		Rotation *struct {
			Operation *uint32 `json:"accepted_operation"`
		} `json:"rotation"`
	}
	if json.Unmarshal(raw, &shape) != nil || shape.Rotation == nil || shape.Rotation.Operation == nil {
		return errors.New("S13_ROTATION_OPERATION")
	}
	return nil
}

// Select authority only through the maintained CECROT01 verifier. Bound the
// projection before keys() so its M+2 arithmetic is inside the export domain.
func s13Rotation(p operationalProjection, o s12Options, original string) (operationalKeys, error) {
	var empty operationalKeys
	r := p.Rotation
	if p.Terminal || p.Height != o.Height || p.Height < 1 || p.Height > s12MaxHeight ||
		!lowerHex(o.EffectiveRotationID, 32) || o.EffectiveRotationID == strings.Repeat("0", 64) || r == nil || r.IDHex != o.EffectiveRotationID ||
		r.EmittedHeight == nil || r.EffectiveHeight == nil {
		return empty, errors.New("S13_EFFECTIVE_ROTATION")
	}
	keys, e := p.keys()
	if e != nil {
		return empty, e
	}
	if keys.old != original || keys.effective < 1 || keys.effective > p.Height ||
		*r.EffectiveHeight != keys.effective {
		return empty, errors.New("S13_ORIGINAL_SLOT_ROTATION")
	}
	// keys() checked the pool/old-key pair and both signatures. Require that
	// pair to be this selected original slot, not a rotation of another slot.
	raw, _ := hex.DecodeString(r.RequestHex)
	pool := hex.EncodeToString(raw[168:200])
	for _, m := range p.Roster {
		if m.ConsensusHex == original && m.PoolHex == pool {
			return keys, nil
		}
	}
	return empty, errors.New("S13_ORIGINAL_SLOT_POOL")
}

type s12Report struct {
	Schema       string `json:"schema"`
	Status       string `json:"status"`
	Scope        string `json:"scope"`
	RunID        string `json:"run_id"`
	Profile      string `json:"profile_hash"`
	Config       string `json:"config_hash"`
	Genesis      string `json:"genesis_sha256"`
	NativeConfig string `json:"native_config_sha256"`
	ReceiptHash  string `json:"provision_receipt_sha256"`
	ChainID      string `json:"chain_id"`
	PublicKey    string `json:"public_key_hex"`
	NodeID       string `json:"node_id"`
	Height       int64  `json:"height"`
	TipBlockHash string `json:"tip_block_hash_hex"`
	TipCanonical bool   `json:"tip_commit_canonical"`
	Files        int    `json:"closure_files"`
	Bytes        int64  `json:"closure_bytes"`
	Digest       string `json:"closure_sha256"`
	Unchanged    bool   `json:"source_unchanged"`
	Exporter     string `json:"exporter_sha256"`
}

// Embedding preserves the original twenty ordered fields and their types.
// This separate closed value never adds fields to the v1 lane.
type s13Report struct {
	s12Report
	Mode              string `json:"mode"`
	RotationID        string `json:"rotation_id_hex"`
	RotationPool      string `json:"rotation_pool_hex"`
	Successor         string `json:"successor_consensus_key_hex"`
	AcceptedHeight    int64  `json:"rotation_accepted_height"`
	AcceptedOperation uint32 `json:"rotation_accepted_operation"`
	EmittedHeight     int64  `json:"rotation_emitted_height"`
	EffectiveHeight   int64  `json:"rotation_effective_height"`
}

func s12Image() (string, error) {
	f, e := os.Open("/proc/self/exe")
	if e != nil {
		return "", errors.New("S12_IMAGE")
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, 256*1024*1024+1))
	ce := f.Close()
	if e != nil || ce != nil || n > 256*1024*1024 {
		return "", errors.New("S12_IMAGE_BOUND")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func s12Finish(directory string, r any, out io.Writer, deadline time.Time) error {
	if e := s12CheckTime(deadline); e != nil {
		return e
	}
	raw, e := json.Marshal(r)
	raw = append(raw, '\n')
	if e != nil || len(raw) > 64*1024 {
		return errors.New("S12_REPORT_BOUND")
	}
	// The report has a distinct cap and is excluded from the closure manifest.
	f, e := createPrivate(filepath.Join(directory, "export.json"))
	if e != nil {
		return errors.New("S12_REPORT_CREATE")
	}
	info, statErr := f.Stat()
	if statErr != nil || info.Mode().Perm() != 0600 {
		return errors.Join(errors.New("S12_REPORT_MODE"), f.Close())
	}
	n, we := f.Write(raw)
	se := f.Sync()
	ce := f.Close()
	if we != nil || n != len(raw) || se != nil || ce != nil {
		return errors.New("S12_REPORT_WRITE")
	}
	if e = syncDirectory(directory, osDisk{}, "s12_export_complete"); e != nil {
		return errors.New("S12_REPORT_DIRECTORY")
	}
	if e = s12CheckTime(deadline); e != nil {
		return e
	}
	n, e = out.Write(raw)
	if e != nil || n != len(raw) {
		return errors.New("S12_STDOUT")
	}
	if f, ok := out.(interface{ Flush() error }); ok {
		if e = f.Flush(); e != nil {
			return errors.New("S12_STDOUT_FLUSH")
		}
	}
	return s12CheckTime(deadline)
}

func s12Export(o s12Options, out io.Writer, start time.Time) (err error) {
	work, final := start.Add(105*time.Second), start.Add(120*time.Second)
	if err = s12Paths(o); err != nil {
		return
	}
	if err = s12CheckTime(work); err != nil {
		return
	}
	image, e := s12Image()
	if e != nil {
		return e
	}
	var ctx s12Context
	var custody a7StoppedCustody
	defer func() { err = errors.Join(err, custody.close()) }()
	var sets []*types.ValidatorSet
	c, e := s12CaptureOpen(o.Home, o.Guard, o.Height, work, final, func(c *s12CaptureStore) (func() error, error) {
		var e error
		if o.retainedLive() {
			ctx, e = custody.lock(o, work)
			if e == nil && o.a7() {
				e = custody.audit(c, o, &ctx, work)
			}
			return custody.check, e
		}
		ctx, e = s12Snapshot(o, work)
		// Each check uses fresh bounded reads, even when the initial snapshot failed.
		baseline := ctx
		return func() error {
			after, e := s12Snapshot(o, final)
			if e != nil {
				return e
			}
			if !reflect.DeepEqual(baseline, after) {
				return errors.New("S12_CONTEXT_CHANGED")
			}
			return nil
		}, e
	})
	if e != nil {
		return e
	}
	closed := false
	defer func() {
		if recover() != nil {
			err = errors.New("S12_NATIVE_DECODE")
		}
		if err != nil {
			err = errors.Join(err, s12CheckTime(work))
		}
		if !closed {
			err = errors.Join(err, c.Close(nil))
		}
	}()
	var gen *types.GenesisDoc
	var p operationalProjection
	if o.retainedLive() {
		if o.a8() {
			e = custody.audit(c, o, &ctx, work)
		}
		if e == nil {
			gen, p, sets, e = custody.validate(c, o, ctx)
		}
	} else {
		gen, p, e = s12Validate(c, o, ctx)
	}
	if e != nil {
		return e
	}
	if e = s12CheckTime(work); e != nil {
		return e
	}
	if os.Mkdir(o.Output, 0700) != nil {
		return errors.New("S12_OUTPUT_CREATE")
	}
	if privateDir(o.Output) != nil {
		return errors.New("S12_OUTPUT_MODE")
	}
	var total int64
	files := make([]nsrCapturedFile, 0, 3*o.Height+2)
	emit := func(name string, raw []byte) error {
		if e := s12CheckTime(work); e != nil {
			return e
		}
		f, e := s12Write(o.Output, name, raw, &total)
		if e != nil {
			return e
		}
		files = append(files, f)
		return s12CheckTime(work)
	}
	if e = emit("genesis.json", ctx.genesis); e != nil {
		return e
	}
	for h := int64(1); h <= o.Height; h++ {
		if e = s12CheckTime(work); e != nil {
			return e
		}
		var block, commit []byte
		if o.retainedLive() {
			block, commit, e = captureVerifiedPairWithSets(c, gen, h, c.height, sets)
		} else {
			block, commit, e = s12CapturePair(c, gen, h)
		}
		if e != nil {
			return e
		}
		if e = emit(fmt.Sprintf("block-%d.json", h), block); e != nil {
			return e
		}
		if e = emit(fmt.Sprintf("commit-%d.json", h), commit); e != nil {
			return e
		}
	}
	lastSet := o.Height + 1
	if o.a8() {
		lastSet++
	}
	for h := int64(1); h <= lastSet; h++ {
		var vals *types.ValidatorSet
		if o.retainedLive() {
			vals = sets[h]
		} else {
			vals, e = c.state.LoadValidators(h)
		}
		if e != nil || vals == nil {
			return errors.New("S12_VALIDATORS_EXPORT")
		}
		raw, e := s12RPC(coretypes.ResultValidators{BlockHeight: h, Validators: vals.Validators, Count: len(vals.Validators), Total: len(vals.Validators)}, 64*1024)
		if e != nil {
			return e
		}
		if e = emit(fmt.Sprintf("validators-%d.json", h), raw); e != nil {
			return e
		}
	}
	digest, e := s12Manifest(files)
	if e != nil {
		return e
	}
	if len(files) != int(2*o.Height+lastSet+1) {
		return errors.New("S12_CLOSURE_COUNT")
	}
	// Close all DBs and perform all source checks before the report gate. Close
	// retains ownership through checks and then returns it, including on refusal.
	closed = true
	if e = c.Close(nil); e != nil {
		return e
	}
	report := s12Report{"cec-dpos-stopped-native-history-export-v1", "DATA", s12Scope, o.RunID, o.Profile, o.Config, o.Genesis, o.NativeConfig, o.ReceiptHash, gen.ChainID, ctx.id.PublicKey, ctx.id.NodeID, o.Height, p.BlockHashHex, false, len(files), total, digest, true, image}
	if o.a8() {
		report.Schema = "cec-dpos-b10-a8-stopped-native-history-export-v1"
		return s12Finish(o.Output, a8StoppedReport{
			s12Report: report, AuthorizationSHA256: o.A8AuthorizationSHA256,
			SourceCommit: o.A8SourceCommit, Floor: custody.floor,
			PublicDatabases: a8PublicDatabases(c), FirstPrecommit: custody.firstPrecommit,
		}, out, final)
	}
	if o.a7() {
		report.Schema = "cec-dpos-b10-a7-stopped-native-history-export-v1"
		return s12Finish(o.Output, a7StoppedReport{report, o.A7AuthorizationSHA256, o.A7SourceCommit}, out, final)
	}
	if o.EffectiveRotationID != "" {
		r := p.Rotation // validated above, under the same unchanged-source lease
		raw, _ := hex.DecodeString(r.RequestHex)
		report.Schema = "cec-dpos-stopped-native-history-export-v2"
		return s12Finish(o.Output, s13Report{report, "effective-single-rotation", r.IDHex,
			hex.EncodeToString(raw[168:200]), hex.EncodeToString(raw[232:264]),
			r.AcceptedHeight, r.AcceptedOperation, *r.EmittedHeight, *r.EffectiveHeight}, out, final)
	}
	return s12Finish(o.Output, report, out, final)
}

func s12Run(args []string, out, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "--s09-initial-handshake" {
		return s09HandshakeRun(args, out, stderr)
	}
	start := time.Now()
	if len(args) == 1 && args[0] == "--help" {
		n, e := io.WriteString(out, s12Usage)
		if e == nil && n == len(s12Usage) {
			return 0
		}
		return 2
	}
	if len(args) == 2 && args[1] == "--help" && (args[0] == "--a7-live-local" || args[0] == "--a8-live-membership") {
		usage := a7ExportUsage
		if args[0] == "--a8-live-membership" {
			usage = a8ExportUsage
		}
		n, err := io.WriteString(out, usage)
		if err == nil && n == len(usage) {
			return 0
		}
		return 2
	}
	o, e := s12Parse(args)
	if e == nil {
		e = s12Export(o, out, start)
	}
	if e != nil {
		// Do not echo source paths, decoder details, private records or CLI values.
		code := 2
		message := "S12_EXPORT_REFUSED\n"
		if len(args) > 0 && args[0] == "--a7-live-local" {
			message = a7StoppedDiagnostic(e)
		} else if len(args) > 0 && args[0] == "--a8-live-membership" {
			message = a8StoppedDiagnostic(e)
		}
		if errors.Is(e, s12ErrTimeout) {
			code = 124
			message = "S12_EXPORT_TIMEOUT\n"
		}
		_, _ = io.WriteString(stderr, message)
		return code
	}
	return 0
}
func main() { os.Exit(s12Run(os.Args[1:], os.Stdout, os.Stderr)) }
