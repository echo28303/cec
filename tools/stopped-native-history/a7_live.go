package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"time"

	"github.com/cometbft/cometbft/types"
)

var (
	errA7Path       = errors.New("A7_EXPORT_PATH_REFUSED")
	errA7Writer     = errors.New("A7_EXPORT_WRITER_OWNERSHIP_REFUSED")
	errA7Custody    = errors.New("A7_EXPORT_PRIVATE_CUSTODY_REFUSED")
	errA7Selection  = errors.New("A7_EXPORT_SELECTION_REFUSED")
	errA7Projection = errors.New("A7_EXPORT_PROJECTION_REFUSED")
	errA7Tip        = errors.New("A7_EXPORT_NATIVE_TIP_REFUSED")
	errA7Join       = errors.New("A7_EXPORT_AUTHENTICATED_JOIN_REFUSED")
	errA7Sets       = errors.New("A7_EXPORT_VALIDATOR_HISTORY_REFUSED")
	errA7Changed    = errors.New("A7_EXPORT_SOURCE_CHANGED")
)

func a7StoppedDiagnostic(err error) string {
	for _, category := range []error{errA7Path, errA7Writer, errA7Custody, errA7Selection, errA7Projection, errA7Tip, errA7Join, errA7Sets, errA7Changed} {
		if errors.Is(err, category) {
			return category.Error() + "\n"
		}
	}
	return "A7_EXPORT_REFUSED\n"
}

func (o s12Options) a7() bool {
	return o.A7AuthorizationSHA256 != ""
}

func (o s12Options) retainedLive() bool {
	return o.a7() || o.a8()
}

type a7StoppedReport struct {
	s12Report
	AuthorizationSHA256 string `json:"authorization_sha256"`
	SourceCommit        string `json:"source_commit"`
}

type a7CaptureStamp struct {
	path  string
	stamp s12Stamp
}

type a7StoppedCustody struct {
	key, writer    *os.File
	authority      *operationalAuthorityRecord
	stamps         []a7CaptureStamp
	floor          a8StoppedFloor
	first          *a8FirstPrecommit
	firstPrecommit *a8PrecommitEvidence
}

func a7CaptureNamed(path string) (s12Stamp, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return s12Stamp{}, err
	}
	return s12FileStamp(info, "")
}

func (s *a7StoppedCustody) remember(path string) error {
	stamp, err := a7CaptureNamed(path)
	if err != nil {
		return err
	}
	s.stamps = append(s.stamps, a7CaptureStamp{path, stamp})
	return nil
}

func (s *a7StoppedCustody) check() error {
	for _, entry := range s.stamps {
		actual, err := a7CaptureNamed(entry.path)
		if err != nil || actual != entry.stamp {
			return errA7Changed
		}
	}
	return nil
}

func (s *a7StoppedCustody) close() error {
	var err error
	for _, file := range []*os.File{s.key, s.writer} {
		if file != nil {
			err = errors.Join(err, file.Close())
		}
	}
	return err
}

func a7LockStoppedWriter(path string) (*os.File, error) {
	f, err := openRegular(path, syscall.O_RDONLY, true, 0)
	if err != nil {
		return nil, errA7Writer
	}
	// RocksDB's exclusive POSIX writer lock conflicts with this read lock.
	if syscall.FcntlFlock(f.Fd(), syscall.F_SETLK, &syscall.Flock_t{Type: syscall.F_RDLCK}) != nil {
		return nil, errors.Join(errA7Writer, f.Close())
	}
	return f, nil
}

func (s *a7StoppedCustody) lock(o s12Options, deadline time.Time) (result s12Context, err error) {
	slot := filepath.Dir(o.Home)
	root := filepath.Dir(slot)
	namespace := filepath.Dir(root)
	namespaceName, writerSlot := "dpos-b10-p7-a7", slot
	if o.a8() {
		namespaceName = "dpos-b10-p7-a8"
	}
	switch filepath.Base(slot) {
	case "v0", "v1", "v2", "v3":
		if o.A8FirstSignatureHeight != 0 {
			return result, errA8FirstPrecommit
		}
	case "v4", "v4-successor":
		if !o.a8() {
			return result, errA7Path
		}
		// Both consensus roles share one enrolled financial writer.
		writerSlot = filepath.Join(root, "v4")
	default:
		return result, errA7Path
	}
	if filepath.Base(namespace) != namespaceName || filepath.Base(filepath.Dir(namespace)) != ".local" ||
		o.Home != filepath.Join(slot, "engine") || o.Guard != filepath.Join(slot, "guard") ||
		s12Overlap(o.Output, root) || privateDir(root) != nil || privateDir(slot) != nil {
		return result, errA7Path
	}
	writer := filepath.Join(writerSlot, "writer", "db")
	if privateDir(writer) != nil {
		return result, errA7Writer
	}
	s.writer, err = a7LockStoppedWriter(filepath.Join(writer, "LOCK"))
	if err != nil || s.remember(s.writer.Name()) != nil || sameNamedFile(s.writer) != nil {
		return result, errA7Writer
	}
	if err = s.remember(filepath.Join(root, "authorization.json")); err != nil {
		return result, errA7Selection
	}
	result, err = s12ContextInputs(o, deadline)
	for i, stamp := range result.stamps {
		stamp.Digest = ""
		s.stamps = append(s.stamps, a7CaptureStamp{s12ContextPaths(o)[i].path, stamp})
	}
	if err != nil {
		return result, errors.Join(errA7Selection, err)
	}
	keyPath, _, _ := nativePaths(o.Home)
	s.key, err = openRegular(keyPath, syscall.O_RDONLY, true, maxPrivateFile)
	if err != nil || syscall.Flock(int(s.key.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil ||
		s.remember(keyPath) != nil || sameNamedFile(s.key) != nil {
		return result, errA7Custody
	}
	journalPath := filepath.Join(o.Guard, "journal.bin")
	if err = s.remember(journalPath); err != nil {
		return result, errA7Custody
	}
	return result, s.check()
}

func (s *a7StoppedCustody) audit(c *s12CaptureStore, o s12Options, context *s12Context, deadline time.Time) (err error) {
	keyPath, statePath, nodePath := nativePaths(o.Home)
	journalPath := filepath.Join(o.Guard, "journal.bin")
	var first *a8FirstPrecommit
	if o.A8FirstSignatureHeight != 0 {
		first, err = loadA8FirstPrecommit(c, context.id.PublicKey, o.A8FirstSignatureHeight)
		if err != nil {
			return err
		}
	}
	journalFile, err := openRegular(journalPath, syscall.O_RDONLY, true, maxJournal)
	if err != nil {
		return errA7Custody
	}
	defer func() { err = errors.Join(err, journalFile.Close()) }()
	j := newJournal(journalFile, osDisk{})
	var state guard
	err = j.read(func(record record) error {
		if err := s12CheckTime(deadline); err != nil {
			return err
		}
		if err := state.acceptRecord(record); err != nil {
			return err
		}
		if first != nil && record.Kind == "COMMIT" {
			return first.observe(&state)
		}
		return nil
	})
	defer clear(state.expectedState)
	if err != nil || j.sequence < 4 || state.bound == nil || !state.bound.Operational ||
		state.id.Home != o.Home || state.id.GuardDirectory != o.Guard || state.id.CustodyRole != "" ||
		state.id.PublicKey != context.id.PublicKey || state.id.NodeID != context.id.NodeID ||
		state.pending != nil || state.terminalFence != nil || state.successor != nil || state.rotationIntent != nil ||
		state.genesisPopIntent == nil || state.genesisPopResult == nil ||
		state.bound.A7AuthorizationSHA256 != o.A7AuthorizationSHA256 ||
		state.bound.A8AuthorizationSHA256 != o.A8AuthorizationSHA256 ||
		state.bound.RunID != o.RunID || state.bound.CECConfigHash != o.Config ||
		state.bound.GenesisSHA256 != o.Genesis || state.bound.NativeConfigSHA256 != o.NativeConfig ||
		sha(context.genesis) != o.Genesis || sameNamedFile(journalFile) != nil {
		return errors.Join(errA7Custody, err)
	}
	schema := a7GenesisPopSchema
	if o.a8() {
		schema = a8GenesisPopSchema
		if state.bound.ValidatorIndex == -1 {
			schema = continuityLivePopSchema
		}
	}
	if state.genesisPopIntent.Schema != schema {
		return errA7Custody
	}
	if first != nil {
		if err := first.checkJournal(&state); err != nil {
			return err
		}
		s.first = first
	}
	device, inode, err := lockIdentity(c.owner)
	if err != nil || device != state.bound.LeaseDevice || inode != state.bound.LeaseInode {
		return errA7Custody
	}
	for _, path := range []string{keyPath, nodePath, statePath} {
		raw, stamp, err := s12ReadContextFile(path, maxPrivateFile, false, deadline)
		if err != nil || stamp.Mode&0777 != 0600 {
			clear(raw)
			return errors.Join(errA7Custody, err)
		}
		valid := false
		switch path {
		case keyPath:
			pub, err := keyPublic(raw, false)
			valid = err == nil && sha(raw) == state.id.KeySHA256 && hex.EncodeToString(pub) == state.id.PublicKey
		case nodePath:
			pub, err := keyPublic(raw, true)
			id := sha256.Sum256(pub)
			valid = err == nil && sha(raw) == state.id.NodeKeySHA256 && hex.EncodeToString(id[:20]) == state.id.NodeID
		case statePath:
			_, height, _, _, err := stateFields(raw)
			valid = err == nil && height <= o.Height+1 && bytes.Equal(raw, state.expectedState)
		}
		clear(raw)
		if !valid {
			return errA7Custody
		}
		stamp.Digest = ""
		s.stamps = append(s.stamps, a7CaptureStamp{path, stamp})
	}
	if state.authority == nil || state.authority.Floor.Height > o.Height {
		return errA7Custody
	}
	s.authority = state.authority
	context.id, context.bound = state.id, *state.bound
	context.possession, context.result = *state.genesisPopIntent, *state.genesisPopResult
	return s.check()
}

func (s *a7StoppedCustody) validate(c *s12CaptureStore, o s12Options, ctx s12Context) (*types.GenesisDoc, operationalProjection, []*types.ValidatorSet, error) {
	var p operationalProjection
	fail := func(err error) (*types.GenesisDoc, operationalProjection, []*types.ValidatorSet, error) {
		return nil, p, nil, err
	}
	var selection a7Authorization
	opts := launchOptions{Home: o.Home, GuardDirectory: o.Guard, RunID: o.RunID, CECConfigHash: o.Config,
		GenesisSHA256: o.Genesis, A7AuthorizationSHA256: o.A7AuthorizationSHA256, A7SourceCommit: o.A7SourceCommit,
		A8AuthorizationSHA256: o.A8AuthorizationSHA256, A8SourceCommit: o.A8SourceCommit}
	gen, b, err := validatedGenesisWithAuthorization(o.Home, ctx.id, opts, &selection,
		func(opts launchOptions, id identity, d *dposP3DescriptorData, b binding) (*a7Authorization, error) {
			return readA7AuthorizationPinned(opts, id, d, b, func(root, expected string) bool {
				return a7GuardImage(root, expected, false)
			})
		})
	if err != nil || !selection.Execution.validAtHeight(o.Height) || len(gen.Validators) != 4 ||
		gen.ConsensusParams.Block.MaxBytes > s12RecordLimit {
		return fail(errA7Selection)
	}
	b.LeaseDevice, b.LeaseInode = ctx.bound.LeaseDevice, ctx.bound.LeaseInode
	if b != ctx.bound {
		return fail(errA7Selection)
	}
	if _, err = dposP3SyncKeys(gen, b, ctx.id, &ctx.possession, &ctx.result); err != nil {
		return fail(errA7Selection)
	}
	cfg, err := loadConfiguration(o.Home)
	if err != nil || checkConfiguration(cfg, o.Home) != nil || checkOperationalConfig(cfg) != nil {
		return fail(errA7Selection)
	}
	d, err := readDposP3Descriptor(gen, o.Config)
	p, pe := readOperationalProjection(o.Home)
	descriptor, projection := a7DescriptorSchema, a7ProjectionSchema
	if o.a8() {
		descriptor, projection = a8DescriptorSchema, a8ProjectionSchema
	}
	if err != nil || pe != nil || d == nil || d.Schema != descriptor ||
		p.Schema != projection || p.ProfileHex != o.Profile ||
		p.matchContext(gen, d, b) != nil || p.Height != o.Height || p.Terminal ||
		p.NetworkHex != selection.Network || !d.matchA7GenesisRoster(p.Roster) {
		return fail(errA7Projection)
	}
	st, err := c.state.Load()
	if err != nil || st.LastBlockHeight != o.Height || st.ChainID != p.ChainID || st.InitialHeight != 1 ||
		!reflect.DeepEqual(st.ConsensusParams, *gen.ConsensusParams) || p.AppHashHex != hex.EncodeToString(st.AppHash) ||
		c.blocks.Height() != o.Height || c.blocks.Base() != 1 {
		return fail(errA7Tip)
	}
	tip, meta := c.blocks.LoadBlock(o.Height), c.blocks.LoadBlockMeta(o.Height)
	if tip == nil || meta == nil || st.LastValidators == nil || operationalVerifyCommit(tip, st.LastValidators, meta.BlockID, c.blocks.LoadSeenCommit(o.Height)) != nil {
		return fail(errA7Tip)
	}
	a := &operationalAuthority{home: o.Home, genesis: gen, descriptor: d, state: c.state, blocks: c.blocks, a7: &selection}
	view, err := a.verifyView(p, st)
	if err != nil || view.a7History == nil || !a.extends(s.authority.Floor, view.floor) {
		return fail(errA7Join)
	}
	if selection.Member != nil {
		identity := a8PossessionIdentity(&ctx.possession, &ctx.result)
		if _, err := selection.Member.checkedPossession(view, identity); err != nil ||
			s.authority.RequestIdentity != identity {
			return fail(errA7Join)
		}
		if s.first != nil && view.a7History.firstNative[ctx.id.PublicKey] != o.A8FirstSignatureHeight {
			return fail(errA8FirstPrecommit)
		}
	}
	sets := make([]*types.ValidatorSet, o.Height+3)
	for h := int64(1); h <= o.Height+2; h++ {
		sets[h], err = c.state.LoadValidators(h)
		if err != nil || captureOriginalSet(view.a7History.fold.keys, sets[h], h) != nil {
			return fail(errA7Sets)
		}
	}
	if !operationalEqualSet(sets[o.Height+1], st.Validators) || !operationalEqualSet(sets[o.Height+2], st.NextValidators) {
		return fail(errA7Sets)
	}
	if o.a8() {
		s.floor = a8StoppedFloor{Parent: view.floor, CurrentSetHash: hex.EncodeToString(sets[o.Height].Hash()),
			NextPlusOneSetHash: hex.EncodeToString(sets[o.Height+2].Hash())}
		if o.Height > 1 {
			s.floor.PreviousSetHash = hex.EncodeToString(sets[o.Height-1].Hash())
		}
		if s.first != nil {
			s.firstPrecommit, err = s.first.evidence(c, sets, selection.Member, ctx.id.PublicKey)
			if err != nil {
				return fail(err)
			}
		}
	}
	return gen, p, sets, nil
}
