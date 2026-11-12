package main

// Disposable DATA only. These tests never create a private key, signature,
// proof, signer, native service or retained source selector.
import (
	"bytes"
	"errors"
	"fmt"
	dbm "github.com/cometbft/cometbft-db"
	cmtstate "github.com/cometbft/cometbft/proto/tendermint/state"
	sm "github.com/cometbft/cometbft/state"
	"github.com/cometbft/cometbft/store"
	"github.com/cometbft/cometbft/types"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func s12DataStore(t *testing.T) (string, string) {
	t.Helper()
	base := t.TempDir()
	if e := os.Chmod(base, 0700); e != nil {
		t.Fatal(e)
	}
	home, guard := filepath.Join(base, "engine"), filepath.Join(base, "guard")
	for _, p := range []string{home, filepath.Join(home, "data"), guard} {
		if e := os.Mkdir(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	if e := os.WriteFile(filepath.Join(guard, "owner.lock"), nil, 0600); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"state", "blockstore"} {
		db, e := dbm.NewGoLevelDB(name, filepath.Join(home, "data"))
		if e != nil {
			t.Fatal(e)
		}
		if e = db.Close(); e != nil {
			t.Fatal(e)
		}
		dir := filepath.Join(home, "data", name+".db")
		if e = os.Chmod(dir, 0700); e != nil {
			t.Fatal(e)
		}
		entries, e := os.ReadDir(dir)
		if e != nil {
			t.Fatal(e)
		}
		for _, entry := range entries {
			if e = os.Chmod(filepath.Join(dir, entry.Name()), 0600); e != nil {
				t.Fatal(e)
			}
		}
	}
	return home, guard
}
func s12DataOpen(home, guard string, snapshot func(*s12CaptureStore) (func() error, error)) (*s12CaptureStore, error) {
	return s12CaptureOpen(home, guard, 4, time.Now().Add(5*time.Second), time.Now().Add(10*time.Second), snapshot)
}
func s12DataLeaseHeld(t *testing.T, guard string) {
	t.Helper()
	f, e := os.Open(filepath.Join(guard, "owner.lock"))
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e == nil {
		t.Error("owner lease released before source checks")
	}
}
func s12DataLeaseReleased(t *testing.T, guard string) {
	t.Helper()
	f, e := os.Open(filepath.Join(guard, "owner.lock"))
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		t.Fatal("owner lease leaked", e)
	}
}
func TestS12CorePartialOpenAndUnchangedDATA(t *testing.T) {
	for _, scenario := range []string{"success", "second-open-failure", "snapshot-refusal", "missing-lock", "source-mutation", "owner-replaced", "expired-close"} {
		t.Run(scenario, func(t *testing.T) {
			home, guard := s12DataStore(t)
			checked := 0
			openedHandles := -1
			if scenario == "second-open-failure" {
				if e := os.WriteFile(filepath.Join(home, "data", "blockstore.db", "CURRENT"), []byte("not-a-manifest\n"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			if scenario == "missing-lock" {
				if e := os.Remove(filepath.Join(home, "data", "blockstore.db", "LOCK")); e != nil {
					t.Fatal(e)
				}
			}
			c, e := s12DataOpen(home, guard, func(c *s12CaptureStore) (func() error, error) {
				check := func() error {
					checked++
					openedHandles = len(c.dbs)
					if scenario != "owner-replaced" {
						s12DataLeaseHeld(t, guard)
					}
					return nil
				}
				if scenario == "snapshot-refusal" {
					return check, errors.New("DATA snapshot refusal")
				}
				return check, nil
			})
			if scenario == "second-open-failure" || scenario == "snapshot-refusal" || scenario == "missing-lock" {
				if e == nil {
					c.Close(nil)
					t.Fatal("unsafe open accepted")
				}
				if checked != 1 {
					t.Fatal("partial-open snapshot check skipped")
				}
				if scenario == "second-open-failure" && openedHandles != 1 {
					t.Fatal("fixture did not reach a partial open", openedHandles)
				}
				if scenario == "missing-lock" {
					if _, e := os.Lstat(filepath.Join(home, "data", "blockstore.db", "LOCK")); !os.IsNotExist(e) {
						t.Fatal("missing LOCK recreated")
					}
				}
			} else {
				if e != nil {
					t.Fatal(e)
				}
				if scenario == "source-mutation" {
					if e = os.WriteFile(filepath.Join(home, "data", "state.db", "unexpected"), []byte("DATA"), 0600); e != nil {
						t.Fatal(e)
					}
				}
				if scenario == "owner-replaced" {
					if e = os.Remove(filepath.Join(guard, "owner.lock")); e != nil {
						t.Fatal(e)
					}
					if e = os.WriteFile(filepath.Join(guard, "owner.lock"), nil, 0600); e != nil {
						t.Fatal(e)
					}
				}
				if scenario == "expired-close" {
					c.finalDeadline = time.Now().Add(-time.Second)
				}
				e = c.Close(func() error { checked++; return nil })
				if scenario == "success" && e != nil {
					t.Fatal(e)
				}
				if scenario != "success" && e == nil {
					t.Fatal("changed/expired source accepted")
				}
				if scenario == "expired-close" && !errors.Is(e, s12ErrTimeout) {
					t.Fatal("deadline identity lost", e)
				}
				if checked != 2 {
					t.Fatal("not all close checks attempted", checked)
				}
			}
			s12DataLeaseReleased(t, guard)
		})
	}
}
func TestS12CoreActiveLeaseAndDeadlineDATA(t *testing.T) {
	home, guard := s12DataStore(t)
	f, e := os.Open(filepath.Join(guard, "owner.lock"))
	if e != nil {
		t.Fatal(e)
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		t.Fatal(e)
	}
	if c, e := s12DataOpen(home, guard, nil); e == nil {
		c.Close(nil)
		t.Fatal("active lease accepted")
	}
	f.Close()
	if _, e = s12CaptureOpen(home, guard, 4, time.Now().Add(-time.Second), time.Now(), nil); !errors.Is(e, s12ErrTimeout) {
		t.Fatal("expired dispatch accepted", e)
	}
	if _, e = captureCopy(io.Discard, strings.NewReader("DATA"), time.Now().Add(-time.Second)); !errors.Is(e, s12ErrTimeout) {
		t.Fatal("expired fingerprint accepted")
	}
	s12DataLeaseReleased(t, guard)
}
func TestS12CoreSharedReadBudgetAndPredecodeDATA(t *testing.T) {
	a, b := dbm.NewMemDB(), dbm.NewMemDB()
	defer a.Close()
	defer b.Close()
	for _, db := range []dbm.DB{a, b} {
		if e := db.Set([]byte("x"), []byte("12")); e != nil {
			t.Fatal(e)
		}
	}
	budget := &captureReadBudget{maxReads: 3, maxBytes: 6}
	left := &s12CaptureReadDB{DB: a, budget: budget}
	right := &s12CaptureReadDB{DB: b, budget: budget}
	for _, d := range []*s12CaptureReadDB{left, right, left} {
		if _, e := d.Get([]byte("x")); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := right.Get([]byte("x")); e == nil {
		t.Fatal("Get ceiling multiplied across DBs")
	}
	budget.reads = 0
	budget.bytes = 0
	budget.maxBytes = 3
	if _, e := left.Get([]byte("x")); e != nil {
		t.Fatal(e)
	}
	if _, e := right.Get([]byte("x")); e == nil {
		t.Fatal("byte ceiling multiplied across DBs")
	}
	budget.maxBytes = s12ReadBytes
	budget.maxReads = s12ReadCalls
	budget.reads = 0
	budget.bytes = 0
	if e := a.Set([]byte("large"), bytes.Repeat([]byte{1}, s12RecordLimit+1)); e != nil {
		t.Fatal(e)
	}
	if _, e := left.Get([]byte("large")); e == nil {
		t.Fatal("oversized record accepted")
	}
	state := &s12CaptureReadDB{DB: a, state: true, height: 4, budget: budget}
	high, _ := (&cmtstate.ValidatorsInfo{LastHeightChanged: 7}).Marshal()
	good, _ := (&cmtstate.ValidatorsInfo{LastHeightChanged: 6}).Marshal()
	for _, tc := range []struct {
		key   string
		raw   []byte
		valid bool
	}{{"stateKey", []byte{0xff}, false}, {"validatorsKey:6", high, false}, {"validatorsKey:7", good, false}, {"validatorsKey:6", good, true}, {"consensusParamsKey:1", []byte{0xff}, false}} {
		if e := a.Set([]byte(tc.key), tc.raw); e != nil {
			t.Fatal(e)
		}
		_, e := state.Get([]byte(tc.key))
		if (e == nil) != tc.valid {
			t.Fatal("state predecode/domain mismatch", tc.key, e)
		}
	}
}
func TestS12CoreOriginalCohortSubsetsDATA(t *testing.T) {
	// Reuse the public DATA labels already used by TestOperationalEntryAuthorityAndRole.
	// No private key or signature is constructed.
	keys := operationalKeys{original: map[string]bool{strings.Repeat("01", 32): true, strings.Repeat("02", 32): true, strings.Repeat("03", 32): true, strings.Repeat("04", 32): true}}
	for n := 1; n <= 4; n++ {
		rows := []operationalPower{}
		for i := 1; i <= n; i++ {
			rows = append(rows, operationalPower{KeyHex: strings.Repeat(fmt.Sprintf("%02x", i), 32), Power: int64(i * 7)})
		}
		set, e := keys.set(rows, 6)
		if e != nil || captureOriginalSet(keys, set, 6) != nil {
			t.Fatal("original subset/power refused", n, e)
		}
	}
	foreign := []operationalPower{{KeyHex: strings.Repeat("05", 32), Power: 10}}
	admitted, _ := (operationalKeys{original: map[string]bool{foreign[0].KeyHex: true}}).set(foreign, 6)
	if captureOriginalSet(keys, admitted, 6) == nil {
		t.Fatal("foreign successor accepted")
	}
}

func TestS12CoreMissingSeenNeverUsesCanonicalDATA(t *testing.T) {
	db := dbm.NewMemDB()
	defer db.Close()
	bs := store.NewBlockStore(db)
	// Unsigned DATA exercises storage selection only; real quorum coverage is
	// retained separately and this fixture is never an authenticated history.
	block := types.MakeBlock(1, nil, &types.Commit{}, nil)
	block.ChainID = "s12-data-only"
	block.Time = time.Unix(1700000000, 0).UTC()
	block.ValidatorsHash = bytes.Repeat([]byte{1}, 32)
	block.NextValidatorsHash = bytes.Repeat([]byte{1}, 32)
	block.ConsensusHash = bytes.Repeat([]byte{2}, 32)
	block.ProposerAddress = bytes.Repeat([]byte{3}, 20)
	if e := block.ValidateBasic(); e != nil {
		t.Fatal(e)
	}
	parts, e := block.MakePartSet(types.BlockPartSizeBytes)
	if e != nil {
		t.Fatal(e)
	}
	commit := &types.Commit{Height: 1, BlockID: types.BlockID{Hash: block.Hash(), PartSetHeader: parts.Header()}, Signatures: []types.CommitSig{types.NewCommitSigAbsent()}}
	bs.SaveBlock(block, parts, commit)
	raw, e := commit.ToProto().Marshal()
	if e != nil {
		t.Fatal(e)
	}
	if e = db.SetSync([]byte("C:1"), raw); e != nil {
		t.Fatal(e)
	}
	if e = db.DeleteSync([]byte("SC:1")); e != nil {
		t.Fatal(e)
	}
	if bs.LoadBlockCommit(1) == nil {
		t.Fatal("canonical substitute fixture missing")
	}
	if _, _, e = capturePair(bs, 1, block.ChainID, 1<<20, 4, s12RecordLimit); e == nil {
		t.Fatal("missing seen tip accepted canonical substitution")
	}
}

type s12FaultOutput struct {
	short, writeFail, syncFail, closeFail bool
	synced, closed                        bool
}

func (f *s12FaultOutput) Write(raw []byte) (int, error) {
	if f.writeFail {
		return 0, io.ErrClosedPipe
	}
	if f.short {
		return len(raw) - 1, nil
	}
	return len(raw), nil
}
func (f *s12FaultOutput) Sync() error {
	f.synced = true
	if f.syncFail {
		return io.ErrClosedPipe
	}
	return nil
}
func (f *s12FaultOutput) Close() error {
	f.closed = true
	if f.closeFail {
		return io.ErrClosedPipe
	}
	return nil
}
func TestS12CoreOutputErrorsAndManifestDATA(t *testing.T) {
	for _, f := range []*s12FaultOutput{{short: true}, {writeFail: true}, {syncFail: true}, {closeFail: true}} {
		if _, e := captureOutput(f, []byte("DATA")); e == nil || !f.synced || !f.closed {
			t.Fatal("output failure/close skipped")
		}
	}
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	var total int64
	a, e := s12Write(dir, "a.json", []byte("a"), &total)
	if e != nil {
		t.Fatal(e)
	}
	z, e := s12Write(dir, "z.json", []byte("zz"), &total)
	if e != nil {
		t.Fatal(e)
	}
	if total != 3 || a.Path != "a.json" {
		t.Fatal("closure accounting/name")
	}
	if _, e = s12Write(dir, "a.json", []byte("replace"), &total); e == nil {
		t.Fatal("output overwritten")
	}
	if _, e = s12Write(dir, "../escape", nil, &total); e == nil {
		t.Fatal("output traversal accepted")
	}
	total = s12OutputLimit
	if _, e = s12Write(dir, "overflow", []byte{1}, &total); e == nil {
		t.Fatal("closure ceiling ignored")
	}
	if _, e = os.Lstat(filepath.Join(dir, "overflow")); !os.IsNotExist(e) {
		t.Fatal("overflow created output")
	}
	got, e := s12Manifest([]nsrCapturedFile{z, a})
	if e != nil || got != "2ce1cf10739eacce693e42be7b1a62cf4061d502a5ff67f0bfa33c9311a070a7" {
		t.Fatal("closure digest mismatch", got, e)
	}
	if _, e = s12Manifest([]nsrCapturedFile{a, a}); e == nil {
		t.Fatal("duplicate closure name")
	}
}

func TestS12CoreScheduledRecordJoinDATA(t *testing.T) {
	// Real native protobuf/store reads, with public DATA key labels only. An
	// original-cohort F+2 set still must match stateKey.NextValidators exactly.
	db := dbm.NewMemDB()
	defer db.Close()
	keys := operationalKeys{original: map[string]bool{strings.Repeat("01", 32): true}}
	makeSet := func(power int64) *types.ValidatorSet {
		set, e := keys.set([]operationalPower{{KeyHex: strings.Repeat("01", 32), Power: power}}, 6)
		if e != nil {
			t.Fatal(e)
		}
		return set
	}
	next, later := makeSet(7), makeSet(14)
	for h, set := range map[int64]*types.ValidatorSet{5: next, 6: later} {
		proto, e := set.ToProto()
		if e != nil {
			t.Fatal(e)
		}
		raw, e := (&cmtstate.ValidatorsInfo{ValidatorSet: proto, LastHeightChanged: h}).Marshal()
		if e != nil {
			t.Fatal(e)
		}
		if e = db.Set([]byte(fmt.Sprintf("validatorsKey:%d", h)), raw); e != nil {
			t.Fatal(e)
		}
	}
	c := &s12CaptureStore{state: sm.NewStore(db, sm.StoreOptions{})}
	st := sm.State{LastBlockHeight: 4, Validators: next, NextValidators: later}
	if e := s12ScheduledSets(c, st); e != nil {
		t.Fatal("matching schedule refused", e)
	}
	st.NextValidators = makeSet(21)
	if e := s12ScheduledSets(c, st); e == nil {
		t.Fatal("different original-cohort F+2 schedule accepted")
	}
	st.NextValidators = later
	st.Validators = makeSet(28)
	if e := s12ScheduledSets(c, st); e == nil {
		t.Fatal("different F+1 schedule accepted")
	}
}

func TestS12CorePreOpenTimeoutClassificationDATA(t *testing.T) {
	home, guard := s12DataStore(t)
	work := time.Now().Add(20 * time.Millisecond)
	checked := false
	_, e := s12CaptureOpen(home, guard, 4, work, time.Now().Add(time.Second), func(c *s12CaptureStore) (func() error, error) {
		time.Sleep(time.Until(work) + time.Millisecond)
		return func() error { checked = true; s12DataLeaseHeld(t, guard); return nil }, errors.New("DATA decoder refusal after work deadline")
	})
	if !errors.Is(e, s12ErrTimeout) || !checked {
		t.Fatal("timeout identity lost before cleanup", e)
	}
	s12DataLeaseReleased(t, guard)
}
