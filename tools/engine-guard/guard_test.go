package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	cfg "github.com/cometbft/cometbft/config"
	"github.com/cometbft/cometbft/crypto"
	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/privval"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/cometbft/cometbft/types"
)

func testDirectory(t *testing.T) string {
	t.Helper()
	root := os.Getenv("CEC_ENGINE_GUARD_TEST_ROOT")
	if root == "" {
		return t.TempDir()
	}
	if err := privateDir(root); err != nil {
		t.Fatal("invalid retained test root")
	}
	p, err := os.MkdirTemp(root, "guard-")
	if err != nil {
		t.Fatal("private test directory")
	}
	// Retained roots are set only by the bounded build/test harness. They retain
	// disposable keys and histories privately; they never become public exports.
	t.Logf("retained private fixture: %s", filepath.Base(p))
	return p
}
func fixture(t *testing.T) launchOptions {
	return fixtureWithCECContext(t, strings.Repeat("02", 32))
}
func fixtureWithCECContext(t *testing.T, context string) launchOptions {
	t.Helper()
	root := testDirectory(t)
	o := launchOptions{Home: filepath.Join(root, "native"), GuardDirectory: filepath.Join(root, "guard"), RunID: strings.Repeat("01", 16), CECConfigHash: context}
	id, err := provision(o.Home, o.GuardDirectory)
	if err != nil {
		t.Fatalf("provision: %v", err)
	}
	c := cfg.DefaultConfig().SetRoot(o.Home)
	c.P2P.ListenAddress = "tcp://127.0.0.1:28656"
	c.P2P.PexReactor = false
	c.RPC.ListenAddress = "tcp://127.0.0.1:28657"
	c.ProxyApp = "tcp://127.0.0.1:28658"
	cfg.WriteConfigFile(filepath.Join(o.Home, "config", "config.toml"), c)
	pub, _ := hex.DecodeString(id.PublicKey)
	gen := types.GenesisDoc{GenesisTime: time.Date(2026, 9, 16, 0, 0, 0, 0, time.UTC), ChainID: "cec-native-guard-test", InitialHeight: 1, ConsensusParams: types.DefaultConsensusParams(), Validators: []types.GenesisValidator{{PubKey: ed25519.PubKey(pub), Power: 1}}, AppState: []byte("{}")}
	path := filepath.Join(o.Home, "config", "genesis.json")
	if err = gen.SaveAs(path); err != nil {
		t.Fatal("test genesis save")
	}
	raw, err := readFile(path, false, 1024*1024)
	if err != nil {
		t.Fatal("test genesis read")
	}
	o.GenesisSHA256 = sha(raw)
	if err = bindFresh(o); err != nil {
		t.Fatalf("bind: %v", err)
	}
	return o
}
func openTest(t *testing.T, o launchOptions) *guard {
	t.Helper()
	g, err := openGuard(o.Home, o.GuardDirectory, false)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { g.Close() })
	return g
}
func voteFor(g *guard, height int64, typ cmtproto.SignedMsgType, nonNil bool) *cmtproto.Vote {
	p, _ := hex.DecodeString(g.id.PublicKey)
	v := &cmtproto.Vote{Type: typ, Height: height, Round: 0, Timestamp: time.Date(2026, 9, 16, 1, 0, 0, 0, time.UTC), ValidatorAddress: ed25519.PubKey(p).Address(), ValidatorIndex: g.bound.ValidatorIndex}
	if nonNil {
		v.BlockID = cmtproto.BlockID{Hash: bytes.Repeat([]byte{3}, 32), PartSetHeader: cmtproto.PartSetHeader{Total: 1, Hash: bytes.Repeat([]byte{4}, 32)}}
	}
	return v
}
func proposalFor() *cmtproto.Proposal {
	return &cmtproto.Proposal{Type: cmtproto.ProposalType, Height: 1, Round: 0, PolRound: -1, Timestamp: time.Date(2026, 9, 16, 1, 0, 0, 0, time.UTC), BlockID: cmtproto.BlockID{Hash: bytes.Repeat([]byte{5}, 32), PartSetHeader: cmtproto.PartSetHeader{Total: 1, Hash: bytes.Repeat([]byte{6}, 32)}}}
}

func TestNativeSemanticsAndTimestampRetry(t *testing.T) {
	o := fixture(t)
	g := openTest(t, o)
	baselineDir := testDirectory(t)
	// Same-key duplication exists only in this isolated native differential test.
	baseline := privval.NewFilePV(g.pv.Key.PrivKey, filepath.Join(baselineDir, "key.json"), filepath.Join(baselineDir, "state.json"))
	baseline.Save()
	compareProposal := func(p *cmtproto.Proposal) {
		t.Helper()
		raw, _ := p.Marshal()
		var other cmtproto.Proposal
		other.Unmarshal(raw)
		a := g.SignProposal(g.bound.ChainID, p)
		b := baseline.SignProposal(g.bound.ChainID, &other)
		if (a == nil) != (b == nil) {
			t.Fatal("proposal acceptance differs from native")
		}
		if a == nil {
			x, _ := p.Marshal()
			y, _ := other.Marshal()
			if !bytes.Equal(x, y) {
				t.Fatal("proposal result differs from native")
			}
		}
	}
	p := proposalFor()
	compareProposal(p)
	p.Timestamp = p.Timestamp.Add(time.Second)
	compareProposal(p)
	if !p.Timestamp.Equal(proposalFor().Timestamp) {
		t.Fatal("native proposal timestamp retry changed")
	}
	conflict := proposalFor()
	conflict.BlockID.Hash[0] ^= 1
	compareProposal(conflict)
	compareVote := func(v *cmtproto.Vote) {
		t.Helper()
		raw, _ := v.Marshal()
		var other cmtproto.Vote
		other.Unmarshal(raw)
		a := g.SignVote(g.bound.ChainID, v)
		b := baseline.SignVote(g.bound.ChainID, &other)
		if (a == nil) != (b == nil) {
			t.Fatal("vote acceptance differs from native")
		}
		if a == nil {
			x, _ := v.Marshal()
			y, _ := other.Marshal()
			if !bytes.Equal(x, y) {
				t.Fatal("vote result differs from native")
			}
		}
	}
	v := voteFor(g, 1, cmtproto.PrevoteType, true)
	compareVote(v)
	v.Timestamp = v.Timestamp.Add(time.Second)
	compareVote(v)
	conflictingVote := voteFor(g, 1, cmtproto.PrevoteType, true)
	conflictingVote.BlockID.Hash[0] ^= 1
	compareVote(conflictingVote)
	precommit := voteFor(g, 1, cmtproto.PrecommitType, true)
	compareVote(precommit)
	if len(precommit.ExtensionSignature) != 64 {
		t.Fatal("native empty-extension result was stripped")
	}
	compareVote(voteFor(g, 2, cmtproto.PrevoteType, false))
	compareVote(voteFor(g, 2, cmtproto.PrecommitType, false))
	compareVote(voteFor(g, 1, cmtproto.PrevoteType, false))
	g.Close()
	g = openTest(t, o)
	retry := voteFor(g, 2, cmtproto.PrecommitType, false)
	if err := g.SignVote(g.bound.ChainID, retry); err != nil {
		t.Fatal("retained native retry rejected")
	}
}

func TestPartialVoteAndSelectiveHistoryLoss(t *testing.T) {
	for _, mutation := range []string{"missing-state", "old-state", "empty-state", "corrupt-state", "missing-guard-dir", "missing-journal", "empty-journal", "old-journal", "truncated-journal", "missing-key"} {
		t.Run(mutation, func(t *testing.T) {
			o := fixture(t)
			g := openTest(t, o)
			_, statePath, _ := nativePaths(o.Home)
			stateBefore, _ := readFile(statePath, true, maxPrivateFile)
			journalPath := filepath.Join(o.GuardDirectory, "journal.bin")
			journalBefore, _ := readFile(journalPath, true, maxJournal)
			v := voteFor(g, 7, cmtproto.PrevoteType, true)
			if err := g.SignVote(g.bound.ChainID, v); err != nil {
				t.Fatal("native partial vote failed")
			}
			// No native block or CEC checkpoint was produced by this component test.
			if len(v.Signature) != 64 {
				t.Fatal("native signature missing")
			}
			g.Close()
			g = openTest(t, o)
			conflict := voteFor(g, 7, cmtproto.PrevoteType, true)
			conflict.BlockID.Hash[0] ^= 1
			if err := g.SignVote(g.bound.ChainID, conflict); err == nil || len(conflict.Signature) != 0 {
				t.Fatal("conflicting partial vote signed")
			}
			g.Close()
			var err error
			switch mutation {
			case "missing-state":
				err = os.Remove(statePath)
			case "old-state":
				err = os.WriteFile(statePath, stateBefore, 0600)
			case "empty-state":
				err = os.WriteFile(statePath, nil, 0600)
			case "corrupt-state":
				err = os.WriteFile(statePath, []byte("{}"), 0600)
			case "missing-guard-dir":
				err = os.Rename(o.GuardDirectory, o.GuardDirectory+"-retained")
			case "missing-journal":
				err = os.Remove(journalPath)
			case "empty-journal":
				err = os.WriteFile(journalPath, nil, 0600)
			case "old-journal":
				err = os.WriteFile(journalPath, journalBefore, 0600)
			case "truncated-journal":
				var b []byte
				b, err = readFile(journalPath, true, maxJournal)
				if err == nil {
					err = os.WriteFile(journalPath, b[:len(b)-1], 0600)
				}
			case "missing-key":
				key, _, _ := nativePaths(o.Home)
				err = os.Remove(key)
			}
			if err != nil {
				t.Fatal("test mutation failed")
			}
			if opened, err := openGuard(o.Home, o.GuardDirectory, false); err == nil {
				opened.Close()
				t.Fatal("damaged/stale private history silently resumed")
			} else {
				expected := map[string]string{
					"truncated-journal": "incomplete journal checksum",
					"old-journal":       "native state and retained guard disagree",
					"old-state":         "native state and retained guard disagree",
					"empty-state":       "native state and retained guard disagree",
					"corrupt-state":     "native state and retained guard disagree",
					"empty-journal":     "empty journal",
				}
				if cause, ok := expected[mutation]; ok && err.Error() != cause {
					t.Fatalf("wrong refusal for %s: %v", mutation, err)
				}
				if mutation == "missing-journal" && err.Error() != "required file unavailable" {
					t.Fatalf("missing journal wrong refusal: %v", err)
				}
			}
		})
	}
}

type faultDisk struct {
	osDisk
	stage string
}

func (d faultDisk) barrier(stage string) error {
	if stage == d.stage {
		return syscall.EIO
	}
	return nil
}
func TestFailureNeverMutatesCaller(t *testing.T) {
	stages := []string{"before_intent_write", "after_intent_write", "before_intent_sync", "after_intent_sync", "before_native_sign", "after_native_sign", "before_state_sync", "after_state_sync", "before_state_directory_sync", "after_state_directory_sync", "before_commit_write", "after_commit_write", "before_commit_sync", "after_commit_sync", "before_return"}
	for _, stage := range stages {
		t.Run(stage, func(t *testing.T) {
			o := fixture(t)
			g := openTest(t, o)
			d := faultDisk{stage: stage}
			g.disk = d
			g.journal.disk = d
			v := voteFor(g, 1, cmtproto.PrevoteType, true)
			before, _ := v.Marshal()
			if err := g.SignVote(g.bound.ChainID, v); err == nil {
				t.Fatal("injected persistence failure accepted")
			}
			after, _ := v.Marshal()
			if !bytes.Equal(before, after) {
				t.Fatal("signature or timestamp leaked through caller object")
			}
			if err := g.SignVote(g.bound.ChainID, v); err == nil {
				t.Fatal("failed instance resumed signing")
			}
		})
	}
	// Actual OS error on an owned disk file, as distinct from injected EIO.
	t.Run("actual-readonly-journal-fd", func(t *testing.T) {
		o := fixture(t)
		g := openTest(t, o)
		original := g.journal.file
		readonly, err := os.Open(original.Name())
		if err != nil {
			t.Fatal("test readonly descriptor")
		}
		g.journal.file = readonly
		original.Close()
		v := voteFor(g, 1, cmtproto.PrevoteType, true)
		if err = g.SignVote(g.bound.ChainID, v); err == nil || len(v.Signature) != 0 {
			t.Fatal("actual journal write error leaked signature")
		}
	})
}

func TestExclusiveOwnershipAndContext(t *testing.T) {
	o := fixture(t)
	g := openTest(t, o)
	if second, err := openGuard(o.Home, o.GuardDirectory, false); err == nil {
		second.Close()
		t.Fatal("duplicate owner accepted")
	}
	v := voteFor(g, 1, cmtproto.PrevoteType, true)
	if err := g.SignVote("wrong-chain", v); err == nil || len(v.Signature) != 0 {
		t.Fatal("wrong chain signed")
	}
	v.ValidatorAddress[0] ^= 1
	if err := g.SignVote(g.bound.ChainID, v); err == nil {
		t.Fatal("wrong signer address accepted")
	}
	c, err := loadConfiguration(o.Home)
	if err != nil {
		t.Fatal("configuration read")
	}
	c.PrivValidatorListenAddr = "unix:///tmp/unused-cec-test.sock"
	if err = checkConfiguration(c, o.Home); err == nil {
		t.Fatal("remote signer bypass accepted")
	}
	g.Close()
	if err = bindFresh(o); err == nil {
		t.Fatal("retained identity rebound")
	}
	if _, err = provision(o.Home, o.GuardDirectory); err == nil {
		t.Fatal("existing identity reprovisioned")
	}
}

func TestBoundedJournalAndStrictInputs(t *testing.T) {
	for _, raw := range []string{`{"height":"0","height":"1","round":0,"step":0}`, `{"height":"00","round":0,"step":0}`, `{"height":"0","round":0,"step":0,"unknown":1}`} {
		if _, _, _, _, err := stateFields([]byte(raw)); err == nil {
			t.Fatal("noncanonical native state accepted")
		}
	}
	o := fixture(t)
	g := openTest(t, o)
	g.journal.sequence = maxRecords
	v := voteFor(g, 1, cmtproto.PrevoteType, true)
	if err := g.SignVote(g.bound.ChainID, v); err == nil || len(v.Signature) != 0 {
		t.Fatal("journal capacity did not stop signing")
	}
	g.Close()
	// A hostile length prefix must be rejected before allocating its claimed size.
	journalPath := filepath.Join(o.GuardDirectory, "journal.bin")
	if err := os.WriteFile(journalPath, []byte{255, 255, 255, 255}, 0600); err != nil {
		t.Fatal("bounded decoder fixture write")
	}
	if opened, err := openGuard(o.Home, o.GuardDirectory, false); err == nil {
		opened.Close()
		t.Fatal("oversized frame accepted")
	}
}

func TestS01JournalGrowthRequiresRetainedBinding(t *testing.T) {
	testSyntheticJournalGrowth(t, s01Namespace, s01GenesisPopSchema, "cec-dpos-s01-genesis-pop-result-v1",
		binding{S01ProfileHex: s01Profile})
}

func TestS02JournalGrowthRequiresRetainedBinding(t *testing.T) {
	testSyntheticJournalGrowth(t, s02Namespace, s02GenesisPopSchema, "cec-dpos-s02-genesis-pop-result-v1",
		binding{S02ProfileHex: s02Profile})
}

func testSyntheticJournalGrowth(t *testing.T, namespace, popSchema, resultSchema string, selected binding) {
	t.Helper()
	root := filepath.Join(t.TempDir(), ".local", namespace, "run", "v0")
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	home, directory := filepath.Join(root, "engine"), filepath.Join(root, "guard")
	id, err := provision(home, directory)
	if err != nil {
		t.Fatal(err)
	}
	pop := genesisPopRequest{Schema: popSchema, Context: strings.Repeat("12", 32), Registration: genesisRegistration{
		Pool: strings.Repeat("11", 32), Operator: strings.Repeat("21", 32), Consensus: id.PublicKey,
		FinancialOwner: "01" + strings.Repeat("00", 31), SelfBondMinimum: 1_000_000, Metadata: "S05-P4 synthetic pool",
	}}
	result, err := signGenesisPop(home, directory, pop)
	if err != nil || result.Schema != resultSchema {
		t.Fatal("possession did not use the selected schema", err)
	}
	g, err := openGuard(home, directory, true)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if g.journal.growing {
		t.Fatal("candidate path alone enabled growth")
	}
	b := binding{RunID: strings.Repeat("01", 16), CECConfigHash: strings.Repeat("02", 32),
		GenesisSHA256: strings.Repeat("03", 32), ChainID: "test-synthetic", ValidatorIndex: 0,
		NativeConfigSHA256: strings.Repeat("04", 32), Operational: true, LeaseInode: 1,
		A8AuthorizationSHA256: strings.Repeat("05", 32), S01ProfileHex: selected.S01ProfileHex, S02ProfileHex: selected.S02ProfileHex}
	crossed := b
	crossed.S01ProfileHex, crossed.S02ProfileHex = s01Profile, s02Profile
	wrong, err := json.Marshal(crossed)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.acceptRecord(record{Sequence: 4, Kind: "BIND", Data: wrong}); err == nil || g.journal.growing || g.bound != nil {
		t.Fatal("crossed synthetic profile binding accepted")
	}
	if _, err := g.journal.append("BIND", b, "binding"); err != nil {
		t.Fatal(err)
	}
	g.Close()
	g, err = openGuard(home, directory, false)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if !g.journal.growing || *g.bound != b || g.journal.sequence != 4 {
		t.Fatal("complete synthetic binding did not enable growth")
	}
	cut := *g.journal
	cut.size, cut.sequence = maxJournal, maxRecords
	if !cut.fitsFrame(maxPrivateFile) || cut.fitsFrame(maxPrivateFile+1) {
		t.Fatal("synthetic journal still has a legacy total cutoff or lost its frame bound")
	}
	cut.size = math.MaxInt64
	if cut.fitsFrame(1) {
		t.Fatal("synthetic journal accepted an unrepresentable file length")
	}
	cut.size, cut.sequence = 0, math.MaxUint64
	if cut.fitsFrame(1) {
		t.Fatal("synthetic journal accepted a wrapped sequence")
	}
	if reopened, err := openGuard(home, directory, false); err == nil {
		reopened.Close()
		t.Fatal("a second owner acquired synthetic custody")
	}
	if _, err := g.journal.file.Write([]byte{0, 1}); err != nil {
		t.Fatal(err)
	}
	g.Close()
	if reopened, err := openGuard(home, directory, false); err == nil {
		reopened.Close()
		t.Fatal("synthetic journal accepted an incomplete final frame")
	}
}

type stopDisk struct {
	osDisk
	stage string
}

func (d stopDisk) barrier(stage string) error {
	if stage == d.stage {
		return stopAt(stage)
	}
	return nil
}
func stopAt(stage string) error {
	fmt.Fprintln(os.Stdout, "READY "+stage)
	var b [1]byte
	_, err := os.Stdin.Read(b[:])
	if err == nil {
		err = errors.New("test rendezvous released")
	}
	return err
}

type stopAfterSignature struct{ crypto.PrivKey }

func (k stopAfterSignature) Sign(message []byte) ([]byte, error) {
	sig, err := k.PrivKey.Sign(message)
	if err != nil {
		return nil, err
	}
	if err = stopAt("after_signature_computation"); err != nil {
		return nil, err
	}
	return sig, nil
}

// This dispatcher and its environment controls do not exist in the launcher.
func TestGuardChild(t *testing.T) {
	stage := os.Getenv("CEC_ENGINE_GUARD_CHILD_STAGE")
	if stage == "" {
		t.Skip("subprocess entry point")
	}
	g, err := openGuard(os.Getenv("CEC_ENGINE_GUARD_CHILD_HOME"), os.Getenv("CEC_ENGINE_GUARD_CHILD_DIR"), false)
	if err != nil {
		t.Fatal("child open failed")
	}
	defer g.Close()
	d := stopDisk{stage: stage}
	g.disk = d
	g.journal.disk = d
	if stage == "after_signature_computation" {
		g.pv.Key.PrivKey = stopAfterSignature{g.pv.Key.PrivKey}
	}
	v := voteFor(g, 7, cmtproto.PrevoteType, true)
	if err = g.SignVote(g.bound.ChainID, v); err != nil {
		t.Fatal("child signing failed before rendezvous")
	}
	if stage == "after_return" {
		raw, _ := v.Marshal()
		f, err := createPrivate(filepath.Join(filepath.Dir(g.id.Home), "outgoing-native-vote.bin"))
		if err != nil {
			t.Fatal("test outgoing capture")
		}
		if n, err := f.Write(raw); err != nil || n != len(raw) {
			f.Close()
			t.Fatal("test outgoing capture write")
		}
		if err = f.Sync(); err != nil {
			f.Close()
			t.Fatal("test outgoing capture sync")
		}
		if err = f.Close(); err != nil {
			t.Fatal("test outgoing capture close")
		}
		stopAt(stage)
	}
	t.Fatal("child did not stop at configured boundary")
}

func TestOwnedChildCrashBoundaries(t *testing.T) {
	stages := []string{"before_intent_write", "after_intent_sync", "before_native_sign", "after_signature_computation", "after_native_sign", "after_state_sync", "after_state_directory_sync", "after_commit_sync", "before_return", "after_return"}
	for _, stage := range stages {
		t.Run(stage, func(t *testing.T) {
			o := fixture(t)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			executable, err := os.Executable()
			if err != nil {
				t.Fatal("test executable")
			}
			cmd := exec.CommandContext(ctx, executable, "-test.run=^TestGuardChild$", "-test.count=1", "-test.timeout=8s")
			cmd.Env = append(os.Environ(), "CEC_ENGINE_GUARD_CHILD_STAGE="+stage, "CEC_ENGINE_GUARD_CHILD_HOME="+o.Home, "CEC_ENGINE_GUARD_CHILD_DIR="+o.GuardDirectory)
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal("child stdout")
			}
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal("child stdin")
			}
			defer stdin.Close()
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err = cmd.Start(); err != nil {
				t.Fatal("child start")
			}
			defer func() {
				if cmd.Process != nil {
					cmd.Process.Kill()
				}
			}()
			stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", cmd.Process.Pid))
			if err != nil {
				cmd.Process.Kill()
				cmd.Wait()
				t.Fatal("owned child identity unavailable")
			}
			fields := strings.Fields(string(stat)[strings.LastIndex(string(stat), ")")+1:])
			if len(fields) < 20 {
				cmd.Process.Kill()
				cmd.Wait()
				t.Fatal("owned child identity malformed")
			}
			boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
			if err != nil {
				cmd.Process.Kill()
				cmd.Wait()
				t.Fatal("boot identity unavailable")
			}
			record := map[string]interface{}{"schema": "cec-native-guard-child-crash-v0", "stage": stage, "pid": cmd.Process.Pid, "start_ticks": fields[19], "boot_id": strings.TrimSpace(string(boot)), "executable": executable}
			line, err := bufio.NewReader(stdout).ReadString('\n')
			if err != nil || strings.TrimSpace(line) != "READY "+stage {
				cmd.Process.Kill()
				cmd.Wait()
				t.Fatal("child rendezvous missing")
			}
			if err = cmd.Process.Kill(); err != nil {
				t.Fatal("owned child kill")
			}
			err = cmd.Wait()
			if err == nil {
				t.Fatal("child unexpectedly exited cleanly")
			}
			status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
			if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
				t.Fatal("owned child did not terminate by SIGKILL")
			}
			record["termination_signal"] = "SIGKILL"
			_, statePath, _ := nativePaths(o.Home)
			stateBytes, readErr := readFile(statePath, true, maxPrivateFile)
			if readErr != nil {
				t.Fatal("retained child native state unavailable")
			}
			record["native_state_sha256"] = sha(stateBytes)
			journalBytes, readErr := readFile(filepath.Join(o.GuardDirectory, "journal.bin"), true, maxJournal)
			if readErr != nil {
				t.Fatal("retained child journal unavailable")
			}
			record["journal_sha256"] = sha(journalBytes)
			recordBytes, encodeErr := json.MarshalIndent(record, "", "  ")
			if encodeErr != nil {
				t.Fatal("child evidence encoding")
			}
			if err = os.WriteFile(filepath.Join(filepath.Dir(o.Home), "child-crash-record.json"), append(recordBytes, '\n'), 0600); err != nil {
				t.Fatal("child evidence write")
			}
			g, openErr := openGuard(o.Home, o.GuardDirectory, false)
			complete := stage == "before_intent_write" || stage == "after_commit_sync" || stage == "before_return" || stage == "after_return"
			if !complete {
				if openErr == nil {
					g.Close()
					t.Fatal("incomplete private intent resumed")
				}
				return
			}
			if openErr != nil {
				t.Fatalf("complete retained state refused: %v", openErr)
			}
			defer g.Close()
			v := voteFor(g, 7, cmtproto.PrevoteType, true)
			if err = g.SignVote(g.bound.ChainID, v); err != nil {
				t.Fatal("complete native state retry failed")
			}
			if stage == "after_return" {
				old, err := readFile(filepath.Join(filepath.Dir(o.Home), "outgoing-native-vote.bin"), true, maxRequest)
				if err != nil {
					t.Fatal("outgoing capture unavailable")
				}
				now, _ := v.Marshal()
				if !bytes.Equal(old, now) {
					t.Fatal("restart changed exact outgoing native vote")
				}
			}
			conflict := voteFor(g, 7, cmtproto.PrevoteType, true)
			conflict.BlockID.Hash[0] ^= 1
			if err = g.SignVote(g.bound.ChainID, conflict); err == nil || len(conflict.Signature) != 0 {
				t.Fatal("same-HRS conflict after crash accepted")
			}
		})
	}
}
