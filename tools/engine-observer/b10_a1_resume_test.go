package main

// A1 H10 restoration is a separately pinned, finite supplement. The original
// expired execution record and every original duty remain unchanged.
import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/cometbft/cometbft/types"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

var b10A1H10Prefix = b10P3PrefixSelection{b10A1Root, "resume_b10_a1_h10_pre_financial", "same-b10-a1-retained-01-h10-pre-financial", b10RetainedSchema, b10RetainedProfile}

type a1H10Permit struct {
	Schema          string `json:"schema"`
	Root            string `json:"run_root"`
	Source          string `json:"source_commit"`
	Original        string `json:"original_execution_sha256"`
	Authorization   string `json:"authorization_sha256"`
	Genesis         string `json:"engine_genesis_sha256"`
	Tip             string `json:"tip_block_hash_hex"`
	Profile         string `json:"local_profile_hex"`
	Height          uint64 `json:"height"`
	OriginalStarted int64  `json:"original_started_unix"`
	OriginalWork    int64  `json:"original_work_expires_unix"`
	OriginalExpires int64  `json:"original_expires_unix"`
	NotBefore       int64  `json:"not_before_unix"`
	Work            int64  `json:"work_expires_unix"`
	Expires         int64  `json:"expires_unix"`
	Maximum         uint64 `json:"max_native_height"`
	Fresh           uint64 `json:"max_fresh_work"`
	Originals       uint64 `json:"max_originals"`
	Markers         uint64 `json:"max_admission_markers"`
	Handovers       uint64 `json:"max_handovers"`
}

func a1ReadSupplement(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || info.Size() > 8192 {
		return nil, errors.New("A1_SUPPLEMENT_FILE")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 8193))
	if err != nil || len(raw) > 8192 {
		return nil, errors.New("A1_SUPPLEMENT_BYTES")
	}
	return raw, nil
}
func a1ParseH10Permit(raw []byte, now int64) (a1H10Permit, error) {
	var p a1H10Permit
	var value map[string]interface{}
	if llwrDecode(raw, &p) != nil || json.Unmarshal(raw, &value) != nil {
		return p, errors.New("A1_SUPPLEMENT_ENCODING")
	}
	canonical, _ := json.Marshal(value)
	if !bytes.Equal(canonical, raw) || p.Schema != "cec-dpos-b10-a1-h10-continuation-v1" || p.Root != b10A1Root || p.Profile != b10RetainedProfile || p.Height != 10 ||
		p.OriginalStarted != 1794778327 || p.OriginalWork != 1794779827 || p.OriginalExpires != 1794780127 || p.NotBefore < p.OriginalWork ||
		p.Work <= p.NotBefore || p.Work-p.NotBefore > 1500 || p.Expires-p.Work != 300 || now < p.NotBefore || now >= p.Expires ||
		p.Maximum != 64 || p.Fresh != 2 || p.Originals != 12 || p.Markers != 8 || p.Handovers != 8 {
		return p, errors.New("A1_SUPPLEMENT_BINDING")
	}
	if len(p.Source) != 40 {
		return p, errors.New("A1_SUPPLEMENT_SOURCE")
	}
	for _, v := range []string{p.Source, p.Original, p.Authorization, p.Genesis, p.Tip, p.Profile} {
		if v == "" || strings.Trim(v, "0") == "" {
			return p, errors.New("A1_SUPPLEMENT_ID")
		}
		for _, c := range v {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return p, errors.New("A1_SUPPLEMENT_ID")
			}
		}
	}
	for _, v := range []string{p.Original, p.Authorization, p.Genesis, p.Tip, p.Profile} {
		if len(v) != 64 {
			return p, errors.New("A1_SUPPLEMENT_ID")
		}
	}
	return p, nil
}
func b10A1PreFinancialNamespaces(root string) error {
	for _, name := range []string{"owner", "claimant", "custody/target-output.opening"} {
		if _, err := os.Lstat(filepath.Join(root, name)); !os.IsNotExist(err) {
			return errors.New("A1_H10_NOT_PREFINANCIAL")
		}
	}
	for _, name := range []string{"requests", "controls"} {
		rows, err := os.ReadDir(filepath.Join(root, name))
		if err != nil || len(rows) != 0 {
			return errors.New("A1_H10_FINANCIAL_REQUEST_EXISTS")
		}
	}
	return nil
}

// Page storage is public data beneath the checked private public root. Its
// owning implementation creates 0775 directories; private-key mode is inapplicable.
func b10A1PublicPageDirectory(path string) error {
	if b05F1Private(filepath.Dir(path), true) != nil {
		return errors.New("A1_H10_STAKING_PARENT")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0002 != 0 || st.Uid != uint32(os.Geteuid()) || llwrCanonical(path, false) != nil {
		return errors.New("A1_H10_STAKING_PATH")
	}
	return nil
}

type a1H10Correction struct {
	Schema    string `json:"schema"`
	Root      string `json:"run_root"`
	Permit    string `json:"permit_sha256"`
	Authority string `json:"authority_source_commit"`
	Executed  string `json:"executed_source_commit"`
	Pending   string `json:"pending_request_sha256"`
	Work      int64  `json:"work_expires_unix"`
	Expires   int64  `json:"expires_unix"`
}

type a1ExecutionReset struct {
	Schema          string `json:"schema"`
	Root            string `json:"run_root"`
	Permit          string `json:"permit_sha256"`
	Owner           string `json:"owner_authority_sha256"`
	Sequence        int64  `json:"reset_sequence"`
	PreviousWork    int64  `json:"previous_work_expires_unix"`
	PreviousExpires int64  `json:"previous_expires_unix"`
	NotBefore       int64  `json:"not_before_unix"`
	Work            int64  `json:"work_expires_unix"`
	Expires         int64  `json:"expires_unix"`
}

func a1ApplyExecutionReset(raw, grant []byte, expected string, sequence int, permitSHA string, p a1H10Permit, now int64) (a1H10Permit, error) {
	var r a1ExecutionReset
	var v map[string]interface{}
	var g struct {
		Schema     string `json:"schema"`
		Resets     int    `json:"deadline_resets_authorized"`
		Attempts   int    `json:"additional_run_attempts_authorized"`
		Work       int64  `json:"per_reset_work_seconds"`
		Cleanup    int64  `json:"per_reset_cleanup_seconds"`
		OldWork    int64  `json:"current_window_work_expires_unix"`
		OldExpires int64  `json:"current_window_expires_unix"`
		NewPrimary *bool  `json:"new_primary_authorized"`
	}
	if llwrDecode(raw, &r) != nil || json.Unmarshal(raw, &v) != nil || json.Unmarshal(grant, &g) != nil {
		return p, errors.New("A1_RESET_ENCODING")
	}
	canonical, _ := json.Marshal(v)
	if len(expected) != 64 || digest(raw) != expected || !bytes.Equal(canonical, raw) || sequence < 1 || sequence > 2 || r.Sequence != int64(sequence) || r.Schema != "cec-dpos-b10-a1-execution-reset-v1" || r.Root != b10A1Root || r.Permit != permitSHA || r.Owner != digest(grant) || r.PreviousWork != p.Work || r.PreviousExpires != p.Expires ||
		g.Schema != "cec-a1-additional-execution-authority-v1" || g.Resets != 2 || g.Attempts != 10 || g.Work != 1500 || g.Cleanup != 300 || g.OldWork != p.Work || g.OldExpires != p.Expires || g.NewPrimary == nil || *g.NewPrimary ||
		r.NotBefore < p.NotBefore || r.Work <= r.NotBefore || r.Work-r.NotBefore > 1500 || r.Work <= p.Work || r.Expires-r.Work != 300 || now < r.NotBefore || now >= r.Work {
		return p, errors.New("A1_RESET_BINDING")
	}
	p.NotBefore, p.Work, p.Expires = r.NotBefore, r.Work, r.Expires
	return p, nil
}
func a1EffectiveExecutionPermit(raw []byte, permitSHA string, now int64) (a1H10Permit, error) {
	expected, reset := os.LookupEnv("CEC_B10_A1_EXECUTION_RESET_SHA256")
	if !reset {
		if _, ok := os.LookupEnv("CEC_B10_A1_EXECUTION_RESET_SEQUENCE"); ok {
			return a1H10Permit{}, errors.New("A1_UNSELECTED_RESET")
		}
		return a1ParseH10Permit(raw, now)
	}
	var untrusted a1H10Permit
	if json.Unmarshal(raw, &untrusted) != nil {
		return untrusted, errors.New("A1_RESET_ORIGINAL_ENCODING")
	}
	p, err := a1ParseH10Permit(raw, untrusted.NotBefore)
	if err != nil {
		return p, err
	}
	value := os.Getenv("CEC_B10_A1_EXECUTION_RESET_SEQUENCE")
	sequence, err := strconv.Atoi(value)
	if err != nil || sequence < 1 || sequence > 2 || strconv.Itoa(sequence) != value {
		return p, errors.New("A1_RESET_SEQUENCE")
	}
	resetRaw, err := a1ReadSupplement(filepath.Join(b10A1Root, fmt.Sprintf("execution-reset-%02d.json", sequence)))
	if err != nil {
		return p, err
	}
	grant, err := a1ReadSupplement(filepath.Join(filepath.Dir(b10A1Root), "additional-execution-authority-01.json"))
	if err != nil {
		return p, err
	}
	return a1ApplyExecutionReset(resetRaw, grant, expected, sequence, permitSHA, p, now)
}
func a1CorrectionSequence(value string) (int, error) {
	n, err := strconv.Atoi(value)
	if err != nil || n < 1 || n > 10 || strconv.Itoa(n) != value {
		return 0, errors.New("A1_CORRECTION_SEQUENCE")
	}
	return n, nil
}
func a1CheckH10Correction(raw []byte, expected, actual string, p a1H10Permit, permitSHA, pendingSHA string) error {
	var c a1H10Correction
	var value map[string]interface{}
	if llwrDecode(raw, &c) != nil || json.Unmarshal(raw, &value) != nil {
		return errors.New("A1_CORRECTION_ENCODING")
	}
	canonical, _ := json.Marshal(value)
	if len(expected) != 64 || digest(raw) != expected || !bytes.Equal(canonical, raw) || len(actual) != 40 || actual == p.Source ||
		c.Schema != "cec-dpos-b10-a1-h10-continuation-correction-v1" || c.Root != b10A1Root || c.Permit != permitSHA || c.Authority != p.Source || c.Executed != actual || c.Pending != pendingSHA || c.Work != p.Work || c.Expires != p.Expires {
		return errors.New("A1_CORRECTION_BINDING")
	}
	for _, v := range []string{actual, expected, pendingSHA} {
		for _, ch := range v {
			if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') {
				return errors.New("A1_CORRECTION_ID")
			}
		}
	}
	return nil
}
func b10A1HistoryInventory(root string, height int64) error {
	maximum := int64(64)
	if root == filepath.Join(b10A6WideRoot, "public") {
		maximum = 96
	}
	if height < 1 || height > maximum {
		return errors.New("A1_H10_HEIGHT")
	}
	rows, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	expected := map[string]bool{"engine-genesis.json": true, "native-roster.json": true, "blocks": true, "staking": true}
	if len(rows) != len(expected) {
		return errors.New("A1_H10_PUBLIC_NAMES")
	}
	for _, row := range rows {
		if !expected[row.Name()] {
			return errors.New("A1_H10_PUBLIC_NAMES")
		}
	}
	if b10A1PublicPageDirectory(filepath.Join(root, "staking")) != nil {
		return errors.New("A1_H10_STAKING_PATH")
	}
	// Same exact native inventory as the old reader, with the separately owned
	// authenticated public staking directory retained rather than hidden/deleted.
	expectedBlocks := map[string]bool{fmt.Sprintf("validators-%d.json", height+1): true}
	for h := int64(1); h <= height; h++ {
		for _, kind := range []string{"block", "commit", "validators"} {
			expectedBlocks[fmt.Sprintf("%s-%d.json", kind, h)] = true
		}
	}
	blocks, err := os.ReadDir(filepath.Join(root, "blocks"))
	if err != nil || len(blocks) != len(expectedBlocks) {
		return errors.New("A1_H10_BLOCK_NAMES")
	}
	for _, row := range blocks {
		if !expectedBlocks[row.Name()] {
			return errors.New("A1_H10_BLOCK_NAMES")
		}
		path := filepath.Join(root, "blocks", row.Name())
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.Mode().IsRegular() || (info.Mode().Perm() != 0400 && info.Mode().Perm() != 0600) || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || llwrCanonical(path, false) != nil {
			return errors.New("A1_H10_PUBLIC_METADATA")
		}
	}
	return nil
}
func b10A1ResumeH10(f *s03Fixture, raw []byte) (interface{}, error) {
	if f.root != filepath.Join(b10A1Root, "public") {
		return nil, errors.New("A1_H10_EXACT_ROOT")
	}
	var request b04ResumeRequest
	if llwrDecode(raw, &request) != nil {
		return nil, errors.New("A1_H10_REQUEST")
	}
	permit, err := a1ReadSupplement(filepath.Join(b10A1Root, "continuation-h10-01.json"))
	if err != nil {
		return nil, err
	}
	p, err := a1EffectiveExecutionPermit(permit, request.PermitSHA, time.Now().Unix())
	if err != nil {
		return nil, err
	}
	if digest(permit) != request.PermitSHA || p.Source != request.SourceCommit || p.Genesis != request.GenesisSHA || p.Tip != request.TipHash {
		return nil, errors.New("A1_H10_PERMIT_SELECTION")
	}
	actual := os.Getenv("CEC_B10_A1_CONTINUATION_SOURCE_COMMIT")
	correctionSHA := os.Getenv("CEC_B10_A1_H10_CORRECTION_SHA256")
	if actual != p.Source {
		sequenceValue, selected := os.LookupEnv("CEC_B10_A1_H10_CORRECTION_SEQUENCE")
		if !selected {
			sequenceValue = "1"
		}
		sequence, err := a1CorrectionSequence(sequenceValue)
		if err != nil {
			return nil, err
		}
		correction, err := a1ReadSupplement(filepath.Join(b10A1Root, fmt.Sprintf("continuation-h10-01-correction-%02d.json", sequence)))
		if err != nil {
			return nil, err
		}
		pending, err := a1ReadSupplement(filepath.Join(b10A1Root, "driver-decisions/0011-request.json"))
		if err != nil {
			return nil, err
		}
		var pendingValue map[string]interface{}
		if json.Unmarshal(raw, &pendingValue) != nil {
			return nil, errors.New("A1_CORRECTION_PENDING_ENCODING")
		}
		expectedPending, err := json.Marshal(pendingValue)
		if err != nil {
			return nil, err
		}
		expectedPending = append(expectedPending, '\n')
		if !bytes.Equal(pending, expectedPending) {
			return nil, errors.New("A1_CORRECTION_PENDING_BYTES")
		}
		if err := a1CheckH10Correction(correction, correctionSHA, actual, p, request.PermitSHA, digest(pending)); err != nil {
			return nil, err
		}
	} else if correctionSHA != "" {
		return nil, errors.New("A1_UNSELECTED_CORRECTION")
	}
	original, err := b05F1Read(filepath.Join(b10A1Root, "EXECUTION-STARTED.json"))
	if err != nil || digest(original) != p.Original {
		return nil, errors.New("A1_H10_ORIGINAL_RECEIPT")
	}
	authorization, err := b05F1Read(filepath.Join(b10A1Root, "authorization.json"))
	if err != nil || digest(authorization) != p.Authorization {
		return nil, errors.New("A1_H10_AUTHORIZATION")
	}
	if err := b10A1PreFinancialNamespaces(b10A1Root); err != nil {
		return nil, err
	}
	candidate := s03Fixture{root: f.root}
	result, err := b10P3ResumeSelectedExactPrefix(&candidate, raw, b10A1H10Prefix)
	if err != nil {
		candidate.clearKeys()
		return nil, err
	}
	if time.Now().Unix() >= p.Expires {
		candidate.clearKeys()
		return nil, errors.New("A1_SUPPLEMENT_EXPIRED_DURING_RESTORE")
	}
	candidate.a1WorkExpires = p.Work
	candidate.a1Expires = p.Expires
	*f = candidate
	result.(map[string]interface{})["permit_sha256"] = request.PermitSHA
	return result, nil
}

// Pure authority/namespace checks never open the retained original or sign.
func TestB10A1H10SupplementPure(t *testing.T) {
	now := int64(1794781000)
	p := a1H10Permit{Schema: "cec-dpos-b10-a1-h10-continuation-v1", Root: b10A1Root,
		Source: strings.Repeat("1", 40), Original: strings.Repeat("2", 64), Authorization: strings.Repeat("3", 64),
		Genesis: strings.Repeat("4", 64), Tip: strings.Repeat("5", 64), Profile: b10RetainedProfile, Height: 10,
		OriginalStarted: 1794778327, OriginalWork: 1794779827, OriginalExpires: 1794780127,
		NotBefore: now, Work: now + 1500, Expires: now + 1800, Maximum: 64, Fresh: 2, Originals: 12, Markers: 8, Handovers: 8}
	canonical := func(p a1H10Permit) []byte {
		raw, _ := json.Marshal(p)
		var v map[string]interface{}
		_ = json.Unmarshal(raw, &v)
		raw, _ = json.Marshal(v)
		return raw
	}
	grant, _ := json.Marshal(map[string]interface{}{"schema": "cec-a1-additional-execution-authority-v1", "deadline_resets_authorized": 2, "additional_run_attempts_authorized": 10, "per_reset_work_seconds": 1500, "per_reset_cleanup_seconds": 300, "current_window_work_expires_unix": p.Work, "current_window_expires_unix": p.Expires, "new_primary_authorized": false})
	reset := a1ExecutionReset{Schema: "cec-dpos-b10-a1-execution-reset-v1", Root: b10A1Root, Permit: strings.Repeat("6", 64), Owner: digest(grant), Sequence: 1, PreviousWork: p.Work, PreviousExpires: p.Expires, NotBefore: p.Work - 100, Work: p.Work + 1400, Expires: p.Work + 1700}
	resetBytes := func(r a1ExecutionReset) []byte {
		b, _ := json.Marshal(r)
		var v map[string]interface{}
		_ = json.Unmarshal(b, &v)
		b, _ = json.Marshal(v)
		return b
	}
	rb := resetBytes(reset)
	effective, err := a1ApplyExecutionReset(rb, grant, digest(rb), 1, reset.Permit, p, reset.NotBefore+1)
	if err != nil || effective.Work != reset.Work || effective.Expires != reset.Expires || effective.Source != p.Source || effective.OriginalWork != p.OriginalWork {
		t.Fatal("valid reset failed or changed original context", err)
	}
	for _, mutate := range []func(*a1ExecutionReset){func(r *a1ExecutionReset) { r.Work++ }, func(r *a1ExecutionReset) { r.Permit = strings.Repeat("9", 64) }, func(r *a1ExecutionReset) { r.PreviousExpires++ }, func(r *a1ExecutionReset) { r.Sequence = 2 }, func(r *a1ExecutionReset) { r.Owner = strings.Repeat("9", 64) }} {
		bad := reset
		mutate(&bad)
		b := resetBytes(bad)
		if _, err := a1ApplyExecutionReset(b, grant, digest(b), 1, reset.Permit, p, reset.NotBefore+1); err == nil {
			t.Fatal("changed reset accepted")
		}
	}
	for _, at := range []int64{reset.NotBefore - 1, reset.Work, reset.Expires} {
		if _, err := a1ApplyExecutionReset(rb, grant, digest(rb), 1, reset.Permit, p, at); err == nil {
			t.Fatal("reset outside window accepted")
		}
	}
	if _, err := a1ApplyExecutionReset(rb, grant, strings.Repeat("0", 64), 1, reset.Permit, p, reset.NotBefore+1); err == nil {
		t.Fatal("unpinned reset accepted")
	}
	if _, err := a1ApplyExecutionReset(rb, grant, digest(rb), 3, reset.Permit, p, reset.NotBefore+1); err == nil {
		t.Fatal("ungranted reset sequence accepted")
	}
	c := a1H10Correction{Schema: "cec-dpos-b10-a1-h10-continuation-correction-v1", Root: b10A1Root,
		Permit: strings.Repeat("6", 64), Authority: p.Source, Executed: strings.Repeat("7", 40), Pending: strings.Repeat("8", 64), Work: p.Work, Expires: p.Expires}
	correctionBytes := func(c a1H10Correction) []byte {
		b, _ := json.Marshal(c)
		var v map[string]interface{}
		_ = json.Unmarshal(b, &v)
		b, _ = json.Marshal(v)
		return b
	}
	cb := correctionBytes(c)
	if err := a1CheckH10Correction(cb, digest(cb), c.Executed, p, c.Permit, c.Pending); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*a1H10Correction){func(c *a1H10Correction) { c.Work++ }, func(c *a1H10Correction) { c.Expires++ }, func(c *a1H10Correction) { c.Executed = p.Source }, func(c *a1H10Correction) { c.Authority = strings.Repeat("9", 40) }, func(c *a1H10Correction) { c.Pending = strings.Repeat("9", 64) }, func(c *a1H10Correction) { c.Permit = strings.Repeat("9", 64) }} {
		bad := c
		mutate(&bad)
		b := correctionBytes(bad)
		if err := a1CheckH10Correction(b, digest(b), c.Executed, p, c.Permit, c.Pending); err == nil {
			t.Fatal("changed correction accepted")
		}
	}
	if err := a1CheckH10Correction(cb, strings.Repeat("0", 64), c.Executed, p, c.Permit, c.Pending); err == nil {
		t.Fatal("unpinned correction accepted")
	}
	pageParent := t.TempDir()
	if err := os.Chmod(pageParent, 0700); err != nil {
		t.Fatal(err)
	}
	page := filepath.Join(pageParent, "staking")
	if err := os.Mkdir(page, 0775); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(page, 0775); err != nil {
		t.Fatal(err)
	}
	if err := b10A1PublicPageDirectory(page); err != nil {
		t.Fatal("normal public page mode refused", err)
	}
	if err := os.Chmod(page, 0777); err != nil {
		t.Fatal(err)
	}
	if err := b10A1PublicPageDirectory(page); err == nil {
		t.Fatal("world-writable public page accepted")
	}
	if err := os.Chmod(page, 0775); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(pageParent, "alias")
	if err := os.Symlink(page, alias); err != nil {
		t.Fatal(err)
	}
	if err := b10A1PublicPageDirectory(alias); err == nil {
		t.Fatal("symlink public page accepted")
	}
	if err := os.Chmod(pageParent, 0775); err != nil {
		t.Fatal(err)
	}
	if err := b10A1PublicPageDirectory(page); err == nil {
		t.Fatal("nonprivate parent accepted")
	}
	for _, value := range []string{"1", "2", "10"} {
		if _, err := a1CorrectionSequence(value); err != nil {
			t.Fatal(err)
		}
	}
	for _, value := range []string{"", "0", "11", "01", "+1", " 1", "1 ", "-1"} {
		if _, err := a1CorrectionSequence(value); err == nil {
			t.Fatal("noncanonical correction sequence accepted", value)
		}
	}
	inventory := t.TempDir()
	if err := os.Chmod(inventory, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"blocks", "staking"} {
		if err := os.Mkdir(filepath.Join(inventory, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"engine-genesis.json", "native-roster.json"} {
		if err := os.WriteFile(filepath.Join(inventory, name), []byte("public"), 0400); err != nil {
			t.Fatal(err)
		}
	}
	for h := 1; h <= 11; h++ {
		for _, kind := range []string{"block", "commit", "validators"} {
			if h == 11 && kind != "validators" {
				continue
			}
			if err := os.WriteFile(filepath.Join(inventory, "blocks", fmt.Sprintf("%s-%d.json", kind, h)), []byte("public"), 0400); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := b10A1HistoryInventory(inventory, 10); err != nil {
		t.Fatal("actual31-file native shape refused", err)
	}
	if err := os.WriteFile(filepath.Join(inventory, "blocks", "manifest.json"), []byte("unselected"), 0400); err != nil {
		t.Fatal(err)
	}
	if err := b10A1HistoryInventory(inventory, 10); err == nil {
		t.Fatal("extra native file accepted")
	}
	raw := canonical(p)
	if _, err := a1ParseH10Permit(raw, now); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*a1H10Permit){
		func(p *a1H10Permit) { p.Root += "-other" }, func(p *a1H10Permit) { p.Source = strings.Repeat("0", 40) },
		func(p *a1H10Permit) { p.Height = 11 }, func(p *a1H10Permit) { p.Work++ }, func(p *a1H10Permit) { p.Expires++ },
		func(p *a1H10Permit) { p.OriginalWork++ }, func(p *a1H10Permit) { p.Fresh++ }, func(p *a1H10Permit) { p.Handovers++ },
	} {
		bad := p
		mutate(&bad)
		if _, err := a1ParseH10Permit(canonical(bad), now); err == nil {
			t.Fatal("unselected permit accepted")
		}
	}
	for _, at := range []int64{now - 1, p.Expires} {
		if _, err := a1ParseH10Permit(raw, at); err == nil {
			t.Fatal("expired/not-yet-valid permit accepted")
		}
	}
	if _, err := a1ParseH10Permit(append(raw, '\n'), now); err == nil {
		t.Fatal("noncanonical permit accepted")
	}
	expired := s03Fixture{a1WorkExpires: time.Now().Unix() - 1}
	if _, err := s07Block(&expired, []byte(`{}`)); err == nil || err.Error() != "A1_SUPPLEMENT_WORK_EXPIRED" {
		t.Fatal("expired block did not refuse at its owning deadline", err)
	}
	f := s03Fixture{root: filepath.Join(t.TempDir(), "public")}
	if _, err := b10A1ResumeH10(&f, []byte(`{}`)); err == nil || f.keys != nil {
		t.Fatal("foreign root accepted")
	}
	root := t.TempDir()
	for _, n := range []string{"requests", "controls", "custody"} {
		if err := os.Mkdir(filepath.Join(root, n), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := b10A1PreFinancialNamespaces(root); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "custody/target-output.opening"), []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := b10A1PreFinancialNamespaces(root); err == nil {
		t.Fatal("financial opening accepted")
	}
}

// Keep the existing construction for every old fixture. The A1 supplement adds
// a real host-clock gate at each native signature, including successor LastCommit.
func b10A1DeadlineCommit(f *s03Fixture, height int64, id types.BlockID, roster *types.ValidatorSet, timestamp time.Time) (*types.Commit, error) {
	if f.a1WorkExpires == 0 {
		return llwrCommit(f.genesis.ChainID, height, id, roster, f.keys, timestamp)
	}
	commit := &types.Commit{Height: height, Round: 0, BlockID: id, Signatures: make([]types.CommitSig, len(roster.Validators))}
	for i, v := range roster.Validators {
		key, ok := f.keys[string(v.Address)]
		if !ok {
			return nil, errors.New("A1_NATIVE_KEY_MISSING")
		}
		vote := &types.Vote{Type: cmtproto.PrecommitType, Height: height, Round: 0, BlockID: id, Timestamp: timestamp, ValidatorAddress: v.Address, ValidatorIndex: int32(i)}
		message := types.VoteSignBytes(f.genesis.ChainID, vote.ToProto())
		if time.Now().Unix() >= f.a1WorkExpires {
			return nil, errors.New("A1_SUPPLEMENT_WORK_EXPIRED")
		}
		signature, err := key.Sign(message)
		if err != nil {
			return nil, err
		}
		vote.Signature = signature
		commit.Signatures[i] = vote.CommitSig()
	}
	if roster.VerifyCommit(f.genesis.ChainID, id, height, commit) != nil {
		return nil, errors.New("A1_CONSTRUCTED_COMMIT_REJECTED")
	}
	return commit, nil
}

var b10A1H22Prefix = b10P3PrefixSelection{b10A1Root, "resume_b10_a1_h22_tail", "same-b10-a1-retained-01-h22-tail", b10RetainedSchema, b10RetainedProfile}

type a1H22Permit struct {
	Schema    string `json:"schema"`
	Root      string `json:"run_root"`
	Source    string `json:"source_commit"`
	Original  string `json:"original_h10_permit_sha256"`
	Reset     string `json:"execution_reset_sha256"`
	Genesis   string `json:"engine_genesis_sha256"`
	Tip       string `json:"tip_block_hash_hex"`
	State     string `json:"state_hash_hex"`
	Profile   string `json:"local_profile_hex"`
	Target    string `json:"target_tx_hex"`
	Receipt   string `json:"target_receipt_sha256"`
	Height    uint64 `json:"height"`
	NotBefore int64  `json:"not_before_unix"`
	Work      int64  `json:"work_expires_unix"`
	Expires   int64  `json:"expires_unix"`
	Maximum   uint64 `json:"max_native_height"`
	Fresh     uint64 `json:"max_fresh_work"`
	Originals uint64 `json:"max_originals"`
	Markers   uint64 `json:"max_admission_markers"`
	Handovers uint64 `json:"max_handovers"`
}

func a1ParseH22Permit(raw []byte, now int64) (a1H22Permit, error) {
	var p a1H22Permit
	var v map[string]interface{}
	if llwrDecode(raw, &p) != nil || json.Unmarshal(raw, &v) != nil {
		return p, errors.New("A1_H22_PERMIT_ENCODING")
	}
	canonical, _ := json.Marshal(v)
	if !bytes.Equal(canonical, raw) || p.Schema != "cec-dpos-b10-a1-h22-continuation-v1" || p.Root != b10A1Root || p.Profile != b10RetainedProfile || p.Height != 22 || p.Maximum != 64 || p.Fresh != 2 || p.Originals != 12 || p.Markers != 8 || p.Handovers != 8 || p.NotBefore < 1794786221 || p.Work <= p.NotBefore || p.Work-p.NotBefore > 1500 || p.Expires-p.Work != 300 || now < p.NotBefore || now >= p.Work {
		return p, errors.New("A1_H22_PERMIT_BINDING")
	}
	for _, v := range []string{p.Original, p.Reset, p.Genesis, p.Tip, p.State, p.Profile, p.Target, p.Receipt} {
		if len(v) != 64 || strings.Trim(v, "0") == "" {
			return p, errors.New("A1_H22_PERMIT_ID")
		}
		for _, c := range v {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return p, errors.New("A1_H22_PERMIT_ID")
			}
		}
	}
	if len(p.Source) != 40 || strings.Trim(p.Source, "0") == "" {
		return p, errors.New("A1_H22_SOURCE")
	}
	for _, c := range p.Source {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return p, errors.New("A1_H22_SOURCE")
		}
	}
	return p, nil
}
func b10A1H22Namespaces(root string) error {
	for _, name := range []string{"owner", "claimant", "requests", "controls"} {
		if b05F1Private(filepath.Join(root, name), true) != nil {
			return errors.New("A1_H22_OWNING_NAMESPACE")
		}
	}
	if _, err := b05F1Read(filepath.Join(root, "requests/target.receipt")); err != nil {
		return err
	}
	return nil
}
func b10A1PriorH10Restore(raw, response []byte, f *s03Fixture) error {
	original, err := a1ReadSupplement(filepath.Join(b10A1Root, "continuation-h10-01.json"))
	if err != nil {
		return err
	}
	return a1CheckPriorH10Restore(raw, response, original, f)
}
func a1CheckPriorH10Restore(raw, response, original []byte, f *s03Fixture) error {
	var v a1H10Permit
	if json.Unmarshal(original, &v) != nil {
		return errors.New("A1_H22_ORIGINAL_PERMIT")
	}
	p, err := a1ParseH10Permit(original, v.NotBefore)
	if err != nil {
		return err
	}
	var request b04ResumeRequest
	var result struct {
		Op         string `json:"op"`
		Height     int64  `json:"height"`
		Genesis    string `json:"genesis_sha256"`
		Tip        string `json:"block_hash_hex"`
		Signatures *int   `json:"new_signatures"`
		Permit     string `json:"permit_sha256"`
	}
	if llwrDecode(raw, &request) != nil || llwrDecode(response, &result) != nil || request.Op != b10A1H10Prefix.operation || request.Purpose != b10A1H10Prefix.purpose || request.Height != 10 || request.GenesisSHA != f.genesisSHA || request.TipHash != hex.EncodeToString(f.previousID.Hash) || request.PermitSHA != digest(original) || request.SourceCommit != p.Source || result.Op != request.Op || result.Height != 10 || result.Genesis != request.GenesisSHA || result.Tip != request.TipHash || result.Permit != request.PermitSHA || result.Signatures == nil || *result.Signatures != 0 {
		return errors.New("A1_H22_PRIOR_RESTORE")
	}
	return nil
}
func a1CheckH22Correction(raw []byte, expected, actual string, p a1H22Permit, permitSHA, pendingSHA string) error {
	var c a1H10Correction
	var v map[string]interface{}
	if llwrDecode(raw, &c) != nil || json.Unmarshal(raw, &v) != nil {
		return errors.New("A1_H22_CORRECTION_ENCODING")
	}
	canonical, _ := json.Marshal(v)
	if len(expected) != 64 || digest(raw) != expected || !bytes.Equal(canonical, raw) || len(actual) != 40 || actual == p.Source || c.Schema != "cec-dpos-b10-a1-h22-continuation-correction-v1" || c.Root != b10A1Root || c.Permit != permitSHA || c.Authority != p.Source || c.Executed != actual || c.Pending != pendingSHA || c.Work != p.Work || c.Expires != p.Expires {
		return errors.New("A1_H22_CORRECTION_BINDING")
	}
	for _, ch := range actual {
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') {
			return errors.New("A1_H22_CORRECTION_SOURCE")
		}
	}
	return nil
}
func b10A1ResumeH22(f *s03Fixture, raw []byte) (interface{}, error) {
	if f.root != filepath.Join(b10A1Root, "public") {
		return nil, errors.New("A1_H22_EXACT_ROOT")
	}
	var request b04ResumeRequest
	if llwrDecode(raw, &request) != nil {
		return nil, errors.New("A1_H22_REQUEST")
	}
	permit, err := a1ReadSupplement(filepath.Join(b10A1Root, "continuation-h22-01.json"))
	if err != nil {
		return nil, err
	}
	p, err := a1ParseH22Permit(permit, time.Now().Unix())
	if err != nil {
		return nil, err
	}
	if digest(permit) != request.PermitSHA || p.Source != request.SourceCommit || p.Genesis != request.GenesisSHA || p.Tip != request.TipHash {
		return nil, errors.New("A1_H22_SELECTION")
	}
	actual := os.Getenv("CEC_B10_A1_CONTINUATION_SOURCE_COMMIT")
	correctionSHA := os.Getenv("CEC_B10_A1_H22_CORRECTION_SHA256")
	if actual != p.Source {
		value, selected := os.LookupEnv("CEC_B10_A1_H22_CORRECTION_SEQUENCE")
		if !selected {
			value = "1"
		}
		sequence, err := a1CorrectionSequence(value)
		if err != nil {
			return nil, err
		}
		correction, err := a1ReadSupplement(filepath.Join(b10A1Root, fmt.Sprintf("continuation-h22-01-correction-%02d.json", sequence)))
		if err != nil {
			return nil, err
		}
		pending, err := a1ReadSupplement(filepath.Join(b10A1Root, "driver-decisions/0024-request.json"))
		if err != nil {
			return nil, err
		}
		var v map[string]interface{}
		if json.Unmarshal(raw, &v) != nil {
			return nil, errors.New("A1_H22_PENDING_ENCODING")
		}
		canonical, _ := json.Marshal(v)
		canonical = append(canonical, '\n')
		if !bytes.Equal(pending, canonical) {
			return nil, errors.New("A1_H22_PENDING_BYTES")
		}
		if err := a1CheckH22Correction(correction, correctionSHA, actual, p, request.PermitSHA, digest(pending)); err != nil {
			return nil, err
		}
	} else if correctionSHA != "" {
		return nil, errors.New("A1_H22_UNSELECTED_CORRECTION")
	}
	original, err := a1ReadSupplement(filepath.Join(b10A1Root, "continuation-h10-01.json"))
	if err != nil {
		return nil, err
	}
	effective, err := a1EffectiveExecutionPermit(original, p.Original, time.Now().Unix())
	if err != nil {
		return nil, err
	}
	if digest(original) != p.Original || p.Reset != os.Getenv("CEC_B10_A1_EXECUTION_RESET_SHA256") || effective.NotBefore != p.NotBefore || effective.Work != p.Work || effective.Expires != p.Expires || effective.Genesis != p.Genesis {
		return nil, errors.New("A1_H22_EXECUTION_BINDING")
	}
	receipt, err := b05F1Read(filepath.Join(b10A1Root, "requests/target.receipt"))
	if err != nil || digest(receipt) != p.Receipt {
		return nil, errors.New("A1_H22_RECEIPT")
	}
	if err := b10A1H22Namespaces(b10A1Root); err != nil {
		return nil, err
	}
	candidate := s03Fixture{root: f.root}
	result, err := b10P3ResumeSelectedExactPrefix(&candidate, raw, b10A1H22Prefix)
	if err != nil {
		candidate.clearKeys()
		return nil, err
	}
	if time.Now().Unix() >= p.Expires {
		candidate.clearKeys()
		return nil, errors.New("A1_H22_EXPIRED_DURING_RESTORE")
	}
	candidate.a1WorkExpires, candidate.a1Expires = p.Work, p.Expires
	if err := b10A1CheckRetainedSelection(&candidate, b10A1SegmentBlocks); err != nil {
		candidate.clearKeys()
		return nil, err
	}
	*f = candidate
	result.(map[string]interface{})["permit_sha256"] = request.PermitSHA
	return result, nil
}

func TestB10A1H22SupplementPure(t *testing.T) {
	p := a1H22Permit{Schema: "cec-dpos-b10-a1-h22-continuation-v1", Root: b10A1Root, Source: strings.Repeat("1", 40), Original: strings.Repeat("2", 64), Reset: strings.Repeat("3", 64), Genesis: strings.Repeat("4", 64), Tip: strings.Repeat("5", 64), State: strings.Repeat("6", 64), Profile: b10RetainedProfile, Target: strings.Repeat("7", 64), Receipt: strings.Repeat("8", 64), Height: 22, NotBefore: 1794786359, Work: 1794787859, Expires: 1794788159, Maximum: 64, Fresh: 2, Originals: 12, Markers: 8, Handovers: 8}
	canonical := func(p a1H22Permit) []byte {
		b, _ := json.Marshal(p)
		var v map[string]interface{}
		_ = json.Unmarshal(b, &v)
		b, _ = json.Marshal(v)
		return b
	}
	correction := a1H10Correction{Schema: "cec-dpos-b10-a1-h22-continuation-correction-v1", Root: b10A1Root, Permit: strings.Repeat("c", 64), Authority: p.Source, Executed: strings.Repeat("d", 40), Pending: strings.Repeat("e", 64), Work: p.Work, Expires: p.Expires}
	correctionBytes := func(c a1H10Correction) []byte {
		b, _ := json.Marshal(c)
		var v map[string]interface{}
		_ = json.Unmarshal(b, &v)
		b, _ = json.Marshal(v)
		return b
	}
	cb := correctionBytes(correction)
	if err := a1CheckH22Correction(cb, digest(cb), correction.Executed, p, correction.Permit, correction.Pending); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*a1H10Correction){func(c *a1H10Correction) { c.Authority = c.Executed }, func(c *a1H10Correction) { c.Pending = strings.Repeat("f", 64) }, func(c *a1H10Correction) { c.Work++ }, func(c *a1H10Correction) { c.Expires++ }, func(c *a1H10Correction) { c.Permit = strings.Repeat("f", 64) }} {
		bad := correction
		mutate(&bad)
		b := correctionBytes(bad)
		if err := a1CheckH22Correction(b, digest(b), correction.Executed, p, correction.Permit, correction.Pending); err == nil {
			t.Fatal("changed H22 correction accepted")
		}
	}
	if err := a1CheckH22Correction(cb, strings.Repeat("0", 64), correction.Executed, p, correction.Permit, correction.Pending); err == nil {
		t.Fatal("unpinned H22 correction accepted")
	}
	raw := canonical(p)
	if _, err := a1ParseH22Permit(raw, p.NotBefore+1); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*a1H22Permit){func(p *a1H22Permit) { p.Height = 10 }, func(p *a1H22Permit) { p.Root += "-other" }, func(p *a1H22Permit) { p.Work++ }, func(p *a1H22Permit) { p.Expires++ }, func(p *a1H22Permit) { p.Fresh++ }, func(p *a1H22Permit) { p.State = strings.Repeat("0", 64) }} {
		bad := p
		mutate(&bad)
		if _, err := a1ParseH22Permit(canonical(bad), p.NotBefore+1); err == nil {
			t.Fatal("unselected H22 permit accepted")
		}
	}
	for _, at := range []int64{p.NotBefore - 1, p.Work, p.Expires} {
		if _, err := a1ParseH22Permit(raw, at); err == nil {
			t.Fatal("out-of-window H22 permit accepted")
		}
	}
	f := s03Fixture{root: filepath.Join(t.TempDir(), "public")}
	if _, err := b10A1ResumeH22(&f, []byte(`{}`)); err == nil || f.keys != nil {
		t.Fatal("foreign H22 root accepted")
	}
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"blocks", "staking", "owner", "claimant", "requests", "controls", "custody"} {
		if err := os.Mkdir(filepath.Join(root, n), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []string{"engine-genesis.json", "native-roster.json", "requests/target.receipt"} {
		if err := os.WriteFile(filepath.Join(root, n), []byte("retained"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	custodyNames := []string{"finalizer.seed", "issuer.seed", "target-owner.seed", "bond.secret", "unused-successor.seed", "owner.seed", "network.id"}
	for i := 0; i < 4; i++ {
		custodyNames = append(custodyNames, fmt.Sprintf("native-%d.seed", i), fmt.Sprintf("operator-%d.seed", i))
	}
	for _, name := range custodyNames {
		if err := os.WriteFile(filepath.Join(root, "custody", name), bytes.Repeat([]byte{1}, 32), 0600); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := os.ReadDir(filepath.Join(root, "custody"))
	if err != nil || len(rows) != 15 {
		t.Fatal("actual A1 native15-file custody shape", err)
	}
	if _, err := os.Lstat(filepath.Join(root, "custody/target-output.opening")); !os.IsNotExist(err) {
		t.Fatal("test invented plaintext opening")
	}
	if err := b10A1H22Namespaces(root); err != nil {
		t.Fatal(err)
	}
	for h := 1; h <= 23; h++ {
		for _, kind := range []string{"block", "commit", "validators"} {
			if h == 23 && kind != "validators" {
				continue
			}
			if err := os.WriteFile(filepath.Join(root, "blocks", fmt.Sprintf("%s-%d.json", kind, h)), []byte("retained"), 0400); err != nil {
				t.Fatal(err)
			}
		}
	}
	// History inventory has exactly the public four names, not wallet namespaces.
	public := filepath.Join(root, "public")
	if err := os.Mkdir(public, 0700); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"blocks", "staking", "engine-genesis.json", "native-roster.json"} {
		if err := os.Rename(filepath.Join(root, n), filepath.Join(public, n)); err != nil {
			t.Fatal(err)
		}
	}
	if err := b10A1HistoryInventory(public, 22); err != nil {
		t.Fatal("normal67-file H22 native inventory refused", err)
	}
	if err := os.WriteFile(filepath.Join(public, "blocks", "manifest.json"), []byte("unexpected"), 0400); err != nil {
		t.Fatal(err)
	}
	if err := b10A1HistoryInventory(public, 22); err == nil {
		t.Fatal("extra H22 file accepted")
	}
}

// Exercise the actual named Comet HexBytes type, whose Formatter emits uppercase
// even for %x. The retained protocol uses lowercase canonical hex throughout.
func TestB10A1H22PriorRestoreCanonicalHash(t *testing.T) {
	f := s03Fixture{genesisSHA: strings.Repeat("b", 64), previousID: types.BlockID{Hash: bytes.Repeat([]byte{0xe6}, 32)}}
	tip := hex.EncodeToString(f.previousID.Hash)
	if fmt.Sprintf("%x", f.previousID.Hash) != strings.ToUpper(tip) || fmt.Sprintf("%x", f.previousID.Hash) == tip {
		t.Fatal("test did not exercise the pinned Comet HexBytes Formatter")
	}
	p := a1H10Permit{Schema: "cec-dpos-b10-a1-h10-continuation-v1", Root: b10A1Root, Source: strings.Repeat("a", 40), Original: strings.Repeat("c", 64), Authorization: strings.Repeat("d", 64), Genesis: f.genesisSHA, Tip: tip, Profile: b10RetainedProfile, Height: 10, OriginalStarted: 1794778327, OriginalWork: 1794779827, OriginalExpires: 1794780127, NotBefore: 1794781000, Work: 1794782500, Expires: 1794782800, Maximum: 64, Fresh: 2, Originals: 12, Markers: 8, Handovers: 8}
	original, _ := json.Marshal(p)
	var v map[string]interface{}
	_ = json.Unmarshal(original, &v)
	original, _ = json.Marshal(v)
	request := b04ResumeRequest{Op: b10A1H10Prefix.operation, Purpose: b10A1H10Prefix.purpose, Height: 10, GenesisSHA: f.genesisSHA, TipHash: tip, PermitSHA: digest(original), SourceCommit: p.Source}
	raw, _ := json.Marshal(request)
	response, _ := json.Marshal(map[string]interface{}{"op": request.Op, "height": 10, "genesis_sha256": f.genesisSHA, "block_hash_hex": tip, "new_signatures": 0, "permit_sha256": request.PermitSHA})
	if err := a1CheckPriorH10Restore(raw, response, original, &f); err != nil {
		t.Fatal("exact prior zero-sign restore refused", err)
	}
	request.TipHash = fmt.Sprintf("%x", f.previousID.Hash)
	bad, _ := json.Marshal(request)
	if err := a1CheckPriorH10Restore(bad, response, original, &f); err == nil {
		t.Fatal("formatter-dependent tip accepted")
	}
}
