package main

// The B04 test producer resumes one complete retained prefix. Reconciliation
// reads original custody and every original decision; it never signs or writes.
import (
	"bytes"
	stded "crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/types"
)

const b04ResumeRoot = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b04/financial-01/native"
const b10P7ResumeRoot = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p7/lifetime-01"
const b10P7ResumePurpose = "same-b10-p7-lifetime-01-complete-prefix"
const b10P6ResumeRoot = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p6/integrated-01"
const b10P6ResumePurpose = "same-b10-p6-integrated-01-complete-prefix"
const b10P5ResumeRoot = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p5/native-swap-01"
const b10P5ResumePurpose = "same-b10-p5-native-swap-01-complete-prefix"
const b10P4ResumeRoot = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p4/conditional-01"
const b10P4ResumePurpose = "same-b10-p4-conditional-01-complete-prefix"
const b10P3ResumeRoot = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p3/supply-vesting-01"
const b10P3F1ResumeRoot = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p3/supply-vesting-02"
const b10P3F1ResumePurpose = "same-b10-p3-supply-vesting-02-f1-complete-prefix"
const b10P3ResumePurpose = "same-b10-p3-supply-vesting-01-complete-prefix"
const b10P3ResumeMaximumHeight int64 = 32
const b04ResumePurpose = "same-b04-financial-01-complete-prefix"
const b04SurvivingPurpose = "same-b04-financial-01-surviving-prefix"

// A typed exact selection keeps the retained v1 and fresh F1 prefixes separate.
// This is not a profile fallback or a retained-state conversion.
type b10P3PrefixSelection struct{ root, operation, purpose, schema, profile string }

var b10P7Prefix = b10P3PrefixSelection{b10P7ResumeRoot, "resume_b10_p7_exact_prefix", b10P7ResumePurpose, b10LifetimeSchema, b10LifetimeProfile}
var b10P6Prefix = b10P3PrefixSelection{b10P6ResumeRoot, "resume_b10_p6_exact_prefix", b10P6ResumePurpose, b10IntegratedSchema, b10IntegratedProfile}
var b10P5Prefix = b10P3PrefixSelection{b10P5ResumeRoot, "resume_b10_p5_exact_prefix", b10P5ResumePurpose, b10SwapLocalSchema, b10SwapLocalProfile}
var b10P4Prefix = b10P3PrefixSelection{b10P4ResumeRoot, "resume_b10_p4_exact_prefix", b10P4ResumePurpose, b10ConditionalLocalSchema, b10ConditionalLocalProfile}
var b10P3V1Prefix = b10P3PrefixSelection{b10P3ResumeRoot, "resume_b10_p3_exact_prefix", b10P3ResumePurpose, b10SupplyVestingLocalSchema, b10SupplyVestingLocalProfile}
var b10P3F1Prefix = b10P3PrefixSelection{b10P3F1ResumeRoot, "resume_b10_p3_f1_exact_prefix", b10P3F1ResumePurpose, b10SupplyVestingF1LocalSchema, b10SupplyVestingF1LocalProfile}

// The externally dispatched producer binds its P6 primary before init can
// create public files or load signer seeds. Direct component tests use fresh
// temporary roots and exercise the same retained-prefix reader separately.
func b10P6FixtureInitRoot(root string, raw []byte) error {
	var init struct {
		AppStateHex string `json:"app_state_hex"`
	}
	if json.Unmarshal(raw, &init) != nil {
		return errors.New("B10_P6_INIT_SHAPE")
	}
	app, err := hex.DecodeString(init.AppStateHex)
	if err != nil {
		return nil
	} // The ordinary init decoder owns malformed input.
	descriptor, err := readNativeDescriptorSelection(&types.GenesisDoc{AppState: app})
	if (root == filepath.Join(b10A6V2Root, "public") || root == filepath.Join(b10A6WideRoot, "public") || root == filepath.Join(b10A6EnrollmentRoot, "public") || root == filepath.Join(b10A6V3Root, "public") || root == filepath.Join(b10A6V4Root, "public") || root == filepath.Join(b10A6V5Root, "public") || root == filepath.Join(b10A6V6Root, "public")) && (err != nil || descriptor.Schema != b10A6V2Schema || descriptor.Staking.Profile != b10A6V2Profile) {
		return errors.New("B10_A6_V2_EXACT_INIT_SELECTION")
	}
	if (root == filepath.Join(b10A2Root, "public") || root == filepath.Join(b10A3Root, "public") || root == filepath.Join(b10A4Root, "public") || root == filepath.Join(b10A5Root, "public") || root == filepath.Join(b10A6Root, "public")) && (err != nil || descriptor.Schema != b10RetainedSchema || descriptor.Staking.Profile != b10RetainedProfile) {
		return errors.New("B10_A2_EXACT_INIT_SELECTION")
	}
	if err != nil {
		return nil
	}
	if descriptor.Schema == b10IntegratedSchema || descriptor.Staking.Profile == b10IntegratedProfile {
		if descriptor.Schema != b10IntegratedSchema || descriptor.Staking.Profile != b10IntegratedProfile || root != filepath.Join(b10P6ResumeRoot, "public") {
			return errors.New("B10_P6_EXACT_INIT_SELECTION")
		}
	}
	if descriptor.Schema == b10A6V2Schema || descriptor.Staking.Profile == b10A6V2Profile {
		if descriptor.Schema != b10A6V2Schema || descriptor.Staking.Profile != b10A6V2Profile || (root != filepath.Join(b10A6V2Root, "public") && root != filepath.Join(b10A6WideRoot, "public") && root != filepath.Join(b10A6EnrollmentRoot, "public") && root != filepath.Join(b10A6V3Root, "public") && root != filepath.Join(b10A6V4Root, "public") && root != filepath.Join(b10A6V5Root, "public") && root != filepath.Join(b10A6V6Root, "public")) {
			return errors.New("B10_A6_V2_EXACT_INIT_SELECTION")
		}
	}
	if descriptor.Schema == b10RetainedSchema || descriptor.Staking.Profile == b10RetainedProfile {
		if descriptor.Schema != b10RetainedSchema || descriptor.Staking.Profile != b10RetainedProfile || (root != filepath.Join(b10A1Root, "public") && root != filepath.Join(b10A2Root, "public") && root != filepath.Join(b10A3Root, "public") && root != filepath.Join(b10A4Root, "public") && root != filepath.Join(b10A5Root, "public") && root != filepath.Join(b10A6Root, "public")) {
			return errors.New("B10_A1_EXACT_INIT_SELECTION")
		}
	}
	if descriptor.Schema == b10LifetimeSchema || descriptor.Staking.Profile == b10LifetimeProfile {
		if descriptor.Schema != b10LifetimeSchema || descriptor.Staking.Profile != b10LifetimeProfile || root != filepath.Join(b10P7ResumeRoot, "public") {
			return errors.New("B10_P7_EXACT_INIT_SELECTION")
		}
	}
	return nil
}

func TestB10P6FixtureInitExactRoot(t *testing.T) {
	descriptor, _ := json.Marshal(map[string]interface{}{"schema_version": b10IntegratedSchema, "staking": map[string]string{"local_profile_hex": b10IntegratedProfile}})
	app, _ := json.Marshal(map[string]string{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(descriptor)})
	raw, _ := json.Marshal(map[string]string{"app_state_hex": hex.EncodeToString(app)})
	if b10P6FixtureInitRoot(filepath.Join(b10P6ResumeRoot, "public"), raw) != nil {
		t.Fatal("exact P6 primary refused")
	}
	if b10P6FixtureInitRoot(t.TempDir(), raw) == nil {
		t.Fatal("P6 foreign primary accepted")
	}
}

type b04ResumeRequest struct {
	Op           string `json:"op"`
	Purpose      string `json:"purpose"`
	Height       int64  `json:"height"`
	GenesisSHA   string `json:"genesis_sha256"`
	TipHash      string `json:"tip_block_hash_hex"`
	PermitSHA    string `json:"permit_sha256,omitempty"`
	SourceCommit string `json:"source_commit,omitempty"`
}

// Only this exact selected root is externally dispatched. The shared reader
// below verifies complete original duties and performs no initialization/signing.
func b10P7ResumeExactPrefix(f *s03Fixture, raw []byte) (interface{}, error) {
	return b10P3ResumeSelectedExactPrefix(f, raw, b10P7Prefix)
}
func b10P6ResumeExactPrefix(f *s03Fixture, raw []byte) (interface{}, error) {
	return b10P3ResumeSelectedExactPrefix(f, raw, b10P6Prefix)
}
func b10P5ResumeExactPrefix(f *s03Fixture, raw []byte) (interface{}, error) {
	return b10P3ResumeSelectedExactPrefix(f, raw, b10P5Prefix)
}
func b10P4ResumeExactPrefix(f *s03Fixture, raw []byte) (interface{}, error) {
	return b10P3ResumeSelectedExactPrefix(f, raw, b10P4Prefix)
}
func b10P3ResumeExactPrefix(f *s03Fixture, raw []byte) (interface{}, error) {
	return b10P3ResumeSelectedExactPrefix(f, raw, b10P3V1Prefix)
}
func b10P3F1ResumeExactPrefix(f *s03Fixture, raw []byte) (interface{}, error) {
	return b10P3ResumeSelectedExactPrefix(f, raw, b10P3F1Prefix)
}
func b10P3ResumeSelectedExactPrefix(f *s03Fixture, raw []byte, selection b10P3PrefixSelection) (interface{}, error) {
	if f.root != filepath.Join(selection.root, "public") {
		return nil, errors.New("B10_P3_EXACT_ROOT")
	}
	return b04ReconcilePrefixSelection(f, raw, false, &selection)
}

func b04ResumeExactPrefix(f *s03Fixture, raw []byte) (interface{}, error) {
	if f.root != filepath.Join(b04ResumeRoot, "public") {
		return nil, errors.New("B04_EXACT_ROOT")
	}
	return b04ReconcilePrefix(f, raw)
}

// Kept separate so focused tests can exercise authentic histories in temporary
// directories without touching the sole financial case. Only the exact-root
// wrapper above is dispatched by the worker.
func b04ResumeSurvivingPrefix(f *s03Fixture, raw []byte) (interface{}, error) {
	if f.root != filepath.Join(b04ResumeRoot, "public") {
		return nil, errors.New("B04_EXACT_ROOT")
	}
	return b04ReconcilePrefixMode(f, raw, true)
}

func b04ReconcilePrefix(f *s03Fixture, raw []byte) (interface{}, error) {
	return b04ReconcilePrefixMode(f, raw, false)
}
func b04ReconcilePrefixMode(f *s03Fixture, raw []byte, surviving bool) (interface{}, error) {
	return b04ReconcileSelectedPrefix(f, raw, surviving, false)
}
func b04ReconcileSelectedPrefix(f *s03Fixture, raw []byte, surviving, p3 bool) (interface{}, error) {
	var selection *b10P3PrefixSelection
	if p3 {
		selection = &b10P3V1Prefix
	}
	return b04ReconcilePrefixSelection(f, raw, surviving, selection)
}
func b04ReconcilePrefixSelection(f *s03Fixture, raw []byte, surviving bool, selection *b10P3PrefixSelection) (interface{}, error) {
	p3 := selection != nil
	a1 := selection != nil && selection.operation == b10A1H10Prefix.operation
	a1Tail := selection != nil && selection.operation == b10A1H22Prefix.operation
	a1Exact := selection != nil && selection.operation == b10A1ExactPrefix.operation
	a6H17 := selection != nil && selection.operation == b10A6H17Prefix.operation
	a6H18 := selection != nil && selection.operation == b10A6H18Prefix.operation
	a6H19 := selection != nil && selection.operation == b10A6H19Prefix.operation
	a6WideH20 := selection != nil && selection.operation == b10A6WideH20Prefix.operation
	a6WideH65 := selection != nil && selection.operation == b10A6WideH65Prefix.operation
	a6WidePublishedH65 := selection != nil && selection.operation == b10A6WidePublishedH65Prefix.operation
	a6WideH72 := selection != nil && selection.operation == b10A6WideH72Prefix.operation
	a6EnrollmentH20 := selection != nil && selection.operation == b10A6EnrollmentH20Prefix.operation
	a6EnrollmentH21 := selection != nil && selection.operation == b10A6EnrollmentH21Prefix.operation
	a2H22 := selection != nil && selection.operation == b10A2H22Prefix.operation
	a2H26 := selection != nil && selection.operation == b10A2H26Prefix.operation
	a2 := a2H22 || a2H26
	a3 := selection != nil && (selection.operation == b10A3H10Prefix.operation || selection.operation == b10A3H10ReconcilePrefix.operation || selection.operation == b10A3H18Prefix.operation)
	a3Reconcile := selection != nil && selection.operation == b10A3H10ReconcilePrefix.operation || selection != nil && selection.operation == b10A3H18Prefix.operation
	a3H18 := selection != nil && selection.operation == b10A3H18Prefix.operation
	operation, purpose, minimumHeight := "resume_b04_exact_prefix", b04ResumePurpose, int64(1)
	maximumHeight := int64(64)
	if p3 {
		if surviving {
			return nil, errors.New("B10_P3_CROSSED_MODE")
		}
		operation, purpose, minimumHeight, maximumHeight = selection.operation, selection.purpose, 0, b10P3ResumeMaximumHeight
	}
	if a1 || a3 {
		minimumHeight, maximumHeight = 10, 10
	}
	if a6H17 {
		minimumHeight, maximumHeight = 17, 17
	}
	if a6H18 {
		minimumHeight, maximumHeight = 19, 19
	}
	if a6H19 || a6WideH20 || a6EnrollmentH20 {
		minimumHeight, maximumHeight = 20, 20
	}
	if a6WideH65 || a6WidePublishedH65 {
		minimumHeight, maximumHeight = 66, 66
	}
	if a6WideH72 {
		minimumHeight, maximumHeight = 73, 73
	}
	if a6EnrollmentH21 {
		minimumHeight, maximumHeight = 22, 22
	}
	if a3H18 {
		minimumHeight, maximumHeight = 18, 18
	}
	if a1Tail {
		minimumHeight, maximumHeight = 22, 22
	}
	if a2H22 {
		minimumHeight, maximumHeight = 22, 22
	}
	if a2H26 {
		minimumHeight, maximumHeight = 26, 26
	}
	if a1Exact {
		minimumHeight, maximumHeight = 1, 63
	}
	if surviving {
		operation, purpose, minimumHeight = "resume_b04_surviving_prefix", b04SurvivingPurpose, 38
	}
	var request b04ResumeRequest
	if f.genesis != nil || f.keys != nil || f.height != 0 || llwrDecode(raw, &request) != nil || request.Op != operation || request.Purpose != purpose || request.Height < minimumHeight || request.Height > maximumHeight {
		return nil, errors.New("B04_RESUME_SHAPE")
	}
	if !a1 && !a1Tail && !a1Exact && !a2 && !a3 && !a6H17 && !a6H18 && !a6H19 && !a6WideH20 && !a6WideH65 && !a6WidePublishedH65 && !a6WideH72 && !a6EnrollmentH20 && !a6EnrollmentH21 {
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil {
			return nil, errors.New("B04_UNSELECTED_SUPPLEMENT")
		}
		if _, ok := fields["permit_sha256"]; ok {
			return nil, errors.New("B04_UNSELECTED_SUPPLEMENT")
		}
		if _, ok := fields["source_commit"]; ok {
			return nil, errors.New("B04_UNSELECTED_SUPPLEMENT")
		}
	}
	component := filepath.Dir(f.root)
	decisions, blocks := filepath.Join(component, "driver-decisions"), filepath.Join(f.root, "blocks")
	custody := filepath.Join(component, "producer-custody")
	if p3 {
		custody = filepath.Join(component, "custody")
	}
	if surviving {
		decisions, custody = filepath.Join(component, "surviving-driver-decisions"), filepath.Join(component, "surviving-producer-custody")
	}
	for _, directory := range []string{component, f.root, decisions, blocks, custody} {
		if b05F1Private(directory, true) != nil {
			return nil, errors.New("B04_PRIVATE_DIRECTORY")
		}
	}
	genesisPath := filepath.Join(f.root, "engine-genesis.json")
	genesisRaw, err := b04ReadPublic(genesisPath)
	if err != nil || digest(genesisRaw) != request.GenesisSHA {
		return nil, errors.New("B04_GENESIS_HASH")
	}
	genesis, roster, err := loadGenesis(genesisRaw)
	if err != nil {
		return nil, errors.New("B04_GENESIS")
	}
	descriptor, err := readNativeDescriptorSelection(genesis)
	matched := descriptor.Schema == b04LocalSchema && descriptor.Staking.Profile == b03AuthorityContinuityProfile
	if p3 {
		matched = descriptor.Schema == selection.schema && descriptor.Staking.Profile == selection.profile
	}
	if err != nil || !matched || s07FixtureKeyedCapability(genesis) != b03AuthorityContinuityCapability {
		return nil, errors.New("B04_MATCHED_PROFILE")
	}
	// Every entry is one complete request/response pair, except the current
	// durable resume intent and A3's exactly pinned failed decision11. Its
	// original missing response stays absent; extra/unrecognized duties refuse.
	names, err := os.ReadDir(decisions)
	minimumDecisions := 5
	if p3 {
		minimumDecisions = 3
	}
	if err != nil || len(names) < minimumDecisions || (len(names)%2 != 1 && !a3Reconcile && !a6H17 && !a6H18 && !a6H19 && !a6WideH20 && !a6WideH65 && !a6WidePublishedH65 && !a6WideH72 && !a6EnrollmentH20 && !a6EnrollmentH21) || (a3Reconcile && ((!a3H18 && len(names) != 24) || (a3H18 && len(names) != 42))) || len(names) > 1025 {
		return nil, errors.New("B04_DECISION_COUNT")
	}
	if a1Exact {
		sequence := len(names) / 2
		intent := fmt.Sprintf("%04d-request.json", sequence)
		prior := make([]string, 0, len(names)-1)
		intents := 0
		for _, name := range names {
			if name.Name() == intent {
				intents++
			} else {
				prior = append(prior, name.Name())
			}
		}
		if intents != 1 {
			return nil, errors.New("A1_EXACT_CURRENT_INTENT")
		}
		count, err := a1CompleteDecisionNames(prior)
		if err != nil || count != sequence {
			return nil, errors.New("A1_EXACT_COMPLETE_PREFIX_REQUIRED")
		}
	}
	sequence := len(names) / 2
	if a6H17 {
		fixedNames := make([]string, 0, len(names))
		for _, name := range names {
			fixedNames = append(fixedNames, name.Name())
		}
		sequence, err = b10A6H17DecisionSequence(fixedNames)
		if err != nil {
			return nil, err
		}
	}
	if a6H18 {
		fixedNames := make([]string, 0, len(names))
		for _, name := range names {
			fixedNames = append(fixedNames, name.Name())
		}
		sequence, err = b10A6H18DecisionSequence(fixedNames)
		if err != nil {
			return nil, err
		}
	}
	if a6H19 {
		fixedNames := make([]string, 0, len(names))
		for _, name := range names {
			fixedNames = append(fixedNames, name.Name())
		}
		sequence, err = b10A6H19DecisionSequence(fixedNames)
		if err != nil {
			return nil, err
		}
	}
	if a6WideH20 {
		fixedNames := make([]string, 0, len(names))
		for _, name := range names {
			fixedNames = append(fixedNames, name.Name())
		}
		sequence, err = b10A6WideH20DecisionSequence(fixedNames)
		if err != nil {
			return nil, err
		}
	}
	if a6WideH65 {
		fixed := make([]string, 0, len(names))
		for _, name := range names {
			fixed = append(fixed, name.Name())
		}
		sequence, err = b10A6WideH65DecisionSequence(fixed)
		if err != nil {
			return nil, err
		}
	}
	if a6WidePublishedH65 {
		fixed := make([]string, 0, len(names))
		for _, name := range names {
			fixed = append(fixed, name.Name())
		}
		sequence, err = b10A6WidePublishedH65DecisionSequence(fixed)
		if err != nil {
			return nil, err
		}
	}
	if a6WideH72 {
		fixed := make([]string, 0, len(names))
		for _, name := range names {
			fixed = append(fixed, name.Name())
		}
		sequence, err = b10A6WideH72DecisionSequence(fixed)
		if err != nil {
			return nil, err
		}
	}
	if a6EnrollmentH20 {
		fixed := make([]string, 0, len(names))
		for _, name := range names {
			fixed = append(fixed, name.Name())
		}
		sequence, err = b10A6EnrollmentH20DecisionSequence(fixed)
		if err != nil {
			return nil, err
		}
	}
	if a6EnrollmentH21 {
		fixed := make([]string, 0, len(names))
		for _, name := range names {
			fixed = append(fixed, name.Name())
		}
		sequence, err = b10A6EnrollmentH21DecisionSequence(fixed)
		if err != nil {
			return nil, err
		}
	}
	if a1Tail && sequence != 24 {
		return nil, errors.New("A1_H22_EXACT_DECISION_COUNT")
	}
	if a2H22 {
		want, err := b10A2H22DecisionSequence(os.Getenv("CEC_B10_A2_INVOCATION_PATH"))
		if err != nil || sequence != want {
			return nil, errors.New("B10_A2_H22_EXACT_DECISION_COUNT")
		}
	}
	if a2H26 && (sequence != 30 || os.Getenv("CEC_B10_A2_INVOCATION_PATH") != filepath.Join(b10A2Root, "invocations/05.json")) {
		return nil, errors.New("B10_A2_H26_EXACT_DECISION_COUNT")
	}
	if ((a1 || a3) && !a3Reconcile && sequence != 11) || (a3Reconcile && ((!a3H18 && sequence != 12) || (a3H18 && sequence != 21))) {
		return nil, errors.New("A1_H10_EXACT_DECISION_COUNT")
	}
	expected := map[string]bool{fmt.Sprintf("%04d-request.json", sequence): true}
	if a6EnrollmentH21 {
		delete(expected, fmt.Sprintf("%04d-request.json", sequence))
	}
	for i := 0; i < sequence; i++ {
		for _, kind := range []string{"request", "response"} {
			expected[fmt.Sprintf("%04d-%s.json", i, kind)] = true
		}
	}
	if a3Reconcile {
		delete(expected, "0011-response.json")
	}
	if a6H17 && len(names) == 38 {
		expected["0018-response.json"] = true
	}
	if a6H18 && len(names) == 44 {
		expected["0021-response.json"] = true
	}
	if a6WideH72 && len(names) == 156 {
		expected["0077-response.json"] = true
	}
	if a6WidePublishedH65 && len(names) == 140 {
		expected["0069-response.json"] = true
	}
	if a6WideH65 && len(names) == 138 {
		expected["0068-response.json"] = true
	}
	if a6WideH20 && len(names) == 44 {
		expected["0021-response.json"] = true
	}
	if a6H19 && len(names) == 48 {
		expected["0023-response.json"] = true
	}

	for _, name := range names {
		if !expected[name.Name()] || b05F1Private(filepath.Join(decisions, name.Name()), false) != nil {
			return nil, errors.New("B04_DECISION_FILE")
		}
	}
	intentPath := filepath.Join(decisions, fmt.Sprintf("%04d-request.json", sequence))
	var intent []byte
	if a6EnrollmentH21 {
		// This complete prefix has no current ordinal intent. The private
		// reader deliberately masks path errors, so test absence directly.
		_, err = os.Lstat(intentPath)
	} else {
		intent, err = b05F1Read(intentPath)
	}
	var selected b04ResumeRequest
	if a6EnrollmentH21 {
		if !os.IsNotExist(err) {
			return nil, errors.New("A6_ENROLLMENT_H21_UNEXPECTED_NEXT_INTENT")
		}
	} else if a6EnrollmentH20 {
		if err != nil {
			return nil, err
		}
		var pending s07BlockRequest
		if llwrDecode(intent, &pending) != nil || pending.Op != "block" || pending.Height != 21 {
			return nil, errors.New("A6_ENROLLMENT_H20_PENDING_INTENT")
		}
	} else if err != nil || llwrDecode(intent, &selected) != nil || selected != request {
		return nil, errors.New("B04_RESUME_INTENT")
	}
	resumed := s03Fixture{root: f.root, genesis: genesis, genesisSHA: request.GenesisSHA, roster: roster, keys: make(map[string]ed25519.PrivKey, 5), previousRoster: roster, previousCommit: &types.Commit{}, previousResults: types.NewResults(nil).Hash()}
	accepted := false
	defer func() {
		if !accepted {
			resumed.clearKeys()
		}
	}()
	initRaw, err := b05F1Read(filepath.Join(decisions, "0000-request.json"))
	if err != nil {
		return nil, err
	}
	defer clear(initRaw)
	if a3 {
		if err := b10A3CheckOriginalInit(initRaw); err != nil {
			return nil, err
		}
	}
	if surviving {
		if err := b04SurvivingInit(&resumed, component, decisions, initRaw, sequence); err != nil {
			return nil, err
		}
	} else if p3 {
		// Only the original init pair can precede the P6 target proof. A
		// later decision or any block retains the complete custody requirement.
		preProofH0 := (selection.operation == b10P6Prefix.operation || selection.operation == b10P7Prefix.operation) && request.Height == 0 && sequence == 1 && request.TipHash == ""
		if err := b10OriginalInitSelectedMode(&resumed, component, initRaw, selection, preProofH0); err != nil {
			return nil, err
		}
	} else if err := b04OriginalInit(&resumed, component, initRaw); err != nil {
		return nil, err
	}
	initResponse, err := b05F1Read(filepath.Join(decisions, "0000-response.json"))
	var initialized struct {
		Op        string          `json:"op"`
		Genesis   string          `json:"genesis_sha256"`
		Params    json.RawMessage `json:"native_evidence_params"`
		Successor string          `json:"successor_public_key_hex,omitempty"`
	}
	if err != nil || llwrDecode(initResponse, &initialized) != nil || initialized.Op != "init" || initialized.Genesis != request.GenesisSHA {
		return nil, errors.New("B04_INIT_RESPONSE")
	}
	if p3 {
		var params s07EvidenceParams
		successor := resumed.keys[string(b10P3SuccessorAddress(resumed.keys, genesis))]
		if json.Unmarshal(initialized.Params, &params) != nil || !reflect.DeepEqual(params, s07NativeEvidenceParams(&resumed)) || successor == nil || initialized.Successor != hex.EncodeToString(successor.PubKey().Bytes()) {
			return nil, errors.New("B10_P3_INIT_RESPONSE")
		}
	} else if initialized.Successor != "" {
		return nil, errors.New("B04_INIT_RESPONSE")
	}
	for seq := 1; seq < sequence; seq++ {
		original, err := b05F1Read(filepath.Join(decisions, fmt.Sprintf("%04d-request.json", seq)))
		if err != nil {
			return nil, err
		}
		if a3Reconcile && seq == 11 {
			if resumed.height != 10 {
				return nil, errors.New("B10_A3_PENDING_POSITION")
			}
			if err := b10A3CheckPendingH10(original, &resumed); err != nil {
				return nil, err
			}
			continue // Historical intent only; never fabricate its missing response.
		}
		response, err := b05F1Read(filepath.Join(decisions, fmt.Sprintf("%04d-response.json", seq)))
		if err != nil {
			return nil, err
		}
		var operation struct {
			Op string `json:"op"`
		}
		if json.Unmarshal(original, &operation) != nil {
			return nil, errors.New("B04_PRIOR_REQUEST")
		}
		switch operation.Op {
		case "resume_b10_a6_wide_h20":
			if !(a6WideH65 || a6WidePublishedH65 || a6WideH72) || seq != 21 {
				return nil, errors.New("A6_WIDE_H65_PRIOR_AUDIT_POSITION")
			}
			var priorErr error
			if a6WideH72 {
				priorErr = b10A6WideH72PriorAudit(original, response, &resumed)
			} else if a6WidePublishedH65 {
				priorErr = b10A6WidePublishedH65PriorH20Audit(original, response, &resumed)
			} else {
				priorErr = b10A6WideH65PriorAudit(original, response, &resumed)
			}
			if priorErr != nil {
				return nil, priorErr
			}
		case "resume_b10_a6_wide_h65_signed66":
			if !(a6WidePublishedH65 || a6WideH72) || seq != 68 {
				return nil, errors.New("A6_WIDE_PUBLISHED_H65_PRIOR_AUDIT_POSITION")
			}
			var priorErr error
			if a6WideH72 {
				priorErr = b10A6WideH72PriorAudit(original, response, &resumed)
			} else {
				priorErr = b10A6WidePublishedH65PriorAudit(original, response, &resumed)
			}
			if priorErr != nil {
				return nil, priorErr
			}
		case "resume_b10_a6_wide_h65_published_adopt":
			if !a6WideH72 || seq != 69 {
				return nil, errors.New("A6_WIDE_H72_PRIOR_AUDIT_POSITION")
			}
			if err := b10A6WideH72PriorAudit(original, response, &resumed); err != nil {
				return nil, err
			}
		case "resume_b10_a6_v6_h17":
			if seq != 18 || !(a6H18 || a6H19) {
				return nil, errors.New("A6_TYPED_H17_AUDIT_POSITION")
			}
			var err error
			if a6H19 {
				err = b10A6H19PriorH17Audit(original, response, &resumed)
			} else {
				err = b10A6H18PriorAudit(original, response, &resumed)
			}
			if err != nil {
				return nil, err
			}
		case "resume_b10_a6_v6_h18_signed19":
			if !a6H19 || seq != 21 {
				return nil, errors.New("A6_H19_TYPED_H18_AUDIT_POSITION")
			}
			if err := b10A6H19PriorH18Audit(original, response, &resumed); err != nil {
				return nil, err
			}
		case "resume_b10_a3_h10_reconcile":
			if !a3H18 || seq != 12 || resumed.height != 10 {
				return nil, errors.New("B10_A3_PRIOR_RESTORE_POSITION")
			}
			if err := b10A3CheckH10Restored(original, response, &resumed); err != nil {
				return nil, err
			}
		case "block":
			if a2 && !b10A2BlockPosition(seq, resumed.height, a2H26) {
				return nil, errors.New("B10_A2_H22_BLOCK_POSITION")
			}
			if a1 || a3 && (!a3H18 || seq <= 10) {
				var block struct {
					Entries []string `json:"entries_hex"`
				}
				if json.Unmarshal(original, &block) != nil || len(block.Entries) != 0 {
					return nil, errors.New("A1_H10_FINANCIAL_BLOCK")
				}
			}
			if err := b04OriginalBlockSelected(&resumed, original, response, !surviving); err != nil {
				return nil, err
			}
		case "resume_b10_a2_h0":
			if !a2 || seq != 1 || resumed.height != 0 {
				return nil, errors.New("B10_A2_H22_PRIOR_H0_POSITION")
			}
			if err := b10A2PriorH0Restore(original, response, initRaw, initResponse, &resumed); err != nil {
				return nil, err
			}
		case "resume_b10_a2_h22":
			position := a2H22 && seq == 24 && sequence == 25 || a2H26 && sequence == 30 && (seq == 24 || seq == 25)
			if !position || resumed.height != 22 {
				return nil, errors.New("B10_A2_H22_PRIOR_H22_POSITION")
			}
			if err := b10A2PriorH22Restore(original, response, &resumed, uint64(seq-21)); err != nil {
				return nil, err
			}
		case "resume_b10_a1_h10_pre_financial":
			if (!a1Tail && !a1Exact) || seq != 11 || resumed.height != 10 {
				return nil, errors.New("A1_H22_PRIOR_RESTORE_POSITION")
			}
			if err := b10A1PriorH10Restore(original, response, &resumed); err != nil {
				return nil, err
			}
		case "resume_b10_a1_h22_tail":
			if !a1Exact || seq != 24 || resumed.height != 22 {
				return nil, errors.New("A1_EXACT_PRIOR_H22_POSITION")
			}
			if err := b10A1PriorH22Restore(original, response, &resumed); err != nil {
				return nil, err
			}
		case "resume_b10_a1_exact_prefix":
			if !a1Exact {
				return nil, errors.New("A1_EXACT_UNSELECTED_PRIOR")
			}
			if err := b10A1PriorExactRestore(original, response, &resumed); err != nil {
				return nil, err
			}
		case "resume_b04_exact_prefix", "resume_b04_surviving_prefix", "resume_b10_p3_exact_prefix", "resume_b10_p3_f1_exact_prefix", "resume_b10_p4_exact_prefix", "resume_b10_p5_exact_prefix", "resume_b10_p6_exact_prefix", "resume_b10_p7_exact_prefix":
			var prior b04ResumeRequest
			var result struct {
				Op         string `json:"op"`
				Height     int64  `json:"height"`
				Genesis    string `json:"genesis_sha256"`
				Tip        string `json:"block_hash_hex"`
				Signatures *int   `json:"new_signatures"`
			}
			if llwrDecode(original, &prior) != nil || !b04PriorResumeSelected(prior, surviving, selection) || prior.Height != resumed.height || prior.GenesisSHA != request.GenesisSHA || prior.TipHash != hex.EncodeToString(resumed.previousID.Hash) || llwrDecode(response, &result) != nil || result.Op != prior.Op || result.Height != prior.Height || result.Genesis != prior.GenesisSHA || result.Tip != prior.TipHash || result.Signatures == nil || *result.Signatures != 0 {
				return nil, errors.New("B04_PRIOR_RESUME")
			}
		default:
			return nil, errors.New("B04_UNRECONCILED_DUTY")
		}
	}
	if resumed.height != request.Height || hex.EncodeToString(resumed.previousID.Hash) != request.TipHash {
		return nil, errors.New("B04_SIGNED_TIP")
	}
	history := newEvidenceHistory(true)
	if p3 && request.Height == 0 {
		// Init writes no blocks, rosters or manifests. Any such H0 row is an
		// unresolved original duty, never authority to discard signing history.
		names, err := os.ReadDir(blocks)
		if err != nil || len(names) != 0 || request.TipHash != "" {
			return nil, errors.New("B10_P3_H0_HISTORY")
		}
		if err := b10P3PublicInventory(f.root); err != nil {
			return nil, err
		}
	} else {
		if a1 || a1Tail || a1Exact || a2 || a3 || a6H17 || a6H18 || a6H19 || a6WideH20 || a6WideH65 || a6WidePublishedH65 || a6WideH72 || a6EnrollmentH20 || a6EnrollmentH21 {
			if err := b10A1HistoryInventory(f.root, request.Height); err != nil {
				return nil, err
			}
		} else if err := b04HistoryInventory(f.root, request.Height); err != nil {
			return nil, err
		}
		if err := runFromSelectedHistory(genesisPath, request.GenesisSHA, blocks, request.Height, nil, io.Discard, false, b03AuthorityContinuityCapability, history); err != nil {
			return nil, fmt.Errorf("B04_SIGNED_PREFIX: %w", err)
		}
	}
	if surviving {
		// A successor re-signs the selected tip's LastCommit. Both the tip
		// authority and its promised next set must therefore use only survivors.
		if history.lastCurrent == nil || history.lastNext == nil {
			return nil, errors.New("B04_SURVIVING_TIP")
		}
		for _, set := range []*types.ValidatorSet{history.lastCurrent, history.lastNext} {
			for _, v := range set.Validators {
				if resumed.keys[string(v.Address)] == nil {
					return nil, errors.New("B04_DEPARTED_SIGNER_REQUIRED")
				}
			}
		}
	}
	if selection != nil && selection.operation == b10P7Prefix.operation && resumed.height > 16 {
		if err := b10P7CheckRetainedSelection(&resumed); err != nil {
			return nil, err
		}
	}
	*f = resumed
	accepted = true
	return map[string]interface{}{"op": request.Op, "height": request.Height, "genesis_sha256": request.GenesisSHA, "block_hash_hex": request.TipHash, "new_signatures": 0}, nil
}

func b04PriorResumeSelected(prior b04ResumeRequest, surviving bool, selection *b10P3PrefixSelection) bool {
	if selection != nil {
		return prior.Op == selection.operation && prior.Purpose == selection.purpose && prior.Height >= 0 && prior.Height <= b10P3ResumeMaximumHeight
	}
	return prior.Op == "resume_b04_exact_prefix" && prior.Purpose == b04ResumePurpose || surviving && prior.Op == "resume_b04_surviving_prefix" && prior.Purpose == b04SurvivingPurpose && prior.Height >= 38
}

func b10P3PublicInventory(root string) error {
	names, err := os.ReadDir(root)
	if err != nil || len(names) != 3 {
		return errors.New("B10_P3_PUBLIC_INVENTORY")
	}
	for _, name := range names {
		if name.Name() != "engine-genesis.json" && name.Name() != "native-roster.json" && name.Name() != "blocks" {
			return errors.New("B10_P3_UNRECONCILED_PUBLIC_DUTY")
		}
	}
	if _, err := b04ReadPublic(filepath.Join(root, "native-roster.json")); err != nil {
		return err
	}
	return nil
}

// Return only the unique original successor's address. The init decoder below
// guarantees four genesis keys plus this fifth retained key, never a fresh seed.
func b10P3SuccessorAddress(keys map[string]ed25519.PrivKey, genesis *types.GenesisDoc) []byte {
	for address := range keys {
		original := false
		for _, member := range genesis.Validators {
			if bytes.Equal([]byte(address), member.Address) {
				original = true
			}
		}
		if !original {
			return []byte(address)
		}
	}
	return nil
}

func b04ReadPublic(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0400 && info.Mode().Perm() != 0600 || llwrCanonical(path, false) != nil {
		return nil, errors.New("B04_PUBLIC_FILE")
	}
	return readBounded(path)
}

// The projection is frozen while all old histories remain available at H38.
// It retains complete signing decisions with a public-only init. This reader
// deliberately has no path to original driver decisions or original custody.
func b04SurvivingInit(f *s03Fixture, component, decisions string, raw []byte, sequence int) error {
	var selected struct {
		Schema    string   `json:"schema"`
		Purpose   string   `json:"purpose"`
		Height    int64    `json:"height"`
		Genesis   string   `json:"genesis_sha256"`
		Tip       string   `json:"tip_block_hash_hex"`
		Original  []string `json:"original_public_keys_hex"`
		Surviving []int    `json:"surviving_native_indices"`
		Decisions []struct {
			Name  string `json:"name"`
			SHA   string `json:"sha256"`
			Bytes int    `json:"bytes"`
		} `json:"decisions"`
	}
	selectionPath := filepath.Join(component, "surviving-prefix-selection.json")
	info, err := os.Lstat(selectionPath)
	if err != nil || info.Mode().Perm() != 0400 {
		return errors.New("B04_SURVIVING_SELECTION_MODE")
	}
	selectionRaw, err := b04ReadPublic(selectionPath)
	if err != nil || llwrDecode(selectionRaw, &selected) != nil || selected.Schema != "cec-dpos-b04-surviving-prefix-v1" || selected.Purpose != b04SurvivingPurpose || selected.Height != 38 || selected.Genesis != f.genesisSHA || len(selected.Original) != 4 || len(selected.Surviving) != 3 || selected.Surviving[0] < 0 || selected.Surviving[2] > 3 || selected.Surviving[0] >= selected.Surviving[1] || selected.Surviving[1] >= selected.Surviving[2] || len(selected.Decisions) < 78 || len(selected.Decisions)%2 != 0 || len(selected.Decisions) > sequence*2 {
		return errors.New("B04_SURVIVING_SELECTION")
	}
	cut, _, err := s07ReadBlock(f, 38)
	if err != nil || cut.Block == nil || hex.EncodeToString(cut.Block.Hash()) != selected.Tip {
		return errors.New("B04_SURVIVING_CUT")
	}
	lastHeight := int64(0)
	for i, row := range selected.Decisions {
		kind := "request"
		if i%2 == 1 {
			kind = "response"
		}
		if row.Name != fmt.Sprintf("%04d-%s.json", i/2, kind) {
			return errors.New("B04_SURVIVING_PROJECTION_ORDER")
		}
		projected, err := b05F1Read(filepath.Join(decisions, row.Name))
		if err != nil || len(projected) != row.Bytes || digest(projected) != row.SHA {
			return errors.New("B04_SURVIVING_PROJECTION_BYTES")
		}
		if kind == "request" {
			var duty struct {
				Op     string `json:"op"`
				Height int64  `json:"height"`
			}
			if json.Unmarshal(projected, &duty) != nil {
				return errors.New("B04_SURVIVING_PROJECTION")
			}
			if duty.Op == "block" {
				lastHeight = duty.Height
			}
		}
	}
	if lastHeight != 38 {
		return errors.New("B04_SURVIVING_PROJECTION_CUT")
	}
	var init struct {
		Op         string `json:"op"`
		ChainID    string `json:"chain_id"`
		App        string `json:"app_state_hex"`
		Hash       string `json:"app_hash_hex"`
		Seconds    *int64 `json:"initial_seconds"`
		Nanos      int32  `json:"initial_nanos,omitempty"`
		Validators []struct {
			Public string `json:"public_key_hex"`
			Power  int64  `json:"power"`
		} `json:"validators"`
	}
	if llwrDecode(raw, &init) != nil || init.Op != "init_public" || init.ChainID != f.genesis.ChainID || init.Seconds == nil || *init.Seconds < 0 || *init.Seconds > 253402300799 || init.Nanos < 0 || init.Nanos >= 1000000000 || len(init.Validators) != 4 {
		return errors.New("B04_SURVIVING_PUBLIC_INIT")
	}
	app, err := llwrHex(init.App, s03InputLimit/2)
	hash, hashErr := llwrHash(init.Hash)
	params := types.DefaultConsensusParams()
	params.Block.MaxBytes = 32 * 1024 * 1024
	params.ABCI.VoteExtensionsEnableHeight = 0
	if err != nil || hashErr != nil || !bytes.Equal(app, f.genesis.AppState) || !bytes.Equal(hash, f.genesis.AppHash) || !f.genesis.GenesisTime.Equal(time.Unix(*init.Seconds, int64(init.Nanos))) || !reflect.DeepEqual(params, f.genesis.ConsensusParams) || f.genesis.InitialHeight != 1 {
		return errors.New("B04_SURVIVING_GENESIS")
	}
	seen := map[string]bool{}
	for i, v := range init.Validators {
		public, err := llwrHex(v.Public, 32)
		if err != nil || len(public) != 32 || selected.Original[i] != v.Public || seen[v.Public] {
			return errors.New("B04_SURVIVING_PUBLIC_KEY")
		}
		seen[v.Public] = true
		bound := false
		for _, member := range f.genesis.Validators {
			if bytes.Equal(member.PubKey.Bytes(), public) && member.Power == v.Power {
				bound = true
			}
		}
		if !bound {
			return errors.New("B04_SURVIVING_PUBLIC_KEY")
		}
	}
	custody := filepath.Join(component, "surviving-producer-custody")
	files, err := os.ReadDir(custody)
	if err != nil || len(files) != 3 {
		return errors.New("B04_SURVIVING_CUSTODY")
	}
	// Pool/node order is independent of original key generation order. The
	// H38 public authority selects the generation indices, never a fixed pair.
	wanted := map[string]bool{}
	for _, i := range selected.Surviving {
		wanted[selected.Original[i]] = true
	}
	for offset, hash := range [][]byte{cut.Block.ValidatorsHash, cut.Block.NextValidatorsHash} {
		set, _, err := loadRotationValidatorsSelected(filepath.Join(f.root, "blocks"), int64(38+offset), hash, nil, b03AuthorityContinuityCapability)
		if err != nil || len(set.Validators) != 3 {
			return errors.New("B04_SURVIVING_CUT_ROSTER")
		}
		for _, v := range set.Validators {
			if !wanted[hex.EncodeToString(v.PubKey.Bytes())] {
				return errors.New("B04_SURVIVING_CUT_MAPPING")
			}
		}
	}
	for _, i := range selected.Surviving {
		seed, err := b05F1Read(filepath.Join(custody, fmt.Sprintf("native-%d", i)))
		if err != nil || len(seed) != 32 {
			clear(seed)
			return errors.New("B04_SURVIVING_SEED")
		}
		key := ed25519.PrivKey(stded.NewKeyFromSeed(seed))
		clear(seed)
		if hex.EncodeToString(key.PubKey().Bytes()) != selected.Original[i] {
			clear(key)
			return errors.New("B04_SURVIVING_SEED_BINDING")
		}
		f.keys[string(key.PubKey().Address())] = key
	}
	return nil
}

// This is a reader for the P3 producer's exact original init and custody. It
// never invokes init or creates keys/custody/decisions. Reconstructing the same
// private key objects requires the retained seed bytes and complete duties.
func b10P3OriginalInit(f *s03Fixture, component string, raw []byte) error {
	return b10OriginalInitSelected(f, component, raw, &b10P3V1Prefix)
}
func b10OriginalInitSelected(f *s03Fixture, component string, raw []byte, selection *b10P3PrefixSelection) error {
	return b10OriginalInitSelectedMode(f, component, raw, selection, false)
}
func b10OriginalInitSelectedMode(f *s03Fixture, component string, raw []byte, selection *b10P3PrefixSelection, preProofH0 bool) error {
	a1 := selection != nil && selection.operation == b10A1H10Prefix.operation
	a1Tail := selection != nil && selection.operation == b10A1H22Prefix.operation
	a1Exact := selection != nil && selection.operation == b10A1ExactPrefix.operation
	a6H17 := selection != nil && selection.operation == b10A6H17Prefix.operation
	a6H18 := selection != nil && selection.operation == b10A6H18Prefix.operation
	a6H19 := selection != nil && selection.operation == b10A6H19Prefix.operation
	a6WideH20 := selection != nil && selection.operation == b10A6WideH20Prefix.operation
	a6WideH65 := selection != nil && selection.operation == b10A6WideH65Prefix.operation
	a6WidePublishedH65 := selection != nil && selection.operation == b10A6WidePublishedH65Prefix.operation
	a6WideH72 := selection != nil && selection.operation == b10A6WideH72Prefix.operation
	a6EnrollmentH20 := selection != nil && selection.operation == b10A6EnrollmentH20Prefix.operation
	a6EnrollmentH21 := selection != nil && selection.operation == b10A6EnrollmentH21Prefix.operation
	a2 := selection != nil && (selection.operation == b10A2H22Prefix.operation || selection.operation == b10A2H26Prefix.operation)
	a3 := selection != nil && (selection.operation == b10A3H10Prefix.operation || selection.operation == b10A3H10ReconcilePrefix.operation || selection.operation == b10A3H18Prefix.operation)
	conditional := selection != nil && (selection.operation == b10P4Prefix.operation || (selection.operation == b10P6Prefix.operation || selection.operation == b10P7Prefix.operation)) || a1 || a1Tail || a1Exact || a2 || a3 || a6H17 || a6H18 || a6H19 || a6WideH20 || a6WideH65 || a6WidePublishedH65 || a6WideH72 || a6EnrollmentH20 || a6EnrollmentH21
	nativeSwap := selection != nil && selection.operation == b10P5Prefix.operation
	var fields map[string]json.RawMessage
	if llwrDecode(raw, &fields) != nil {
		return errors.New("B10_P3_ORIGINAL_INIT")
	}
	var successor string
	if json.Unmarshal(fields["successor_seed_hex"], &successor) != nil {
		return errors.New("B10_P3_ORIGINAL_SUCCESSOR")
	}
	delete(fields, "successor_seed_hex")
	stripped, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	defer clear(stripped)
	var init s03InitRequest
	if llwrDecode(stripped, &init) != nil || init.Op != "init" || len(init.Validators) != 4 || init.ChainID != f.genesis.ChainID || init.InitialSeconds != nil || init.InitialNanos != 0 {
		return errors.New("B10_P3_ORIGINAL_INIT")
	}
	defer func() {
		for i := range init.Validators {
			init.Validators[i].SeedHex = ""
		}
	}()
	app, err := hex.DecodeString(init.AppStateHex)
	initial, hashErr := llwrHash(init.AppHashHex)
	params := types.DefaultConsensusParams()
	params.Block.MaxBytes = 32 * 1024 * 1024
	params.ABCI.VoteExtensionsEnableHeight = 0
	if err != nil || hashErr != nil || !bytes.Equal(app, f.genesis.AppState) || !bytes.Equal(initial, f.genesis.AppHash) || !f.genesis.GenesisTime.Equal(time.Unix(100, 123).UTC()) || !reflect.DeepEqual(params, f.genesis.ConsensusParams) || f.genesis.InitialHeight != 1 {
		return errors.New("B10_P3_ORIGINAL_GENESIS")
	}
	custody := filepath.Join(component, "custody")
	expected := map[string]bool{"finalizer.seed": true, "issuer.seed": true, "rotated.seed": true, "asset.id": true, "noexp-asset.id": true, "expired-asset.id": true, "unused-successor.seed": true, "owner.seed": true, "network.id": true}
	if conditional {
		expected = map[string]bool{"finalizer.seed": true, "issuer.seed": true, "target-owner.seed": true, "bond.secret": true, "target-output.opening": true, "unused-successor.seed": true, "owner.seed": true, "network.id": true}
	}
	if a6EnrollmentH20 || a6EnrollmentH21 {
		expected["enrollment-operator.seed"] = true
		expected["enrollment-deposit.claim"] = true
	}
	if nativeSwap {
		expected = map[string]bool{"finalizer.seed": true, "issuer.seed": true, "target-owner.seed": true, "bond.secret": true, "unused-successor.seed": true, "owner.seed": true, "network.id": true, "swap-claim.preimage": true, "swap-refund.preimage": true}
	}
	if a3 || a6H17 || a6H18 || a6H19 {
		expected["bond-owner.seed"] = true
	}
	if a1Exact || a2 || a3 || a6H17 || a6H18 || a6H19 || a6WideH20 || a6WideH65 || a6WidePublishedH65 || a6WideH72 || a6EnrollmentH20 || a6EnrollmentH21 {
		delete(expected, "target-output.opening")
	}
	if a1Tail {
		if err := b10A1H22Namespaces(component); err != nil {
			return err
		}
		// A1 keeps the sole claimant opening in its authenticated encrypted
		// intent. It has never exported an opening into native signer custody.
		delete(expected, "target-output.opening")
	}
	if a1 {
		if err := b10A1PreFinancialNamespaces(component); err != nil {
			return err
		}
		delete(expected, "target-output.opening")
	}
	if preProofH0 {
		if selection == nil || (selection.operation != b10P6Prefix.operation && selection.operation != b10P7Prefix.operation) {
			return errors.New("B10_P6_PRE_PROOF_SELECTION")
		}
		if _, err := os.Lstat(filepath.Join(custody, "target-output.opening")); os.IsNotExist(err) {
			delete(expected, "target-output.opening")
		}
	}
	for i := 0; i < 4; i++ {
		expected[fmt.Sprintf("native-%d.seed", i)] = true
		expected[fmt.Sprintf("operator-%d.seed", i)] = true
	}
	names, err := os.ReadDir(custody)
	if err != nil || len(names) != len(expected) {
		return errors.New("B10_P3_CUSTODY_COUNT")
	}
	for _, name := range names {
		path := filepath.Join(custody, name.Name())
		info, err := os.Lstat(path)
		wantSize := int64(32)
		if conditional && name.Name() == "target-output.opening" {
			// Exact current NAM opening codec; this is retained owner custody,
			// never an additional native signer or reconstructed output.
			wantSize = 104
		}
		if (a6EnrollmentH20 || a6EnrollmentH21) && name.Name() == "enrollment-deposit.claim" && err == nil {
			wantSize = info.Size()
			if wantSize < 1 || wantSize > 65536 {
				return errors.New("A6_ENROLLMENT_H20_CLAIM_SIZE")
			}
		}
		if !expected[name.Name()] || err != nil || b05F1Private(path, false) != nil || info.Size() != wantSize {
			return errors.New("B10_P3_CUSTODY_RECORD")
		}
	}
	restore := func(seedHex, name string, power int64, original bool) error {
		seed, err := llwrHex(seedHex, 32)
		if err != nil || len(seed) != 32 {
			clear(seed)
			return errors.New("B10_P3_ORIGINAL_KEY")
		}
		saved, readErr := b05F1Read(filepath.Join(custody, name))
		matches := readErr == nil && bytes.Equal(saved, seed)
		key := ed25519.PrivKey(stded.NewKeyFromSeed(seed))
		clear(seed)
		clear(saved)
		bound := false
		for _, member := range f.genesis.Validators {
			if bytes.Equal(member.PubKey.Bytes(), key.PubKey().Bytes()) && member.Power == power {
				bound = true
			}
		}
		address := string(key.PubKey().Address())
		if !matches || original != bound || f.keys[address] != nil {
			clear(key)
			return errors.New("B10_P3_RETAINED_CUSTODY")
		}
		f.keys[address] = key
		return nil
	}
	for i, v := range init.Validators {
		if err := restore(v.SeedHex, fmt.Sprintf("native-%d.seed", i), v.Power, true); err != nil {
			return err
		}
	}
	if err := restore(successor, "unused-successor.seed", 0, false); err != nil {
		return err
	}
	successor = ""
	return b10P3GenesisDuties(component, f)
}

func b10P3GenesisDuties(component string, f *s03Fixture) error {
	directory := filepath.Join(component, "genesis-signing")
	if b05F1Private(directory, true) != nil {
		return errors.New("B10_P3_GENESIS_DUTIES")
	}
	expected := map[string]bool{}
	for _, purpose := range []string{"owner-proof-2", "genesis-finalizer"} {
		for _, phase := range []string{"request", "response"} {
			expected[purpose+"."+phase] = true
		}
	}
	if component == b10A3Root || component == b10A6V6Root {
		expected["owner-proof-1.request"] = true
		expected["owner-proof-1.response"] = true
	}
	for i := 0; i < 4; i++ {
		expected[fmt.Sprintf("transport-key-%d.request", i)] = true
		for _, purpose := range []string{"operator-admin", "consensus-pop"} {
			for _, phase := range []string{"request", "response"} {
				expected[fmt.Sprintf("%s-%d.%s", purpose, i, phase)] = true
			}
		}
	}
	names, err := os.ReadDir(directory)
	if err != nil || len(names) != len(expected) {
		return errors.New("B10_P3_GENESIS_DUTY_COUNT")
	}
	for _, name := range names {
		path := filepath.Join(directory, name.Name())
		info, err := os.Lstat(path)
		if !expected[name.Name()] || err != nil || b05F1Private(path, false) != nil || info.Size() == 0 {
			return errors.New("B10_P3_GENESIS_DUTY_RECORD")
		}
	}
	// These four are earlier actual native-key signing duties. Authenticate the
	// exact request/response join under the same restored originals before use.
	for i := 0; i < 4; i++ {
		type duty struct {
			Public    string  `json:"public"`
			Message   string  `json:"message"`
			Signature *string `json:"signature"`
		}
		requestRaw, err := b05F1Read(filepath.Join(directory, fmt.Sprintf("consensus-pop-%d.request", i)))
		if err != nil {
			return err
		}
		responseRaw, err := b05F1Read(filepath.Join(directory, fmt.Sprintf("consensus-pop-%d.response", i)))
		if err != nil {
			clear(requestRaw)
			return err
		}
		var request, response duty
		decodeErr := llwrDecode(requestRaw, &request)
		responseErr := llwrDecode(responseRaw, &response)
		clear(requestRaw)
		clear(responseRaw)
		if decodeErr != nil || responseErr != nil || request.Signature != nil || response.Signature == nil || request.Public != response.Public || request.Message != response.Message {
			return errors.New("B10_P3_GENESIS_NATIVE_DUTY")
		}
		public, err := llwrHex(request.Public, 32)
		message, messageErr := llwrHex(request.Message, 32)
		signature, signatureErr := llwrHex(*response.Signature, 64)
		if err != nil || messageErr != nil || signatureErr != nil || len(public) != 32 || len(message) != 32 || len(signature) != 64 {
			return errors.New("B10_P3_GENESIS_NATIVE_SIGNATURE")
		}
		key := f.keys[string(ed25519.PubKey(public).Address())]
		if key == nil || !key.PubKey().VerifySignature(message, signature) {
			return errors.New("B10_P3_GENESIS_NATIVE_SIGNATURE")
		}
	}
	return nil
}

func b04OriginalInit(f *s03Fixture, component string, raw []byte) error {
	var init s03InitRequest
	if llwrDecode(raw, &init) != nil || init.Op != "init" || len(init.Validators) != 4 || init.InitialSeconds == nil || *init.InitialSeconds < 0 || *init.InitialSeconds > 253402300799 || init.InitialNanos < 0 || init.InitialNanos >= 1000000000 || init.ChainID != f.genesis.ChainID {
		return errors.New("B04_ORIGINAL_INIT")
	}
	defer func() {
		for i := range init.Validators {
			init.Validators[i].SeedHex = ""
		}
	}()
	app, err := hex.DecodeString(init.AppStateHex)
	initial, hashErr := llwrHash(init.AppHashHex)
	params := types.DefaultConsensusParams()
	params.Block.MaxBytes = 32 * 1024 * 1024
	params.ABCI.VoteExtensionsEnableHeight = 0
	if err != nil || hashErr != nil || !bytes.Equal(app, f.genesis.AppState) || !bytes.Equal(initial, f.genesis.AppHash) || !f.genesis.GenesisTime.Equal(time.Unix(*init.InitialSeconds, int64(init.InitialNanos)).UTC()) || !reflect.DeepEqual(params, f.genesis.ConsensusParams) || f.genesis.InitialHeight != 1 {
		return errors.New("B04_ORIGINAL_GENESIS")
	}
	if err := b04CustodyInventory(filepath.Join(component, "producer-custody")); err != nil {
		return err
	}
	for i, v := range init.Validators {
		seed, err := llwrHex(v.SeedHex, 32)
		if err != nil || len(seed) != 32 {
			clear(seed)
			return errors.New("B04_INIT_KEY")
		}
		key := ed25519.PrivKey(stded.NewKeyFromSeed(seed))
		saved, err := b05F1Read(filepath.Join(component, "producer-custody", fmt.Sprintf("native-%d", i)))
		matches := err == nil && bytes.Equal(seed, saved)
		clear(seed)
		clear(saved)
		bound := false
		for _, member := range f.genesis.Validators {
			if bytes.Equal(member.PubKey.Bytes(), key.PubKey().Bytes()) && member.Power == v.Power {
				bound = true
			}
		}
		address := string(key.PubKey().Address())
		if !matches || !bound || f.keys[address] != nil {
			clear(key)
			return errors.New("B04_RETAINED_CUSTODY")
		}
		f.keys[address] = key
	}
	return nil
}

// This directory also retains the other original genesis duties. They are not
// new producer keys or authority: require the actual fresh_fixture namespace,
// keep every retained record private, and never discard it to obtain a rejoin.
// The matched application genesis loader owns their proof/partition validation;
// the native seed/init/signature joins below own this producer's signing keys.
func b04CustodyInventory(directory string) error {
	expected := map[string]bool{"purpose": true, "network": true, "finalizer": true,
		"descriptor": true, "nam-genesis": true, "genesis-partition-plan": true}
	for i := 0; i < 4; i++ {
		for _, prefix := range []string{"native", "operator", "metrics"} {
			expected[fmt.Sprintf("%s-%d", prefix, i)] = true
		}
		for _, prefix := range []string{"operator-admin", "consensus-pop"} {
			for _, phase := range []string{"request", "response"} {
				expected[fmt.Sprintf("genesis-%s-%d-%s.json", prefix, i, phase)] = true
			}
		}
		// Transport-key generation has a retained private encoding, but no
		// signature response. Do not invent a completed signing duty for it.
		expected[fmt.Sprintf("genesis-transport-key-%d-request.json", i)] = true
	}
	for _, purpose := range []string{"owner-proof-2", "genesis-finalizer"} {
		for _, phase := range []string{"request", "response"} {
			expected[fmt.Sprintf("genesis-%s-%s.json", purpose, phase)] = true
		}
	}
	names, err := os.ReadDir(directory)
	if err != nil || len(names) != len(expected) {
		return errors.New("B04_CUSTODY_COUNT")
	}
	for _, name := range names {
		if !expected[name.Name()] {
			return errors.New("B04_CUSTODY_DUTY")
		}
		raw, err := b05F1Read(filepath.Join(directory, name.Name()))
		present := len(raw) > 0
		clear(raw)
		if err != nil || !present {
			return errors.New("B04_CUSTODY_RECORD")
		}
	}
	return nil
}

func b04OriginalBlock(f *s03Fixture, raw, responseRaw []byte) error {
	return b04OriginalBlockSelected(f, raw, responseRaw, true)
}
func b04OriginalBlockSelected(f *s03Fixture, raw, responseRaw []byte, requireKeys bool) error {
	var request s07BlockRequest
	if llwrDecode(raw, &request) != nil || request.Op != "block" || request.Height != f.height+1 || request.Height > b10A6WideHeightBound(f) || request.Seconds == nil || request.Nanos < 0 || request.Nanos >= 1000000000 || request.Evidence != "none" || request.RetainedEvidence != "" || request.Reference != 0 || request.Conflicting != 0 || request.DuplicateConsensus != "" || request.Current != nil || request.Next != nil || len(request.Entries) > 16 {
		return errors.New("B04_ORIGINAL_BLOCK")
	}
	for _, kind := range []string{"block", "commit"} {
		if _, err := b04ReadPublic(filepath.Join(f.root, "blocks", fmt.Sprintf("%s-%d.json", kind, request.Height))); err != nil {
			return err
		}
	}
	block, signed, err := s07ReadBlock(f, request.Height)
	if err != nil || block.Block == nil || signed.Header == nil || signed.Commit == nil || len(block.Block.Evidence.Evidence) != 0 {
		return errors.New("B04_BLOCK_READ")
	}
	b := block.Block
	header, err := llwrHash(request.Header)
	if err != nil || !bytes.Equal(header, b.AppHash) || *request.Seconds != b.Time.Unix() || request.Nanos != b.Time.Nanosecond() || len(request.Entries) != len(b.Txs) {
		return errors.New("B04_BLOCK_INTENT")
	}
	for i, entry := range request.Entries {
		tx, err := llwrHex(entry, 512*1024)
		if err != nil || len(tx) == 0 || !bytes.Equal(tx, b.Txs[i]) {
			return errors.New("B04_ORIGINAL_TX")
		}
	}
	current, err := setForKeyedSelected(request.CurrentKeyed, b03AuthorityContinuityCapability)
	if err != nil || !bytes.Equal(current.Hash(), f.roster.Hash()) || !bytes.Equal(current.Hash(), b.ValidatorsHash) {
		return errors.New("B04_CURRENT_ROSTER")
	}
	next, err := setForKeyedSelected(request.NextKeyed, b03AuthorityContinuityCapability)
	if err != nil || !bytes.Equal(next.Hash(), b.NextValidatorsHash) {
		return errors.New("B04_NEXT_ROSTER")
	}
	prior, err := setForKeyedSelected(request.PreviousKeyed, b03AuthorityContinuityCapability)
	want := f.genesis.ValidatorHash()
	if f.height > 0 {
		previous, _, err := s07ReadBlock(f, f.height)
		if err != nil {
			return err
		}
		want = previous.Block.ValidatorsHash
	}
	if err != nil || !bytes.Equal(prior.Hash(), want) {
		return errors.New("B04_PREVIOUS_ROSTER")
	}
	for _, set := range []*types.ValidatorSet{current, next} {
		for _, v := range set.Validators {
			if (requireKeys || request.Height >= 39) && f.keys[string(v.Address)] == nil {
				return errors.New("B04_SIGNER_HISTORY_MISSING")
			}
		}
	}
	// Check every producer signature, including the timestamp-specific prior
	// certificate embedded in the successor. Public replay separately owns all
	// native header, part-set, median-time and key-history continuity checks.
	if err := b04EverySignature(f.genesis.ChainID, current, signed.Commit, b.Time.Add(time.Second)); err != nil {
		return err
	}
	if f.height > 0 {
		if err := b04EverySignature(f.genesis.ChainID, prior, b.LastCommit, b.Time); err != nil {
			return err
		}
	}
	var response struct {
		Op             string          `json:"op"`
		Height         int64           `json:"height"`
		Hash           string          `json:"block_hash_hex"`
		Seconds        int64           `json:"time_seconds"`
		Nanos          int             `json:"time_nanos"`
		EvidenceHash   string          `json:"evidence_hash_hex"`
		NativeEvidence json.RawMessage `json:"native_evidence"`
		NativeAge      json.RawMessage `json:"native_age_context"`
	}
	if llwrDecode(responseRaw, &response) != nil || response.EvidenceHash != digest(b.EvidenceHash) || response.Op != "block" || response.Height != request.Height || response.Hash != hex.EncodeToString(b.Hash()) || response.Seconds != b.Time.Unix() || response.Nanos != b.Time.Nanosecond() {
		return errors.New("B04_BLOCK_RESPONSE")
	}
	f.height, f.previousID, f.previousCommit, f.roster, f.previousResults = request.Height, block.BlockID, signed.Commit, next, cecResultsHash(b.Txs)
	return nil
}

func b04EverySignature(chain string, set *types.ValidatorSet, commit *types.Commit, timestamp time.Time) error {
	if commit == nil || commit.Round != 0 || len(commit.Signatures) != len(set.Validators) {
		return errors.New("B04_SIGNING_HISTORY")
	}
	for i, v := range set.Validators {
		sig := commit.Signatures[i]
		if sig.BlockIDFlag != types.BlockIDFlagCommit || !bytes.Equal(sig.ValidatorAddress, v.Address) || !sig.Timestamp.Equal(timestamp) || !v.PubKey.VerifySignature(commit.VoteSignBytes(chain, int32(i)), sig.Signature) {
			return errors.New("B04_SIGNING_HISTORY")
		}
	}
	return nil
}

func b04HistoryInventory(root string, height int64) error {
	public, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, name := range public {
		if name.Name() != "engine-genesis.json" && name.Name() != "native-roster.json" && name.Name() != "blocks" {
			return errors.New("B04_UNRECONCILED_PUBLIC_DUTY")
		}
	}
	expected := map[string]bool{fmt.Sprintf("validators-%d.json", height+1): true, "manifest.json": true}
	for h := int64(1); h <= height; h++ {
		for _, kind := range []string{"block", "commit", "validators"} {
			expected[fmt.Sprintf("%s-%d.json", kind, h)] = true
		}
		expected[fmt.Sprintf("manifest-%d.json", h)] = true
	}
	names, err := os.ReadDir(filepath.Join(root, "blocks"))
	if err != nil {
		return err
	}
	for _, name := range names {
		if !expected[name.Name()] {
			return errors.New("B04_EXTRA_SIGNING_HISTORY")
		}
		if _, err := b04ReadPublic(filepath.Join(root, "blocks", name.Name())); err != nil {
			return err
		}
	}
	// Roster files are written at every original height, even without a change.
	for h := int64(1); h <= height+1; h++ {
		if _, err := b04ReadPublic(filepath.Join(root, "blocks", fmt.Sprintf("validators-%d.json", h))); err != nil {
			return err
		}
	}
	return nil
}

func TestB04ResumeRefusesForeignRoot(t *testing.T) {
	f := s03Fixture{root: t.TempDir()}
	if _, err := b04ResumeExactPrefix(&f, []byte(`{"op":"resume_b04_exact_prefix"}`)); err == nil || f.genesis != nil || f.keys != nil {
		t.Fatal("foreign root admitted or refusal mutated driver")
	}
}

// Genuine signatures belong only to fresh test keys. The resume operation is
// exercised twice and both times must leave every retained byte unchanged.
func TestB04ResumeCompletePrefixAndRefusals(t *testing.T) {
	component := t.TempDir()
	public, decisions, custody := filepath.Join(component, "public"), filepath.Join(component, "driver-decisions"), filepath.Join(component, "producer-custody")
	for _, directory := range []string{public, decisions, custody} {
		if err := os.Mkdir(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path string, value interface{}) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil || os.WriteFile(path, raw, 0600) != nil {
			t.Fatal("test write", err)
		}
		return raw
	}
	seconds := int64(100)
	init := s03InitRequest{Op: "init", ChainID: "cec-b04-resume-focused", InitialSeconds: &seconds, AppHashHex: hex.EncodeToString(bytes.Repeat([]byte{1}, 32))}
	roster := make([]map[string]string, 4)
	for i := 0; i < 4; i++ {
		seed := bytes.Repeat([]byte{byte(i + 1)}, 32)
		key := ed25519.PrivKey(stded.NewKeyFromSeed(seed))
		init.Validators = append(init.Validators, struct {
			SeedHex string `json:"seed_hex"`
			Power   int64  `json:"power"`
		}{hex.EncodeToString(seed), 10})
		roster[i] = map[string]string{"comet_public_key_hex": hex.EncodeToString(key.PubKey().Bytes())}
		if err := os.WriteFile(filepath.Join(custody, fmt.Sprintf("native-%d", i)), seed, 0600); err != nil {
			t.Fatal(err)
		}
		clear(seed)
		clear(key)
	}
	// Match dpos_b04_native::fresh_fixture's complete mixed custody namespace,
	// not merely the four producer seeds. These additional bytes are inventory
	// inputs here; their financial/genesis cryptography belongs to Rust tests.
	otherCustody := []string{"purpose", "network", "finalizer", "descriptor", "nam-genesis", "genesis-partition-plan",
		"genesis-owner-proof-2-request.json", "genesis-owner-proof-2-response.json",
		"genesis-genesis-finalizer-request.json", "genesis-genesis-finalizer-response.json"}
	for i := 0; i < 4; i++ {
		otherCustody = append(otherCustody, fmt.Sprintf("operator-%d", i), fmt.Sprintf("metrics-%d", i), fmt.Sprintf("genesis-transport-key-%d-request.json", i))
		for _, purpose := range []string{"operator-admin", "consensus-pop"} {
			otherCustody = append(otherCustody, fmt.Sprintf("genesis-%s-%d-request.json", purpose, i), fmt.Sprintf("genesis-%s-%d-response.json", purpose, i))
		}
	}
	if len(otherCustody)+4 != 42 {
		t.Fatal("actual B04 custody namespace changed")
	}
	for _, name := range otherCustody {
		if err := os.WriteFile(filepath.Join(custody, name), []byte("retained other genesis duty\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	descriptor, _ := json.Marshal(map[string]interface{}{"schema_version": b04LocalSchema, "roster": roster, "staking": map[string]string{"local_profile_hex": b03AuthorityContinuityProfile}})
	app, _ := json.Marshal(map[string]string{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(descriptor)})
	init.AppStateHex = hex.EncodeToString(app)
	fresh := s03Fixture{root: public}
	t.Cleanup(fresh.clearKeys)
	initRaw := write(filepath.Join(decisions, "0000-request.json"), init)
	initialized, err := s08FixtureInit(&fresh, initRaw)
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(decisions, "0000-response.json"), initialized)
	for h := int64(1); h <= 2; h++ {
		at := seconds + (h-1)*12
		rows := evidenceSetWire(fresh.roster)
		raw := write(filepath.Join(decisions, fmt.Sprintf("%04d-request.json", h)), s07BlockRequest{Op: "block", Height: h, Header: init.AppHashHex, Evidence: "none", Seconds: &at, PreviousKeyed: rows, CurrentKeyed: rows, NextKeyed: rows})
		response, err := s07Block(&fresh, raw)
		if err != nil {
			t.Fatal(err)
		}
		write(filepath.Join(decisions, fmt.Sprintf("%04d-response.json", h)), response)
	}
	request := b04ResumeRequest{Op: "resume_b04_exact_prefix", Purpose: b04ResumePurpose, Height: 2, GenesisSHA: fresh.genesisSHA, TipHash: hex.EncodeToString(fresh.previousID.Hash)}
	raw := write(filepath.Join(decisions, "0003-request.json"), request)
	snapshot := func() map[string]string {
		out := map[string]string{}
		if err := filepath.WalkDir(component, func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !entry.IsDir() {
				contents, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				out[path] = digest(contents)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := snapshot()
	resumed := s03Fixture{root: public}
	response, err := b04ReconcilePrefix(&resumed, raw)
	if err != nil {
		t.Fatal(err)
	}
	defer resumed.clearKeys()
	if resumed.height != fresh.height || !resumed.previousID.Equals(fresh.previousID) || !bytes.Equal(resumed.previousResults, fresh.previousResults) || !reflect.DeepEqual(before, snapshot()) {
		t.Fatal("resume changed retained bytes or context")
	}
	write(filepath.Join(decisions, "0003-response.json"), response)
	raw = write(filepath.Join(decisions, "0004-request.json"), request)
	before = snapshot()
	again := s03Fixture{root: public}
	secondResume, err := b04ReconcilePrefix(&again, raw)
	if err != nil {
		t.Fatal("second complete zero-sign rejoin", err)
	}
	defer again.clearKeys()
	if !reflect.DeepEqual(before, snapshot()) {
		t.Fatal("second rejoin changed retained bytes")
	}
	for _, test := range []struct {
		name, path string
		change     func([]byte) []byte
	}{
		{"missing_response", filepath.Join(decisions, "0002-response.json"), func([]byte) []byte { return nil }},
		{"missing_custody", filepath.Join(custody, "native-1"), func([]byte) []byte { return nil }},
		{"missing_original_genesis_duty", filepath.Join(custody, "genesis-consensus-pop-0-response.json"), func([]byte) []byte { return nil }},
		{"empty_original_genesis_duty", filepath.Join(custody, "genesis-genesis-finalizer-response.json"), func([]byte) []byte { return []byte{} }},
		{"altered_original", filepath.Join(decisions, "0002-request.json"), func(raw []byte) []byte {
			var r s07BlockRequest
			if json.Unmarshal(raw, &r) != nil {
				t.Fatal("request")
			}
			r.Nanos++
			out, _ := json.Marshal(r)
			return out
		}},
		{"corrupt_signature", filepath.Join(public, "blocks", "commit-2.json"), func(raw []byte) []byte {
			var value map[string]interface{}
			if json.Unmarshal(raw, &value) != nil {
				t.Fatal("commit")
			}
			signed := value["signed_header"].(map[string]interface{})
			commit := signed["commit"].(map[string]interface{})
			sig := commit["signatures"].([]interface{})[0].(map[string]interface{})
			sig["signature"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
			out, _ := json.Marshal(value)
			return out
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			saved, err := os.ReadFile(test.path)
			if err != nil {
				t.Fatal(err)
			}
			changed := test.change(saved)
			if changed == nil {
				err = os.Remove(test.path)
			} else {
				err = os.WriteFile(test.path, changed, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := os.WriteFile(test.path, saved, 0600); err != nil {
					t.Fatal(err)
				}
			}()
			refused := s03Fixture{root: public}
			before := snapshot()
			if _, err := b04ReconcilePrefix(&refused, raw); err == nil || refused.genesis != nil || refused.keys != nil || refused.height != 0 || !reflect.DeepEqual(before, snapshot()) {
				t.Fatal("incomplete/altered history admitted or refusal mutated state")
			}
		})
	}
	t.Run("unknown_extra_custody_duty", func(t *testing.T) {
		path := filepath.Join(custody, "native-4")
		if err := os.WriteFile(path, bytes.Repeat([]byte{9}, 32), 0600); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(path)
		refused := s03Fixture{root: public}
		before := snapshot()
		if _, err := b04ReconcilePrefix(&refused, raw); err == nil || refused.keys != nil || !reflect.DeepEqual(before, snapshot()) {
			t.Fatal("unknown custody duty admitted or mutated")
		}
	})
	t.Run("survivors_independent_of_departed_custody", func(t *testing.T) {
		write(filepath.Join(decisions, "0004-response.json"), secondResume)
		// The surviving pool/node slots deliberately map to original generation
		// keys 0/2/3, rather than the unrelated pool/node positions 1/2/3.
		// Exactly generation key 1 departs; the native authority keeps three.
		survivorIndices := []int{0, 2, 3}
		sequence := 5
		for h := int64(3); h <= 38; h++ {
			current := evidenceSetWire(fresh.roster)
			previousSet, err := s07RosterAt(&fresh, h-1)
			if err != nil {
				t.Fatal(err)
			}
			next := current
			if h == 37 {
				next = nil
				for _, row := range current {
					if row.ConsensusKey == roster[survivorIndices[0]]["comet_public_key_hex"] || row.ConsensusKey == roster[survivorIndices[1]]["comet_public_key_hex"] || row.ConsensusKey == roster[survivorIndices[2]]["comet_public_key_hex"] {
						next = append(next, row)
					}
				}
			}
			at := seconds + (h-1)*12
			blockRequest := s07BlockRequest{Op: "block", Height: h, Header: init.AppHashHex, Evidence: "none", Seconds: &at, PreviousKeyed: evidenceSetWire(previousSet), CurrentKeyed: current, NextKeyed: next}
			blockRaw := write(filepath.Join(decisions, fmt.Sprintf("%04d-request.json", sequence)), blockRequest)
			response, err := s07Block(&fresh, blockRaw)
			if err != nil {
				t.Fatal(err)
			}
			write(filepath.Join(decisions, fmt.Sprintf("%04d-response.json", sequence)), response)
			sequence++
		}
		survivorDecisions := filepath.Join(component, "surviving-driver-decisions")
		survivorCustody := filepath.Join(component, "surviving-producer-custody")
		for _, directory := range []string{survivorDecisions, survivorCustody} {
			if err := os.Mkdir(directory, 0700); err != nil {
				t.Fatal(err)
			}
		}
		originalPublic := make([]string, 4)
		publicValidators := make([]map[string]interface{}, 4)
		for i, row := range roster {
			originalPublic[i] = row["comet_public_key_hex"]
			publicValidators[i] = map[string]interface{}{"public_key_hex": originalPublic[i], "power": int64(10)}
			if i == survivorIndices[0] || i == survivorIndices[1] || i == survivorIndices[2] {
				seed, err := os.ReadFile(filepath.Join(custody, fmt.Sprintf("native-%d", i)))
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(survivorCustody, fmt.Sprintf("native-%d", i)), seed, 0600); err != nil {
					t.Fatal(err)
				}
				clear(seed)
			}
		}
		projectedInit := map[string]interface{}{"op": "init_public", "chain_id": init.ChainID, "app_state_hex": init.AppStateHex, "app_hash_hex": init.AppHashHex, "initial_seconds": seconds, "validators": publicValidators}
		projection := make([]map[string]interface{}, 0, sequence*2)
		for seq := 0; seq < sequence; seq++ {
			for _, kind := range []string{"request", "response"} {
				name := fmt.Sprintf("%04d-%s.json", seq, kind)
				projected, err := os.ReadFile(filepath.Join(decisions, name))
				if err != nil {
					t.Fatal(err)
				}
				if seq == 0 && kind == "request" {
					clear(projected)
					projected, _ = json.Marshal(projectedInit)
				}
				if err := os.WriteFile(filepath.Join(survivorDecisions, name), projected, 0600); err != nil {
					t.Fatal(err)
				}
				projection = append(projection, map[string]interface{}{"name": name, "sha256": digest(projected), "bytes": len(projected)})
			}
		}
		selectionPath := filepath.Join(component, "surviving-prefix-selection.json")
		write(selectionPath, map[string]interface{}{"schema": "cec-dpos-b04-surviving-prefix-v1", "purpose": b04SurvivingPurpose, "height": 38, "genesis_sha256": fresh.genesisSHA, "tip_block_hash_hex": hex.EncodeToString(fresh.previousID.Hash), "original_public_keys_hex": originalPublic, "surviving_native_indices": survivorIndices, "decisions": projection})
		if err := os.Chmod(selectionPath, 0400); err != nil {
			t.Fatal(err)
		}
		// Preserve original evidence at another path. Neither original namespace
		// is available to the resumed producer, including the secret init.
		if err := os.Rename(decisions, filepath.Join(component, "retained-original-driver")); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(custody, filepath.Join(component, "retained-original-custody")); err != nil {
			t.Fatal(err)
		}
		fresh.clearKeys()
		resume := b04ResumeRequest{Op: "resume_b04_surviving_prefix", Purpose: b04SurvivingPurpose, Height: 38, GenesisSHA: fresh.genesisSHA, TipHash: hex.EncodeToString(fresh.previousID.Hash)}
		resumeRaw := write(filepath.Join(survivorDecisions, fmt.Sprintf("%04d-request.json", sequence)), resume)
		before := snapshot()
		survivor := s03Fixture{root: public}
		response, err := b04ReconcilePrefixMode(&survivor, resumeRaw, true)
		if err != nil {
			t.Fatal(err)
		}
		defer survivor.clearKeys()
		if len(survivor.keys) != 3 || !reflect.DeepEqual(before, snapshot()) {
			t.Fatal("survivor resume loaded departed keys or changed evidence")
		}
		t.Run("pool_slots_are_not_generation_indices", func(t *testing.T) {
			original, err := os.ReadFile(selectionPath)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := os.Chmod(selectionPath, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(selectionPath, original, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(selectionPath, 0400); err != nil {
					t.Fatal(err)
				}
			}()
			var crossed map[string]interface{}
			if err := json.Unmarshal(original, &crossed); err != nil {
				t.Fatal(err)
			}
			crossed["surviving_native_indices"] = []int{1, 2, 3}
			if err := os.Chmod(selectionPath, 0600); err != nil {
				t.Fatal(err)
			}
			write(selectionPath, crossed)
			if err := os.Chmod(selectionPath, 0400); err != nil {
				t.Fatal(err)
			}
			refused := s03Fixture{root: public}
			before := snapshot()
			if _, err := b04ReconcilePrefixMode(&refused, resumeRaw, true); err == nil || err.Error() != "B04_SURVIVING_CUT_MAPPING" || refused.keys != nil || !reflect.DeepEqual(before, snapshot()) {
				t.Fatal("generation-position guess bypassed authenticated H38 roster", err)
			}
		})
		write(filepath.Join(survivorDecisions, fmt.Sprintf("%04d-response.json", sequence)), response)
		sequence++
		at := seconds + 38*12
		rows := evidenceSetWire(survivor.roster)
		blockRaw := write(filepath.Join(survivorDecisions, fmt.Sprintf("%04d-request.json", sequence)), s07BlockRequest{Op: "block", Height: 39, Header: init.AppHashHex, Evidence: "none", Seconds: &at, PreviousKeyed: rows, CurrentKeyed: rows, NextKeyed: rows})
		blockResponse, err := s07Block(&survivor, blockRaw)
		if err != nil {
			t.Fatal("survivor-only genuine successor", err)
		}
		write(filepath.Join(survivorDecisions, fmt.Sprintf("%04d-response.json", sequence)), blockResponse)
		sequence++
		resume.Height, resume.TipHash = 39, hex.EncodeToString(survivor.previousID.Hash)
		resumeRaw = write(filepath.Join(survivorDecisions, fmt.Sprintf("%04d-request.json", sequence)), resume)
		rejoined := s03Fixture{root: public}
		if _, err := b04ReconcilePrefixMode(&rejoined, resumeRaw, true); err != nil {
			t.Fatal("retained survivor duty rejoin", err)
		}
		rejoined.clearKeys()
		seedPath := filepath.Join(survivorCustody, "native-0")
		if err := os.Rename(seedPath, filepath.Join(component, "retained-survivor-seed")); err != nil {
			t.Fatal(err)
		}
		missing := s03Fixture{root: public}
		if _, err := b04ReconcilePrefixMode(&missing, resumeRaw, true); err == nil || missing.keys != nil {
			t.Fatal("missing surviving private history admitted")
		}
	})

}

// Fresh temporary P3 component keys and signed-format history only. The restore
// operation itself never signs or changes any retained bytes, including at H0.
func TestB10P6ResumeH0AndCompletePrefix(t *testing.T) {
	testB10P3ResumeH0AndCompletePrefix(t, b10P6Prefix)
}
func TestB10P5ResumeH0AndCompletePrefix(t *testing.T) {
	testB10P3ResumeH0AndCompletePrefix(t, b10P5Prefix)
}
func TestB10P4ResumeH0AndCompletePrefix(t *testing.T) {
	testB10P3ResumeH0AndCompletePrefix(t, b10P4Prefix)
}
func TestB10P3ResumeH0AndCompletePrefix(t *testing.T) {
	testB10P3ResumeH0AndCompletePrefix(t, b10P3V1Prefix)
}
func TestB10P3F1ResumeH0AndCompletePrefix(t *testing.T) {
	testB10P3ResumeH0AndCompletePrefix(t, b10P3F1Prefix)
}
func TestB10P6ResumeH0BeforeTargetProof(t *testing.T) {
	testB10P3ResumeH0AndCompletePrefixMode(t, b10P6Prefix, true)
}
func testB10P3ResumeH0AndCompletePrefix(t *testing.T, selection b10P3PrefixSelection) {
	testB10P3ResumeH0AndCompletePrefixMode(t, selection, false)
}
func testB10P3ResumeH0AndCompletePrefixMode(t *testing.T, selection b10P3PrefixSelection, beforeTargetProof bool) {
	component := t.TempDir()
	public, decisions, custody, genesisDuties := filepath.Join(component, "public"), filepath.Join(component, "driver-decisions"), filepath.Join(component, "custody"), filepath.Join(component, "genesis-signing")
	for _, directory := range []string{public, decisions, custody, genesisDuties} {
		if err := os.Mkdir(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path string, value interface{}) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil || os.WriteFile(path, raw, 0600) != nil {
			t.Fatal("test write", err)
		}
		return raw
	}
	request := map[string]interface{}{"op": "init", "chain_id": "cec-b10-p3-resume-component", "app_hash_hex": hex.EncodeToString(bytes.Repeat([]byte{1}, 32))}
	var validators []map[string]interface{}
	var roster []map[string]string
	for i := 0; i < 5; i++ {
		_, key, err := stded.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		name := "unused-successor.seed"
		if i < 4 {
			name = fmt.Sprintf("native-%d.seed", i)
			validators = append(validators, map[string]interface{}{"seed_hex": hex.EncodeToString(key.Seed()), "power": int64(10)})
			roster = append(roster, map[string]string{"comet_public_key_hex": hex.EncodeToString(key.Public().(stded.PublicKey))})
			message := bytes.Repeat([]byte{byte(i + 1)}, 32)
			write(filepath.Join(genesisDuties, fmt.Sprintf("consensus-pop-%d.request", i)), map[string]interface{}{"public": hex.EncodeToString(key.Public().(stded.PublicKey)), "message": hex.EncodeToString(message), "signature": nil})
			write(filepath.Join(genesisDuties, fmt.Sprintf("consensus-pop-%d.response", i)), map[string]interface{}{"public": hex.EncodeToString(key.Public().(stded.PublicKey)), "message": hex.EncodeToString(message), "signature": hex.EncodeToString(stded.Sign(key, message))})
		} else {
			request["successor_seed_hex"] = hex.EncodeToString(key.Seed())
		}
		if os.WriteFile(filepath.Join(custody, name), key.Seed(), 0600) != nil {
			t.Fatal("custody")
		}
		clear(key)
	}
	request["validators"] = validators
	otherCustody := []string{"finalizer.seed", "issuer.seed", "rotated.seed", "asset.id", "noexp-asset.id", "expired-asset.id", "owner.seed", "network.id"}
	if selection.operation == b10P4Prefix.operation || (selection.operation == b10P6Prefix.operation || selection.operation == b10P7Prefix.operation) {
		otherCustody = []string{"finalizer.seed", "issuer.seed", "target-owner.seed", "bond.secret", "owner.seed", "network.id"}
		if !beforeTargetProof {
			if os.WriteFile(filepath.Join(custody, "target-output.opening"), bytes.Repeat([]byte{9}, 104), 0600) != nil {
				t.Fatal("retained target opening")
			}
		}
	}
	if selection.operation == b10P5Prefix.operation {
		otherCustody = []string{"finalizer.seed", "issuer.seed", "target-owner.seed", "bond.secret", "owner.seed", "network.id", "swap-claim.preimage", "swap-refund.preimage"}
	}
	for i := 0; i < 4; i++ {
		otherCustody = append(otherCustody, fmt.Sprintf("operator-%d.seed", i))
	}
	for _, name := range otherCustody {
		if os.WriteFile(filepath.Join(custody, name), bytes.Repeat([]byte{9}, 32), 0600) != nil {
			t.Fatal("other custody")
		}
	}
	var otherDuties []string
	for _, purpose := range []string{"owner-proof-2", "genesis-finalizer"} {
		for _, phase := range []string{"request", "response"} {
			otherDuties = append(otherDuties, purpose+"."+phase)
		}
	}
	for i := 0; i < 4; i++ {
		otherDuties = append(otherDuties, fmt.Sprintf("transport-key-%d.request", i))
		for _, phase := range []string{"request", "response"} {
			otherDuties = append(otherDuties, fmt.Sprintf("operator-admin-%d.%s", i, phase))
		}
	}
	for _, name := range otherDuties {
		if os.WriteFile(filepath.Join(genesisDuties, name), []byte("other original genesis duty\n"), 0600) != nil {
			t.Fatal("other genesis duty")
		}
	}
	descriptor, _ := json.Marshal(map[string]interface{}{"schema_version": selection.schema, "roster": roster, "staking": map[string]string{"local_profile_hex": selection.profile}})
	app, _ := json.Marshal(map[string]string{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(descriptor)})
	request["app_state_hex"] = hex.EncodeToString(app)
	producer := s03Fixture{root: public}
	t.Cleanup(producer.clearKeys)
	initRaw := write(filepath.Join(decisions, "0000-request.json"), request)
	initialized, err := s08FixtureInit(&producer, initRaw)
	if err != nil {
		t.Fatal(err)
	}
	initialized.(map[string]interface{})["native_evidence_params"] = s07NativeEvidenceParams(&producer)
	write(filepath.Join(decisions, "0000-response.json"), initialized)
	snapshot := func() map[string]string {
		out := map[string]string{}
		if err := filepath.WalkDir(component, func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !entry.IsDir() {
				raw, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				out[path] = digest(raw)
				clear(raw)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	sequence := 1
	resumeRequest := func(height int64, tip string) []byte {
		return write(filepath.Join(decisions, fmt.Sprintf("%04d-request.json", sequence)), b04ResumeRequest{Op: selection.operation, Purpose: selection.purpose, Height: height, GenesisSHA: producer.genesisSHA, TipHash: tip})
	}
	restore := func(raw []byte) s03Fixture {
		t.Helper()
		before := snapshot()
		restored := s03Fixture{root: public}
		result, err := b04ReconcilePrefixSelection(&restored, raw, false, &selection)
		if err != nil {
			t.Fatal(err)
		}
		if result.(map[string]interface{})["new_signatures"] != 0 || !reflect.DeepEqual(before, snapshot()) {
			t.Fatal("restore signed or changed retained bytes")
		}
		write(filepath.Join(decisions, fmt.Sprintf("%04d-response.json", sequence)), result)
		sequence++
		return restored
	}
	// Repeat H0 restoration proves that an original zero-height resume remains
	// ordinary retained history, without manufacturing a block or roster export.
	if beforeTargetProof {
		raw := resumeRequest(0, "")
		for _, path := range []string{filepath.Join(decisions, "0000-response.json"), filepath.Join(custody, "native-1.seed"), filepath.Join(genesisDuties, "consensus-pop-1.response")} {
			saved, err := os.ReadFile(path)
			if err != nil || os.Remove(path) != nil {
				t.Fatal("H0 refusal fixture", err)
			}
			before := snapshot()
			refused := s03Fixture{root: public}
			if _, err := b04ReconcilePrefixSelection(&refused, raw, false, &selection); err == nil || refused.keys != nil || !reflect.DeepEqual(before, snapshot()) {
				t.Fatal("pre-proof H0 accepted missing original duty or changed retained bytes")
			}
			if os.WriteFile(path, saved, 0600) != nil {
				t.Fatal("restore H0 refusal fixture")
			}
			clear(saved)
		}
		h0 := restore(raw)
		defer h0.clearKeys()
		if h0.height != 0 || len(h0.keys) != 5 || !h0.previousID.IsZero() {
			t.Fatal("pre-proof H0 changed signing position")
		}
		// A prior resume is another durable decision. Only the sole original
		// init pair receives this narrow pre-proof inventory exception.
		raw = resumeRequest(0, "")
		before := snapshot()
		refused := s03Fixture{root: public}
		if _, err := b04ReconcilePrefixSelection(&refused, raw, false, &selection); err == nil || refused.keys != nil || !reflect.DeepEqual(before, snapshot()) {
			t.Fatal("later H0 decision accepted missing target opening")
		}
		return
	}
	h0 := restore(resumeRequest(0, ""))
	defer h0.clearKeys()
	h0Again := restore(resumeRequest(0, ""))
	defer h0Again.clearKeys()
	if h0.height != 0 || len(h0.keys) != 5 || !h0.previousID.IsZero() || len(h0Again.keys) != 5 {
		t.Fatal("H0 restored a new identity or signing position")
	}
	if _, err := b10P3ResumeSelectedExactPrefix(&s03Fixture{root: public}, []byte(`{"op":"resume_b10_p3_exact_prefix"}`), selection); err == nil {
		t.Fatal("foreign P3 root admitted")
	}
	for height := int64(1); height <= 2; height++ {
		seconds := int64(100) + (height-1)*12
		rows := evidenceSetWire(h0Again.roster)
		raw := write(filepath.Join(decisions, fmt.Sprintf("%04d-request.json", sequence)), s07BlockRequest{Op: "block", Height: height, Header: request["app_hash_hex"].(string), Evidence: "none", Seconds: &seconds, Nanos: 123, PreviousKeyed: rows, CurrentKeyed: rows, NextKeyed: rows})
		response, err := s07Block(&h0Again, raw)
		if err != nil {
			t.Fatal(err)
		}
		write(filepath.Join(decisions, fmt.Sprintf("%04d-response.json", sequence)), response)
		sequence++
	}
	raw := resumeRequest(2, hex.EncodeToString(h0Again.previousID.Hash))
	before := snapshot()
	restored := s03Fixture{root: public}
	result, err := b04ReconcilePrefixSelection(&restored, raw, false, &selection)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.clearKeys()
	if restored.height != 2 || !restored.previousID.Equals(h0Again.previousID) || result.(map[string]interface{})["new_signatures"] != 0 || !reflect.DeepEqual(before, snapshot()) {
		t.Fatal("signed prefix restore changed state")
	}
	refusalPaths := []string{filepath.Join(decisions, "0000-response.json"), filepath.Join(custody, "native-1.seed"), filepath.Join(genesisDuties, "consensus-pop-1.response")}
	if selection.operation == b10P6Prefix.operation || selection.operation == b10P7Prefix.operation {
		refusalPaths = append(refusalPaths, filepath.Join(custody, "target-output.opening"))
	}
	for _, path := range refusalPaths {
		saved, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if os.Remove(path) != nil {
			t.Fatal("remove refusal fixture")
		}
		refused := s03Fixture{root: public}
		before := snapshot()
		_, err = b04ReconcilePrefixSelection(&refused, raw, false, &selection)
		if err == nil || refused.genesis != nil || refused.keys != nil || !reflect.DeepEqual(before, snapshot()) {
			t.Fatal("incomplete original duty accepted")
		}
		if os.WriteFile(path, saved, 0600) != nil {
			t.Fatal("restore refusal fixture")
		}
		clear(saved)
	}
}
