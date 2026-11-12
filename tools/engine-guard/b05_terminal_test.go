package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	abci "github.com/cometbft/cometbft/abci/types"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	"github.com/cometbft/cometbft/proxy"
	"github.com/cometbft/cometbft/types"
)

// The real current application produces this response in the independent Rust
// signed-offline terminal fixture. The private guard identity here is fresh and
// independent of both the native campaign and all retained signing histories.
func TestB05CurrentTerminalGuardFromJob(t *testing.T) {
	path := os.Getenv("CEC_B05_TERMINAL_GUARD_JOB")
	if path == "" {
		t.Skip("explicit fresh B05 offline terminal response only")
	}
	root := "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b05/offline-terminal"
	if path != filepath.Join(root, "terminal-guard-job.json") {
		t.Fatal("exact B05 terminal job")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != path {
		t.Fatal("terminal job identity")
	}
	var job struct {
		Schema    string `json:"schema"`
		Height    int64  `json:"height"`
		BlockHash string `json:"block_hash_hex"`
		Config    string `json:"config_hash_hex"`
		Response  string `json:"finalize_response_hex"`
	}
	raw, err := readFile(path, true, maxPrivateFile)
	if err != nil || strictJSON(raw, &job) != nil || job.Schema != "cec-dpos-b05-terminal-guard-job-v1" || job.Height != 3 || !lowerHex(job.BlockHash, 32) || !lowerHex(job.Config, 32) {
		t.Fatal("terminal job encoding/context")
	}
	responseRaw, err := hex.DecodeString(job.Response)
	var response abci.ResponseFinalizeBlock
	if err != nil || hex.EncodeToString(responseRaw) != job.Response || response.Unmarshal(responseRaw) != nil {
		t.Fatal("actual terminal response protobuf")
	}
	genesisRaw, err := readFile(filepath.Join(root, "public", "engine-genesis.json"), false, 64*1024*1024)
	var genesis types.GenesisDoc
	if err != nil || cmtjson.Unmarshal(genesisRaw, &genesis) != nil || genesis.ValidateAndComplete() != nil {
		t.Fatal("current terminal genesis")
	}
	descriptor, err := readDposP3Descriptor(&genesis, job.Config)
	if err != nil || descriptor == nil || descriptor.Schema != continuityDescriptorSchema {
		t.Fatal("current terminal profile", err)
	}
	terminalProfile := operationalDescriptor(descriptor.Schema)
	hash, _ := hex.DecodeString(job.BlockHash)
	request := &abci.RequestFinalizeBlock{Height: job.Height, Hash: hash}
	fence, err := terminalEvent(request, &response, job.Config)
	if err != nil || fence == nil {
		t.Fatal("real current terminal event", err)
	}
	o := fixtureWithCECContext(t, job.Config)
	g := openTest(t, o)
	g.terminalProfile = terminalProfile // Same current descriptor family admitted by production provider.
	app := &terminalHandshakeApp{request: request, response: &response}
	client, err := (terminalClientCreator{ClientCreator: proxy.NewLocalClientCreator(app), guard: g}).NewABCIClient()
	if err != nil || client.Start() != nil {
		t.Fatal("terminal client")
	}
	defer client.Stop()
	if _, err = client.FinalizeBlock(context.Background(), request); err != nil {
		t.Fatal("production callback/fence", err)
	}
	if g.terminalFence == nil || app.committed {
		t.Fatal("fence mistaken for Commit")
	}
	assertTerminalRefusal(t, g, job.Height+1)
	if _, err = client.Commit(context.Background(), &abci.RequestCommit{}); err != nil || !app.committed || app.commits != 1 {
		t.Fatal("separate Commit", err)
	}
	sequence := g.journal.sequence
	if g.fenceTerminal(request, &response) != nil || sequence != g.journal.sequence {
		t.Fatal("exact terminal replay duplicated fence")
	}
	before := append([]byte(nil), g.expectedState...)
	if g.Close() != nil {
		t.Fatal("terminal close")
	}
	g = openTest(t, o)
	g.terminalProfile = terminalProfile
	assertTerminalRefusal(t, g, job.Height+1)
	if g.terminalFence == nil || g.terminalFence.Height != job.Height || g.journal.sequence != sequence || !bytes.Equal(before, g.expectedState) {
		t.Fatal("terminal fence ordinary reopen")
	}
	if g.terminalRequest(job.Height+1, hash) == nil {
		t.Fatal("post-H execution after reopen")
	}
	changed := *request
	changed.Hash = bytes.Repeat([]byte{0x99}, 32)
	if g.terminalRequest(job.Height, changed.Hash) == nil {
		t.Fatal("changed terminal body accepted")
	}
	out, _ := json.Marshal(map[string]interface{}{"schema": "cec-dpos-b05-terminal-guard-result-v1", "status": "PASS", "height": job.Height, "source_block_hash_hex": job.BlockHash, "source_config_hash_hex": job.Config, "scope": "real current terminal response validated, independent fresh guard callback/fence/Commit/reopen; application writer and engine Save established separately", "fence_before_commit": true, "post_h_signing_and_execution_refused": true})
	f, err := os.OpenFile(filepath.Join(root, "terminal-guard-result.json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write(append(out, '\n')); err != nil || f.Sync() != nil || f.Close() != nil {
		t.Fatal("guard result persistence")
	}
}

func TestB05StoppedPublicCaptureFromJob(t *testing.T) {
	path := os.Getenv("CEC_B05_CAPTURE_JOB")
	if path == "" {
		t.Skip("explicit B05 stopped capture job only")
	}
	raw, err := readFile(path, true, maxPrivateFile)
	var job b03F1CaptureJob
	if err != nil || strictJSON(raw, &job) != nil || job.Run != b05CaptureNativeRoot || job.Schema != "cec-b05-stopped-public-history-job-v1" {
		t.Fatal("B05 exact stopped capture job")
	}
	result, err := b03F1Capture(job)
	if err != nil {
		t.Fatal("B05 stopped capture refused", err)
	}
	raw, err = json.MarshalIndent(result, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	total := result.OutputBytes
	if _, err = captureWrite(job.Output, "capture.json", append(raw, '\n'), &total, nsrCaptureTotal, true); err != nil || syncDirectory(job.Output, osDisk{}, "b05_capture_complete") != nil {
		t.Fatal("B05 stopped capture persistence")
	}
}

func TestB05StoppedCaptureExactBindings(t *testing.T) {
	job := b03F1CaptureJob{Schema: "cec-b05-stopped-public-history-job-v1", Run: b05CaptureNativeRoot, RunID: hex.EncodeToString(bytes.Repeat([]byte{1}, 16)), ConfigHash: hex.EncodeToString(bytes.Repeat([]byte{2}, 32)), Genesis: hex.EncodeToString(bytes.Repeat([]byte{3}, 32)), Image: hex.EncodeToString(bytes.Repeat([]byte{4}, 32)), ExpectedHeight: 3, Output: filepath.Join(b05CaptureNativeRoot, "captures", "focused"), Slots: []b03F1CaptureSlot{{Index: 4, PublicKey: hex.EncodeToString(bytes.Repeat([]byte{5}, 32)), NativeConfig: hex.EncodeToString(bytes.Repeat([]byte{6}, 32)), ExpectedAppHash: hex.EncodeToString(bytes.Repeat([]byte{7}, 32)), ExpectedHeight: 3}}}
	if err := b03F1CaptureJobShape(job); err != nil {
		t.Fatal(err)
	}
	_, schema := b03FollowupCaptureSchemas(job.Run)
	if schema != "cec-b05-stopped-public-history-capture-v1" {
		t.Fatal("capture consumer schema")
	}
	for _, mutation := range []string{"root", "schema", "slot"} {
		t.Run(mutation, func(t *testing.T) {
			bad := job
			bad.Slots = append([]b03F1CaptureSlot(nil), job.Slots...)
			switch mutation {
			case "root":
				bad.Run = b03F2NativeRoot
			case "schema":
				bad.Schema = "cec-b03-f2-stopped-public-history-job-v1"
			case "slot":
				bad.Slots[0].Index = 5
			}
			if b03F1CaptureJobShape(bad) == nil {
				t.Fatal("crossed B05 capture accepted")
			}
		})
	}
}
