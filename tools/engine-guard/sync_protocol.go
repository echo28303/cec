package main

// This file defines the bounded, local operational-control wire contract.
// A control response never establishes CEC payment validity or root eligibility.

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"strconv"
	"time"
	"unicode/utf8"
)

const (
	syncControlSchema       = "cec-native-sync-control-v0"
	syncSignerStatus        = "signer_status"
	syncControlSocketName   = "sync-control.sock"
	syncMaxRequestBytes     = 1024 * 1024
	syncMaxCommitBytes      = 512 * 1024
	syncMaxResponseBytes    = 4096
	syncMaxConnections      = 4
	syncMaxJSONDepth        = 16
	syncMaxJSONTokens       = 131072
	syncControlIOTimeout    = 2 * time.Second
	syncLifecycleTimeout    = 15 * time.Second
	syncRestartCooldown     = 60 * time.Second
	syncMaxObservedHeights  = 16
	syncRequestCycleTimeout = 60 * time.Second
)

// syncContext is supplied from the already-verified retained guard binding,
// never from a peer or from a mutable native RPC response.
type syncContext struct {
	RunID         string `json:"run_id"`
	CECConfigHash string `json:"cec_config_hash"`
	GenesisSHA256 string `json:"genesis_sha256"`
	NodeID        string `json:"node_id"`
}

func (c syncContext) valid() bool {
	return syncHex(c.RunID, 16) && syncHex(c.CECConfigHash, 32) && syncHex(c.GenesisSHA256, 32) && syncHex(c.NodeID, 20)
}

type syncRequest struct {
	Context              syncContext
	Command              string
	RequestID            string
	SessionNonce         string
	ExpectedHeight       int64
	ExpectedControlEpoch uint64
	CommitResponse       json.RawMessage
}

type syncSigningHistory struct {
	PublicKeyHex     string `json:"public_key_hex"`
	Height           string `json:"height"`
	Round            int32  `json:"round"`
	Step             int8   `json:"step"`
	JournalSequence  string `json:"journal_sequence"`
	JournalTipSHA256 string `json:"journal_tip_sha256"`
}

type syncResponse struct {
	PrivateSigningHeight string              `json:"private_signing_height"`
	SignerUsable         bool                `json:"signer_usable"`
	SignerReason         string              `json:"signer_reason"`
	SigningHistory       *syncSigningHistory `json:"signing_history,omitempty"`
	Schema               string              `json:"schema"`
	syncContext
	RequestID         string `json:"request_id"`
	SessionNonce      string `json:"session_nonce"`
	ControlEpoch      string `json:"control_epoch"`
	Outcome           string `json:"outcome"`
	Code              string `json:"code"`
	NativeHeight      string `json:"native_height"`
	BlockIDHash       string `json:"block_id_hash"`
	AppHash           string `json:"app_hash"`
	BlockSync         bool   `json:"block_sync"`
	TransitionPending bool   `json:"transition_pending"`
}

func syncHex(value string, size int) bool {
	if len(value) != size*2 {
		return false
	}
	b, err := hex.DecodeString(value)
	return err == nil && hex.EncodeToString(b) == value
}

func syncProtocolError() error { return errors.New("native sync control protocol refused") }

// The transport sets a single read/write deadline before calling either frame
// function. Reading the size first avoids allocating an attacker-selected body.
func readSyncFrame(r io.Reader, maximum uint32) ([]byte, error) {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, syncProtocolError()
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > maximum {
		return nil, syncProtocolError()
	}
	b := make([]byte, int(n))
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, syncProtocolError()
	}
	return b, nil
}

func writeSyncFrame(w io.Writer, b []byte, maximum uint32) error {
	if len(b) == 0 || uint64(len(b)) > uint64(maximum) {
		return syncProtocolError()
	}
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(b)))
	for _, part := range [][]byte{size[:], b} {
		for len(part) != 0 {
			n, err := w.Write(part)
			if err != nil || n <= 0 || n > len(part) {
				return syncProtocolError()
			}
			part = part[n:]
		}
	}
	return nil
}

// encoding/json normally accepts duplicate members and replaces invalid UTF-8.
// Neither ambiguity is accepted at this operational authority boundary. The
// token/depth bounds apply to the embedded public native commit as well.
func syncUniqueJSON(raw []byte) bool {
	if len(raw) == 0 || len(raw) > syncMaxRequestBytes || !utf8.Valid(raw) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	tokens := 0
	var value func(int) bool
	value = func(depth int) bool {
		if depth > syncMaxJSONDepth || tokens >= syncMaxJSONTokens {
			return false
		}
		token, err := d.Token()
		tokens++
		if err != nil {
			return false
		}
		delimiter, compound := token.(json.Delim)
		if !compound {
			return true
		}
		switch delimiter {
		case '{':
			seen := make(map[string]bool)
			for d.More() {
				if tokens >= syncMaxJSONTokens {
					return false
				}
				key, err := d.Token()
				tokens++
				name, ok := key.(string)
				if err != nil || !ok || seen[name] {
					return false
				}
				seen[name] = true
				if !value(depth + 1) {
					return false
				}
			}
		case '[':
			for d.More() {
				if !value(depth + 1) {
					return false
				}
			}
		default:
			return false
		}
		end, err := d.Token()
		tokens++
		return err == nil && ((delimiter == '{' && end == json.Delim('}')) || (delimiter == '[' && end == json.Delim(']')))
	}
	if !value(0) || tokens > syncMaxJSONTokens {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}

func syncExactObject(raw []byte, required []string) (map[string]json.RawMessage, bool) {
	raw = bytes.TrimSpace(raw)
	var object map[string]json.RawMessage
	if len(raw) == 0 || raw[0] != '{' || json.Unmarshal(raw, &object) != nil || len(object) != len(required) {
		return nil, false
	}
	for _, field := range required {
		if _, ok := object[field]; !ok {
			return nil, false
		}
	}
	return object, true
}

func syncString(raw json.RawMessage) (string, bool) {
	var value string
	if len(raw) < 2 || raw[0] != '"' || json.Unmarshal(raw, &value) != nil {
		return "", false
	}
	return value, true
}

func decodeSyncRequest(raw []byte) (syncRequest, error) {
	var request syncRequest
	if !syncUniqueJSON(raw) {
		return request, syncProtocolError()
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return request, syncProtocolError()
	}
	command, ok := syncString(fields["command"])
	if !ok || (command != "status" && command != syncSignerStatus && command != "catch_up_once") {
		return request, syncProtocolError()
	}
	required := []string{"schema", "command", "run_id", "cec_config_hash", "genesis_sha256", "node_id", "request_id", "session_nonce"}
	if command == "catch_up_once" {
		required = append(required, "expected_height", "expected_control_epoch", "commit_response")
	}
	fields, ok = syncExactObject(bytes.TrimSpace(raw), required)
	if !ok {
		return request, syncProtocolError()
	}
	values := make(map[string]string)
	for _, key := range required {
		if key == "commit_response" {
			continue
		}
		value, valid := syncString(fields[key])
		if !valid {
			return request, syncProtocolError()
		}
		values[key] = value
	}
	request.Context = syncContext{RunID: values["run_id"], CECConfigHash: values["cec_config_hash"], GenesisSHA256: values["genesis_sha256"], NodeID: values["node_id"]}
	request.Command, request.RequestID, request.SessionNonce = command, values["request_id"], values["session_nonce"]
	if values["schema"] != syncControlSchema || !request.Context.valid() || !syncHex(request.RequestID, 16) || (request.SessionNonce != "" && !syncHex(request.SessionNonce, 32)) {
		return syncRequest{}, syncProtocolError()
	}
	if command != "catch_up_once" {
		return request, nil
	}
	if !syncHex(request.SessionNonce, 32) {
		return syncRequest{}, syncProtocolError()
	}
	height, err := strconv.ParseInt(values["expected_height"], 10, 64)
	if err != nil || height < 0 || height == math.MaxInt64 || strconv.FormatInt(height, 10) != values["expected_height"] {
		return syncRequest{}, syncProtocolError()
	}
	epoch, err := strconv.ParseUint(values["expected_control_epoch"], 10, 64)
	if err != nil || strconv.FormatUint(epoch, 10) != values["expected_control_epoch"] {
		return syncRequest{}, syncProtocolError()
	}
	commit := bytes.TrimSpace(fields["commit_response"])
	if len(commit) == 0 || len(commit) > syncMaxCommitBytes || commit[0] != '{' {
		return syncRequest{}, syncProtocolError()
	}
	request.ExpectedHeight = height
	request.ExpectedControlEpoch = epoch
	request.CommitResponse = append(json.RawMessage(nil), commit...)
	return request, nil
}
