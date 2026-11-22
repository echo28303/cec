package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func syncTestRequest(t *testing.T, command string) map[string]interface{} {
	t.Helper()
	request := map[string]interface{}{
		"schema": syncControlSchema, "command": command, "run_id": strings.Repeat("11", 16),
		"cec_config_hash": strings.Repeat("22", 32), "genesis_sha256": strings.Repeat("33", 32),
		"node_id": strings.Repeat("44", 20), "request_id": strings.Repeat("55", 16), "session_nonce": "",
	}
	if command == "catch_up_once" {
		request["session_nonce"] = strings.Repeat("66", 32)
		request["expected_height"] = "0"
		request["expected_control_epoch"] = "1"
		request["commit_response"] = map[string]interface{}{"placeholder": true}
	}
	return request
}

func syncEncodeTest(t *testing.T, value interface{}) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal("synthetic JSON encoding failed")
	}
	return raw
}

func TestSyncRequestExactSchema(t *testing.T) {
	for _, command := range []string{"status", syncSignerStatus, "catch_up_once"} {
		request := syncTestRequest(t, command)
		decoded, err := decodeSyncRequest(syncEncodeTest(t, request))
		if err != nil || decoded.Command != command || !decoded.Context.valid() {
			t.Fatal("valid exact synthetic control request refused")
		}
		for _, key := range []string{"schema", "run_id", "node_id", "request_id", "session_nonce"} {
			broken := syncTestRequest(t, command)
			delete(broken, key)
			if _, err = decodeSyncRequest(syncEncodeTest(t, broken)); err == nil {
				t.Fatal("missing control field accepted")
			}
		}
	}
	for _, mutation := range []func(map[string]interface{}){
		func(m map[string]interface{}) { m["extra"] = "unrecognized" },
		func(m map[string]interface{}) { m["command"] = "provision" },
		func(m map[string]interface{}) { m["run_id"] = strings.Repeat("A1", 16) },
		func(m map[string]interface{}) { m["request_id"] = strings.Repeat("55", 17) },
		func(m map[string]interface{}) { m["session_nonce"] = "" },
		func(m map[string]interface{}) { m["expected_height"] = 1 },
		func(m map[string]interface{}) { m["expected_height"] = "01" },
		func(m map[string]interface{}) { m["expected_height"] = "-1" },
		func(m map[string]interface{}) { m["expected_height"] = "9223372036854775807" },
		func(m map[string]interface{}) { delete(m, "expected_control_epoch") },
		func(m map[string]interface{}) { m["expected_control_epoch"] = 1 },
		func(m map[string]interface{}) { m["expected_control_epoch"] = "01" },
		func(m map[string]interface{}) { m["expected_control_epoch"] = "-1" },
		func(m map[string]interface{}) { m["expected_control_epoch"] = "+1" },
		func(m map[string]interface{}) { m["expected_control_epoch"] = "18446744073709551616" },
		func(m map[string]interface{}) { m["commit_response"] = nil },
		func(m map[string]interface{}) {
			m["commit_response"] = map[string]string{"body": strings.Repeat("x", syncMaxCommitBytes)}
		},
	} {
		request := syncTestRequest(t, "catch_up_once")
		mutation(request)
		if _, err := decodeSyncRequest(syncEncodeTest(t, request)); err == nil {
			t.Fatal("malformed synthetic control request accepted")
		}
	}
}

func TestSyncEpochCanonicalEncodingAndDuplicateRefusal(t *testing.T) {
	for _, value := range []string{"0", "1", "18446744073709551615"} {
		request := syncTestRequest(t, "catch_up_once")
		request["expected_control_epoch"] = value
		if _, err := decodeSyncRequest(syncEncodeTest(t, request)); err != nil {
			t.Fatal("canonical bounded epoch encoding refused")
		}
	}
	valid := syncEncodeTest(t, syncTestRequest(t, "catch_up_once"))
	for _, key := range []string{"expected_control_epoch", `expected_control_\u0065poch`} {
		duplicate := append([]byte(`{"`+key+`":"1",`), valid[1:]...)
		if _, err := decodeSyncRequest(duplicate); err == nil {
			t.Fatal("duplicate epoch authority accepted")
		}
	}
	for _, command := range []string{"status", syncSignerStatus} {
		status := syncTestRequest(t, command)
		status["expected_control_epoch"] = "1"
		if _, err := decodeSyncRequest(syncEncodeTest(t, status)); err == nil {
			t.Fatal("status caller selected the server epoch")
		}
	}
}

func TestSyncJSONAmbiguityAndBounds(t *testing.T) {
	valid := syncEncodeTest(t, syncTestRequest(t, "status"))
	duplicates := append([]byte(`{"schema":"cec-native-sync-control-v0",`), valid[1:]...)
	for _, raw := range [][]byte{
		duplicates,
		append(append([]byte(nil), valid...), []byte("{}")...),
		[]byte(`{"outer":{"same":1,"same":2}}`),
		[]byte(`{"outer":{"same":1,"\u0073ame":2}}`),
		[]byte("{\"bad\":\"\xff\"}"),
		[]byte(strings.Repeat("[", syncMaxJSONDepth+2) + "0" + strings.Repeat("]", syncMaxJSONDepth+2)),
		[]byte(`{"large":"` + strings.Repeat("x", syncMaxRequestBytes) + `"}`),
	} {
		if syncUniqueJSON(raw) {
			t.Fatal("ambiguous or unbounded JSON accepted")
		}
	}
	if !syncUniqueJSON([]byte(" {\"array\":[1,true,null,\"text\"]} \n")) {
		t.Fatal("ordinary bounded JSON refused")
	}
}

type syncCountingReader struct {
	header    []byte
	bodyReads int
}

func (reader *syncCountingReader) Read(output []byte) (int, error) {
	if len(reader.header) != 0 {
		n := copy(output, reader.header)
		reader.header = reader.header[n:]
		return n, nil
	}
	reader.bodyReads++
	return 0, io.EOF
}

type syncShortWriter struct{ bytes.Buffer }

func (writer *syncShortWriter) Write(raw []byte) (int, error) {
	if len(raw) > 1 {
		raw = raw[:1]
	}
	return writer.Buffer.Write(raw)
}

func TestSyncFramingRejectsBeforeBodyAllocation(t *testing.T) {
	for _, length := range []uint32{0, syncMaxRequestBytes + 1, ^uint32(0)} {
		var prefix [4]byte
		binary.BigEndian.PutUint32(prefix[:], length)
		reader := &syncCountingReader{header: prefix[:]}
		if _, err := readSyncFrame(reader, syncMaxRequestBytes); err == nil || reader.bodyReads != 0 {
			t.Fatal("oversized frame caused a body read")
		}
	}
	writer := &syncShortWriter{}
	want := []byte("bounded-frame")
	if writeSyncFrame(writer, want, syncMaxResponseBytes) != nil {
		t.Fatal("partial writes were not completed")
	}
	got, err := readSyncFrame(bytes.NewReader(writer.Bytes()), syncMaxResponseBytes)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("framed round trip failed")
	}
	if _, err = readSyncFrame(bytes.NewReader(writer.Bytes()[:len(writer.Bytes())-1]), syncMaxResponseBytes); err == nil {
		t.Fatal("truncated frame accepted")
	}
}
