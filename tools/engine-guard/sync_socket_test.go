//go:build linux

package main

// These local socket/ownership tests use synthetic owner/key lock files only.
// They never create a native validator, a database, or a signing history.

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func syncSocketFixture(t *testing.T) (*syncTestNative, *guard) {
	t.Helper()
	directory := t.TempDir()
	if os.Chmod(directory, 0700) != nil {
		t.Fatal("synthetic private directory unavailable")
	}
	fixture := syncNativeFixture(t, 4)
	fixture.control.ownerUID = uint32(os.Geteuid())
	fixture.control.now = time.Now
	g := &guard{id: identity{GuardDirectory: directory, NodeID: fixture.control.context.NodeID},
		bound: &binding{RunID: fixture.control.context.RunID, CECConfigHash: fixture.control.context.CECConfigHash, GenesisSHA256: fixture.control.context.GenesisSHA256}}
	for index, name := range []string{"owner.lock", "synthetic-key-lock"} {
		file, err := os.OpenFile(filepath.Join(directory, name), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil || syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
			t.Fatal("synthetic retained owner lock unavailable")
		}
		if index == 0 {
			g.directoryLock = file
		} else {
			g.keyLock = file
		}
	}
	t.Cleanup(func() { _ = g.Close() })
	return fixture, g
}

func syncSocketRequest(t *testing.T, path string, request map[string]interface{}) syncResponse {
	t.Helper()
	return syncSocketRequestUntil(t, path, request, time.Now().Add(3*time.Second))
}

func syncSocketRequestUntil(t *testing.T, path string, request map[string]interface{}, deadline time.Time) syncResponse {
	t.Helper()
	remaining := time.Until(deadline)
	if remaining <= 0 {
		t.Fatal("synthetic control absolute deadline expired")
	}
	connection, err := net.DialTimeout("unix", path, min(time.Second, remaining))
	if err != nil {
		t.Fatal("synthetic control connection failed")
	}
	defer connection.Close()
	if connection.SetDeadline(deadline) != nil || writeSyncFrame(connection, syncEncodeTest(t, request), syncMaxRequestBytes) != nil {
		t.Fatal("synthetic control request failed")
	}
	raw, err := readSyncFrame(connection, syncMaxResponseBytes)
	var response syncResponse
	if err != nil || json.Unmarshal(raw, &response) != nil {
		t.Fatal("synthetic control response failed")
	}
	return response
}

// This helper is only for STATUS exchanges whose exact prior epoch is known.
// BUSY is not a status barrier and cannot update the expected epoch/session.
func syncSocketStatusUntil(t *testing.T, path string, request map[string]interface{}, control *nativeSyncControl, epoch string, deadline time.Time) syncResponse {
	t.Helper()
	for {
		response := syncSocketRequestUntil(t, path, request, deadline)
		if response.Outcome != "BUSY" {
			return response
		}
		want := syncResponse{Schema: syncControlSchema, syncContext: control.context,
			RequestID: request["request_id"].(string), SessionNonce: control.nonce,
			ControlEpoch: epoch, Outcome: "BUSY", Code: "VERIFIER_OCCUPIED", NativeHeight: "0", SignerReason: "UNAVAILABLE"}
		if response != want || !time.Now().Before(deadline) {
			t.Fatal("unexpected busy response or absolute status deadline expired")
		}
		time.Sleep(min(time.Millisecond, time.Until(deadline)))
	}
}

func TestSyncSocketOwnerStatusAndVerifiedCleanup(t *testing.T) {
	fixture, g := syncSocketFixture(t)
	server, err := startNativeSyncServer(fixture.control, g)
	if err != nil {
		t.Fatal("private control listener failed")
	}
	defer func() { _ = server.Quiesce(); server.Wait() }()
	request := syncTestRequest(t, "status")
	// The unbuffered native verifier intentionally reports BUSY rather than
	// queueing before its goroutine is scheduled. Wait only for that exact
	// startup response, under the original three-second exchange deadline.
	response := syncSocketStatusUntil(t, server.path, request, fixture.control, "0", time.Now().Add(3*time.Second))
	if response.Schema != syncControlSchema || response.RequestID != request["request_id"] || response.Outcome != "STATUS" || response.Code != "OK" || response.ControlEpoch != "1" || response.SessionNonce != fixture.control.nonce || response.syncContext != fixture.control.context {
		t.Fatal("status did not bind owner context and current session")
	}
	request["session_nonce"] = strings.Repeat("77", 32)
	if response = syncSocketStatusUntil(t, server.path, request, fixture.control, "1", time.Now().Add(3*time.Second)); response.Outcome != "REFUSED" || response.Code != "IDENTITY_OR_SESSION" || response.ControlEpoch != "1" || response.syncContext != fixture.control.context || response.SessionNonce != fixture.control.nonce {
		t.Fatal("stale process-image session accepted")
	}
	logical := filepath.Join(g.id.GuardDirectory, syncControlSocketName)
	if _, err = syncSocketIdentity(logical); err != nil || server.Quiesce() != nil {
		t.Fatal("socket identity or orderly quiesce failed")
	}
	server.Wait()
	if _, err = os.Lstat(logical); !os.IsNotExist(err) {
		t.Fatal("owned socket was not removed")
	}
}

func TestSyncSocketRefusesExistingNonSocketAndPreservesReplacement(t *testing.T) {
	for _, kind := range []string{"regular", "symlink", "replacement"} {
		t.Run(kind, func(t *testing.T) {
			fixture, g := syncSocketFixture(t)
			path := filepath.Join(g.id.GuardDirectory, syncControlSocketName)
			contents := []byte("synthetic object must be retained")
			if kind == "regular" {
				if os.WriteFile(path, contents, 0600) != nil {
					t.Fatal("synthetic file failed")
				}
			} else if kind == "symlink" {
				if os.Symlink("synthetic-key-lock", path) != nil {
					t.Fatal("synthetic symlink failed")
				}
			}
			server, err := startNativeSyncServer(fixture.control, g)
			if kind != "replacement" {
				if err == nil || server != nil {
					t.Fatal("non-socket was replaced by a listener")
				}
				if kind == "regular" {
					raw, readErr := os.ReadFile(path)
					if readErr != nil || !bytes.Equal(raw, contents) {
						t.Fatal("refused object changed")
					}
				} else if _, err = os.Readlink(path); err != nil {
					t.Fatal("refused symlink changed")
				}
				return
			}
			if err != nil {
				t.Fatal("synthetic listener failed")
			}
			if os.Remove(path) != nil || os.WriteFile(path, contents, 0600) != nil {
				t.Fatal("synthetic replacement failed")
			}
			if server.Quiesce() == nil || server.Quiesce() == nil {
				t.Fatal("replacement cleanup error was lost")
			}
			server.Wait()
			raw, readErr := os.ReadFile(path)
			if readErr != nil || !bytes.Equal(raw, contents) {
				t.Fatal("unowned replacement was removed")
			}
		})
	}
}

func TestSyncTimedOutCallerRetainsSingleNativeWorker(t *testing.T) {
	fixture, g := syncSocketFixture(t)
	entered, release := make(chan struct{}), make(chan struct{})
	original := fixture.control.snapshot
	first := true // only the single verification worker reads/writes this value
	fixture.control.snapshot = func() syncNativeSnapshot {
		if first {
			first = false
			close(entered)
			<-release
		}
		return original()
	}
	server, err := startNativeSyncServer(fixture.control, g)
	if err != nil {
		t.Fatal("synthetic listener failed")
	}
	released := false
	defer func() {
		if !released {
			close(release)
		}
		_ = server.Quiesce()
		server.Wait()
	}()
	connection, err := net.DialTimeout("unix", server.path, time.Second)
	if err != nil {
		t.Fatal("synthetic blocked connection failed")
	}
	defer connection.Close()
	if writeSyncFrame(connection, syncEncodeTest(t, syncTestRequest(t, "status")), syncMaxRequestBytes) != nil {
		t.Fatal("synthetic blocked request failed")
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("single verifier did not enter native state access")
	}
	if connection.SetReadDeadline(time.Now().Add(3*time.Second)) != nil {
		t.Fatal("synthetic timeout observation failed")
	}
	if _, err = readSyncFrame(connection, syncMaxResponseBytes); err == nil {
		t.Fatal("blocked native read unexpectedly returned a response")
	}
	_ = connection.Close() // the expired/disconnected caller does not free the worker
	request := syncTestRequest(t, "status")
	request["request_id"] = strings.Repeat("77", 16)
	if response := syncSocketRequest(t, server.path, request); response.Outcome != "BUSY" || response.Code != "VERIFIER_OCCUPIED" || response.ControlEpoch != "0" {
		t.Fatal("disconnected caller released a still-running native worker")
	}
	if len(fixture.control.tickets) != 0 {
		t.Fatal("read-only status queued a restart")
	}
	close(release)
	released = true
}

func TestSyncSocketStatusOvertakesPartialCatchWithDefiniteBarrier(t *testing.T) {
	fixture, g := syncSocketFixture(t)
	request := fixture.request(t)
	server, err := startNativeSyncServer(fixture.control, g)
	if err != nil {
		t.Fatal("synthetic barrier listener failed")
	}
	defer func() { _ = server.Quiesce(); server.Wait() }()
	catch := syncTestRequest(t, "catch_up_once")
	catch["expected_height"] = "7"
	catch["expected_control_epoch"] = "1"
	catch["commit_response"] = json.RawMessage(request.CommitResponse)
	var framed bytes.Buffer
	if writeSyncFrame(&framed, syncEncodeTest(t, catch), syncMaxRequestBytes) != nil {
		t.Fatal("synthetic catch framing failed")
	}
	connection, err := net.DialTimeout("unix", server.path, time.Second)
	if err != nil {
		t.Fatal("synthetic delayed catch connection failed")
	}
	defer connection.Close()
	if connection.SetDeadline(time.Now().Add(time.Second)) != nil {
		t.Fatal("synthetic delayed catch deadline failed")
	}
	raw := framed.Bytes()
	if n, err := connection.Write(raw[:5]); err != nil || n != 5 {
		t.Fatal("synthetic partial catch write failed")
	}
	barrier := syncSocketRequest(t, server.path, syncTestRequest(t, "status"))
	if barrier.Outcome != "STATUS" || barrier.ControlEpoch != "2" || barrier.TransitionPending {
		t.Fatal("status did not overtake partial catch as a fresh barrier")
	}
	if n, err := connection.Write(raw[5:]); err != nil || n != len(raw)-5 {
		t.Fatal("synthetic delayed catch completion failed")
	}
	reply, err := readSyncFrame(connection, syncMaxResponseBytes)
	var response syncResponse
	if err != nil || json.Unmarshal(reply, &response) != nil || response.Outcome != "REFUSED" || response.Code != "CONTROL_EPOCH_STALE" ||
		response.ControlEpoch != "2" || len(fixture.control.tickets) != 0 {
		t.Fatal("late socket catch bypassed the serialized status barrier")
	}
}
