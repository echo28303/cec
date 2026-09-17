//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"net"
	"time"
)

const (
	nativeStorageRequestSchema    = "cec-native-storage-request-v1"
	nativeStorageResponseSchema   = "cec-native-storage-response-v1"
	nativeStorageMaxRequestBytes  = 2048
	nativeStorageMaxResponseBytes = 65536
)

type nativeStorageRequest struct {
	Context   syncContext
	RequestID string
}

type nativeStorageResponse struct {
	Schema string `json:"schema"`
	syncContext
	RequestID string                 `json:"request_id"`
	Outcome   string                 `json:"outcome"`
	Code      string                 `json:"code"`
	Snapshot  *nativeStorageSnapshot `json:"snapshot"`
}

type nativeStorageJob struct {
	request  nativeStorageRequest
	deadline time.Time
	response chan nativeStorageResponse
}

func decodeNativeStorageRequest(raw []byte) (nativeStorageRequest, error) {
	var request nativeStorageRequest
	refused := errors.New("native storage request refused")
	if len(raw) > nativeStorageMaxRequestBytes || !syncUniqueJSON(raw) {
		return request, refused
	}
	fields, valid := syncExactObject(raw, []string{"schema", "command", "run_id", "cec_config_hash", "genesis_sha256", "node_id", "request_id"})
	if !valid {
		return request, refused
	}
	values := make(map[string]string, len(fields))
	for key, raw := range fields {
		value, ok := syncString(raw)
		if !ok {
			return request, refused
		}
		values[key] = value
	}
	request.Context = syncContext{RunID: values["run_id"], CECConfigHash: values["cec_config_hash"], GenesisSHA256: values["genesis_sha256"], NodeID: values["node_id"]}
	request.RequestID = values["request_id"]
	if values["schema"] != nativeStorageRequestSchema || values["command"] != "snapshot" || !request.Context.valid() || !syncHex(request.RequestID, 16) {
		return nativeStorageRequest{}, refused
	}
	return request, nil
}

func (server *nativeSyncServer) storageResponse(request nativeStorageRequest, outcome, code string) nativeStorageResponse {
	return nativeStorageResponse{Schema: nativeStorageResponseSchema, syncContext: server.control.context, RequestID: request.RequestID, Outcome: outcome, Code: code}
}

// The request reaches this function only after the existing same-owner Unix
// credential check. Context validation precedes any database statistic call.
// It never calls nativeSyncControl.evaluate or changes its epoch/tickets.
func (server *nativeSyncServer) storageLoop() {
	defer server.workers.Done()
	defer close(server.storageDone)
	defer server.storage.quiesce()
	for {
		select {
		case <-server.done:
			return
		case job := <-server.storageJobs:
			response := server.storageResponse(job.request, "UNAVAILABLE", "OBSERVER_STOPPING")
			if !time.Now().Before(job.deadline) {
				response = server.storageResponse(job.request, "UNAVAILABLE", "REQUEST_DEADLINE_EXPIRED")
			} else if !server.control.closed.Load() {
				if job.request.Context != server.control.context {
					response = server.storageResponse(job.request, "REFUSED", "IDENTITY_MISMATCH")
				} else if server.storage != nil && server.storage.context != server.control.context {
					response = server.storageResponse(job.request, "UNAVAILABLE", "OBSERVER_CONTEXT_UNAVAILABLE")
				} else {
					value, reason := server.storage.snapshot()
					if reason == "" {
						response = server.storageResponse(job.request, "SNAPSHOT", "OK")
						response.Snapshot = value
					} else {
						response = server.storageResponse(job.request, "UNAVAILABLE", reason)
					}
				}
			}
			job.response <- response // one result even if the bounded client left
		}
	}
}

func (server *nativeSyncServer) handleStorage(connection *net.UnixConn, request nativeStorageRequest, deadline time.Time) {
	response := server.storageResponse(request, "BUSY", "STORAGE_OBSERVER_OCCUPIED")
	if request.Context != server.control.context {
		response = server.storageResponse(request, "REFUSED", "IDENTITY_MISMATCH")
	} else {
		job := nativeStorageJob{request: request, deadline: deadline, response: make(chan nativeStorageResponse, 1)}
		select {
		case <-server.done:
			return
		case server.storageJobs <- job:
			timer := time.NewTimer(time.Until(deadline))
			defer timer.Stop()
			select {
			case <-server.done:
				return
			case <-timer.C:
				return
			case response = <-job.response:
			}
		default:
			// No queue growth and no replacement worker after a client timeout.
		}
	}
	if !time.Now().Before(deadline) {
		return
	}
	encoded, err := json.Marshal(response)
	if err == nil {
		_ = writeSyncFrame(connection, encoded, nativeStorageMaxResponseBytes)
	}
}
