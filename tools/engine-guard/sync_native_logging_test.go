//go:build linux

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/cometbft/cometbft/libs/service"
)

func nativeLoggingMessages(t *testing.T, output *bytes.Buffer) map[string]string {
	t.Helper()
	messages := make(map[string]string)
	lines := bufio.NewScanner(bytes.NewReader(output.Bytes()))
	for lines.Scan() {
		var entry map[string]interface{}
		if err := json.Unmarshal(lines.Bytes(), &entry); err != nil {
			t.Fatal("native logger did not preserve JSON output")
		}
		message, ok := entry["_msg"].(string)
		if !ok {
			t.Fatal("native log message missing")
		}
		level, ok := entry["level"].(string)
		if !ok {
			t.Fatal("native log level missing")
		}
		messages[message] = level
	}
	if err := lines.Err(); err != nil {
		t.Fatal("native JSON log scan failed")
	}
	return messages
}

func TestSyncNativeConfiguredLoggingInfoSuppressesDebug(t *testing.T) {
	var output bytes.Buffer
	logger, err := newSyncNativeLogger("info", &output, &syncNativeCloseErrors{})
	if err != nil {
		t.Fatal("valid native log level refused")
	}
	logger.Debug("debug-payload")
	logger.Info("info-payload")
	logger.Error("error-payload")
	messages := nativeLoggingMessages(t, &output)
	if len(messages) != 2 || messages["info-payload"] != "info" || messages["error-payload"] != "error" {
		t.Fatal("configured INFO filter did not suppress DEBUG while preserving INFO and ERROR")
	}
}

func TestSyncNativeConfiguredLoggingModuleOverrides(t *testing.T) {
	for _, level := range []string{"mempool:debug,*:error", "*:error,mempool:debug"} {
		t.Run(level, func(t *testing.T) {
			var output bytes.Buffer
			logger, err := newSyncNativeLogger(level, &output, &syncNativeCloseErrors{})
			if err != nil {
				t.Fatal("valid native module log levels refused")
			}
			logger.Debug("root-debug")
			logger.Info("root-info")
			logger.Error("root-error")
			logger.With("module", "mempool").Debug("mempool-debug")
			logger.With("module", "mempool").Info("mempool-info")
			logger.With("module", "consensus").Info("consensus-info")
			messages := nativeLoggingMessages(t, &output)
			if len(messages) != 3 || messages["root-error"] != "error" || messages["mempool-debug"] != "debug" || messages["mempool-info"] != "info" {
				t.Fatal("native module override or global fallback changed")
			}
		})
	}
	t.Run("default-info", func(t *testing.T) {
		var output bytes.Buffer
		logger, err := newSyncNativeLogger("mempool:error", &output, &syncNativeCloseErrors{})
		if err != nil {
			t.Fatal("valid native module level refused")
		}
		logger.Info("root-info")
		logger.With("module", "mempool").Info("mempool-info")
		messages := nativeLoggingMessages(t, &output)
		if len(messages) != 1 || messages["root-info"] != "info" {
			t.Fatal("upstream default INFO level was not preserved")
		}
	})
}

func TestSyncNativeInvalidLogLevelRefusalIsSecretSafe(t *testing.T) {
	for _, level := range []string{"", "private-canary", "mempool:private-canary", "*:info,private-canary:debug:extra"} {
		var output bytes.Buffer
		observer := &syncNativeCloseErrors{}
		logger, err := newSyncNativeLogger(level, &output, observer)
		if err == nil || err.Error() != "native sync startup log level refused" || logger.inner != nil || logger.close != nil {
			t.Fatal("invalid native level did not refuse logger establishment with a fixed class")
		}
		if output.Len() != 0 || observer.failed.Load() || strings.Contains(safeError(err).Error(), "private-canary") {
			t.Fatal("invalid native level exposed configuration or changed close state")
		}
	}
}

func TestSyncNativeConfiguredLoggingPreservesCloseErrorCapture(t *testing.T) {
	for _, level := range []string{"none", "*:none,database:none", "error"} {
		t.Run(level, func(t *testing.T) {
			var output bytes.Buffer
			observer := &syncNativeCloseErrors{}
			logger, err := newSyncNativeLogger(level, &output, observer)
			if err != nil {
				t.Fatal("valid native filter refused")
			}
			logger.Error("before-shutdown")
			if observer.failed.Load() {
				t.Fatal("unarmed error contaminated shutdown")
			}
			output.Reset()
			observer.armed.Store(true)
			observer.nodeStopping.Store(true)
			logger.With("module", "blocksync").Error("Error stopping pool", "err", service.ErrAlreadyStopped)
			if observer.failed.Load() {
				t.Fatal("typed expected shutdown event became fatal through output filtering")
			}
			logger.With("module", "database").Error("database-close-failed")
			if !observer.failed.Load() {
				t.Fatal("filtered unexpected close error escaped shutdown accounting")
			}
			if strings.Contains(level, "none") && output.Len() != 0 {
				t.Fatal("NONE level did not suppress output")
			}
			if level == "error" && nativeLoggingMessages(t, &output)["database-close-failed"] != "error" {
				t.Fatal("ERROR level lost unexpected close-error output")
			}
		})
	}
}
