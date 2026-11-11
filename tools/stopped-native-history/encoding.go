package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"sort"

	cmtjson "github.com/cometbft/cometbft/libs/json"
)

func nsrCaptureRPC(value interface{}, limit int) ([]byte, error) {
	result, e := cmtjson.Marshal(value)
	if e != nil {
		return nil, errors.New("CAPTURE_RPC_ENCODING")
	}
	raw, e := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "id": -1, "result": json.RawMessage(result)})
	if e != nil || len(raw)+1 > limit {
		return nil, errors.New("CAPTURE_RPC_BYTE_BOUND")
	}
	return append(raw, '\n'), nil
}

func captureWrite(directory, name string, raw []byte, total *int64, limit int64, plainName bool) (nsrCapturedFile, error) {
	if total == nil || *total < 0 || name == "" || filepath.Base(name) != name || name == "." || name == ".." {
		return nsrCapturedFile{}, errors.New("CAPTURE_OUTPUT_NAME")
	}
	if int64(len(raw)) > limit-*total {
		return nsrCapturedFile{}, errors.New("CAPTURE_HISTORY_AGGREGATE_BOUND")
	}
	f, err := createPrivate(filepath.Join(directory, name))
	if err != nil {
		return nsrCapturedFile{}, errors.New("CAPTURE_OUTPUT_EXISTS_OR_INVALID")
	}
	if plainName {
		st, se := f.Stat()
		if se != nil || st.Mode().Perm() != 0600 {
			return nsrCapturedFile{}, errors.Join(errors.New("S12_OUTPUT_MODE"), f.Close())
		}
	}
	n, e := captureOutput(f, raw)
	if e != nil {
		return nsrCapturedFile{}, errors.New("CAPTURE_OUTPUT_WRITE")
	}
	*total += int64(n)
	path := filepath.Join(filepath.Base(directory), name)
	if plainName {
		path = name
	}
	return nsrCapturedFile{Path: path, SHA256: sha(raw), Bytes: n}, nil
}

const s12OutputLimit = int64(64 * 1024 * 1024)

func nsrCaptureWrite(directory, name string, raw []byte, total *int64) (nsrCapturedFile, error) {
	return captureWrite(directory, name, raw, total, nsrCaptureTotal, false)
}
func s12RPC(value interface{}, limit int) ([]byte, error) { return nsrCaptureRPC(value, limit) }
func s12Write(directory, name string, raw []byte, total *int64) (nsrCapturedFile, error) {
	return captureWrite(directory, name, raw, total, s12OutputLimit, true)
}

// Closure digest uses filename bytes, u64 length and the raw SHA256 digest.
func s12Manifest(files []nsrCapturedFile) (string, error) {
	rows := append([]nsrCapturedFile(nil), files...)
	sort.Slice(rows, func(i, j int) bool { return rows[i].Path < rows[j].Path })
	h := sha256.New()
	previous := ""
	var b [8]byte
	for _, f := range rows {
		if f.Path == "" || filepath.Base(f.Path) != f.Path || f.Path == "." || f.Path == ".." || f.Path <= previous || f.Bytes < 0 || !lowerHex(f.SHA256, 32) {
			return "", errors.New("S12_CLOSURE_MANIFEST")
		}
		previous = f.Path
		digest, _ := hex.DecodeString(f.SHA256)
		binary.BigEndian.PutUint32(b[:4], uint32(len(f.Path)))
		h.Write(b[:4])
		h.Write([]byte(f.Path))
		binary.BigEndian.PutUint64(b[:], uint64(f.Bytes))
		h.Write(b[:])
		h.Write(digest)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

type captureOutputFile interface {
	Write([]byte) (int, error)
	Sync() error
	Close() error
}

func captureOutput(f captureOutputFile, raw []byte) (int, error) {
	n, e := f.Write(raw)
	se := f.Sync()
	ce := f.Close()
	if e != nil || n != len(raw) || se != nil || ce != nil {
		return n, errors.New("CAPTURE_OUTPUT_WRITE")
	}
	return n, nil
}
