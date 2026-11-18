// cec-engine-guard is an operational durability wrapper around the pinned
// upstream FilePV. It does not implement native signing or HRS decisions.
package main

import (
	"bytes"
	stded25519 "crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const (
	maxPrivateFile = 64 * 1024
	maxRequest     = 16 * 1024
	maxJournal     = 64 * 1024 * 1024
	maxRecords     = 131072
)

// Tests supply fault implementations in _test.go only. The executable has no
// flag, environment setting, or command that selects any implementation but OS IO.
type diskOps interface {
	barrier(string) error
	write(*os.File, []byte) (int, error)
	sync(*os.File) error
}
type osDisk struct{}

func (osDisk) barrier(string) error                    { return nil }
func (osDisk) write(f *os.File, b []byte) (int, error) { return f.Write(b) }
func (osDisk) sync(f *os.File) error                   { return f.Sync() }

func sha(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func lowerHex(s string, size int) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == size && hex.EncodeToString(b) == s
}
func absolute(path string) (string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", errors.New("absolute clean path required")
	}
	return path, nil
}
func privateDir(path string) error {
	if _, err := absolute(path); err != nil {
		return err
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != path {
		return errors.New("directory symlink or missing path")
	}
	s, err := os.Lstat(path)
	if err != nil || !s.IsDir() || s.Mode().Perm() != 0700 {
		return errors.New("owner-only directory required")
	}
	st, ok := s.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) {
		return errors.New("directory owner mismatch")
	}
	return nil
}

func openRegular(path string, flags int, private bool, limit int64) (*os.File, error) {
	if _, err := absolute(path); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(path, flags|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("required file unavailable")
	}
	f := os.NewFile(uintptr(fd), path)
	s, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, errors.New("file stat failed")
	}
	st, ok := s.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || !s.Mode().IsRegular() || s.Size() < 0 || s.Size() > limit || (private && s.Mode().Perm() != 0600) || s.Mode().Perm()&0022 != 0 {
		f.Close()
		return nil, errors.New("file type, owner, permissions, links, or bound mismatch")
	}
	return f, nil
}
func readFile(path string, private bool, limit int64) ([]byte, error) {
	f, err := openRegular(path, syscall.O_RDONLY, private, limit)
	if err != nil {
		return nil, err
	}
	b, readErr := io.ReadAll(io.LimitReader(f, limit+1))
	closeErr := f.Close()
	if readErr != nil || closeErr != nil || int64(len(b)) > limit {
		return nil, errors.New("bounded file read failed")
	}
	return b, nil
}
func sameNamedFile(f *os.File) error {
	a, err := f.Stat()
	if err != nil {
		return errors.New("open file missing")
	}
	b, err := os.Lstat(f.Name())
	if err != nil || !os.SameFile(a, b) || b.Mode()&os.ModeSymlink != 0 {
		return errors.New("open file identity changed")
	}
	st, ok := b.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) || b.Mode().Perm() != 0600 {
		return errors.New("open file ownership changed")
	}
	return nil
}
func syncDirectory(path string, d diskOps, stage string) error {
	if err := privateDir(path); err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return errors.New("directory open failed")
	}
	err = d.barrier("before_" + stage)
	if err == nil {
		err = d.sync(f)
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		return errors.New("directory sync failed")
	}
	return d.barrier("after_" + stage)
}
func syncNative(path string, expected []byte, d diskOps) error {
	f, err := openRegular(path, syscall.O_RDONLY, true, maxPrivateFile)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxPrivateFile+1))
	if err != nil || !bytes.Equal(b, expected) {
		return errors.New("native state changed before sync")
	}
	if err = d.barrier("before_state_sync"); err != nil {
		return err
	}
	if err = d.sync(f); err != nil {
		return errors.New("native state sync failed")
	}
	if err = sameNamedFile(f); err != nil {
		return err
	}
	if err = d.barrier("after_state_sync"); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return errors.New("native state close failed")
	}
	return syncDirectory(filepath.Dir(path), d, "state_directory_sync")
}

// Duplicate JSON names are rejected before decoding typed bounded objects.
func strictJSON(raw []byte, target interface{}) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 16 {
			return errors.New("JSON nesting bound")
		}
		t, err := d.Token()
		if err != nil {
			return err
		}
		delim, ok := t.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := make(map[string]bool)
			for d.More() {
				k, err := d.Token()
				if err != nil {
					return err
				}
				s, ok := k.(string)
				if !ok || seen[s] {
					return errors.New("duplicate JSON name")
				}
				seen[s] = true
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
			end, err := d.Token()
			if err != nil || end != json.Delim('}') {
				return errors.New("JSON object ending")
			}
		case '[':
			for d.More() {
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
			end, err := d.Token()
			if err != nil || end != json.Delim(']') {
				return errors.New("JSON array ending")
			}
		default:
			return errors.New("JSON delimiter")
		}
		return nil
	}
	if err := walk(0); err != nil {
		return errors.New("invalid bounded JSON")
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing JSON")
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil {
		return errors.New("JSON schema mismatch")
	}
	return nil
}

type nativeKeyValue struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}
type nativeKeyJSON struct {
	Address string         `json:"address"`
	Public  nativeKeyValue `json:"pub_key"`
	Private nativeKeyValue `json:"priv_key"`
}

func keyPublic(raw []byte, node bool) ([]byte, error) {
	var doc nativeKeyJSON
	if node {
		var n struct {
			Private nativeKeyValue `json:"priv_key"`
		}
		if err := strictJSON(raw, &n); err != nil {
			return nil, err
		}
		doc.Private = n.Private
	} else if err := strictJSON(raw, &doc); err != nil {
		return nil, err
	}
	priv, err := base64.StdEncoding.Strict().DecodeString(doc.Private.Value)
	if err != nil || len(priv) != stded25519.PrivateKeySize || base64.StdEncoding.EncodeToString(priv) != doc.Private.Value || doc.Private.Type != "tendermint/PrivKeyEd25519" {
		return nil, errors.New("native private key encoding")
	}
	defer clear(priv)
	derived := stded25519.NewKeyFromSeed(priv[:stded25519.SeedSize])
	defer clear(derived)
	if !bytes.Equal(derived, priv) {
		return nil, errors.New("native private key consistency")
	}
	pub := append([]byte(nil), priv[stded25519.SeedSize:]...)
	if !node {
		p, err := base64.StdEncoding.Strict().DecodeString(doc.Public.Value)
		h := sha256.Sum256(pub)
		if err != nil || !bytes.Equal(p, pub) || base64.StdEncoding.EncodeToString(p) != doc.Public.Value || doc.Public.Type != "tendermint/PubKeyEd25519" || doc.Address != strings.ToUpper(hex.EncodeToString(h[:20])) {
			return nil, errors.New("native public key identity")
		}
	}
	return pub, nil
}

type nativeState struct {
	Height    string `json:"height"`
	Round     int32  `json:"round"`
	Step      int8   `json:"step"`
	Signature string `json:"signature,omitempty"`
	SignBytes string `json:"signbytes,omitempty"`
}

func stateFields(raw []byte) (nativeState, int64, []byte, []byte, error) {
	var s nativeState
	if err := strictJSON(raw, &s); err != nil {
		return s, 0, nil, nil, err
	}
	h, err := strconv.ParseInt(s.Height, 10, 64)
	if err != nil || h < 0 || strconv.FormatInt(h, 10) != s.Height || s.Round < 0 {
		return s, 0, nil, nil, errors.New("native state height/round")
	}
	if h == 0 {
		if s.Round != 0 || s.Step != 0 || s.Signature != "" || s.SignBytes != "" {
			return s, 0, nil, nil, errors.New("nonpristine zero state")
		}
		return s, h, nil, nil, nil
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(s.Signature)
	if err != nil || len(sig) != 64 || base64.StdEncoding.EncodeToString(sig) != s.Signature {
		return s, 0, nil, nil, errors.New("native state signature encoding")
	}
	b, err := hex.DecodeString(s.SignBytes)
	if err != nil || len(b) == 0 || len(b) > maxRequest || strings.ToUpper(hex.EncodeToString(b)) != s.SignBytes || s.Step < 1 || s.Step > 3 {
		return s, 0, nil, nil, errors.New("native state signbytes/step")
	}
	return s, h, sig, b, nil
}

func safeError(err error) error {
	if err == nil {
		return nil
	}
	// No key material, request body or panic payload is included in CLI failures.
	return fmt.Errorf("native guard failed closed: %s", err.Error())
}
