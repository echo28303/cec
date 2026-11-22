package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"syscall"
)

const journalSchema = "cec-native-signing-guard-v0"

type identity struct {
	Schema         string `json:"schema"`
	Nonce          string `json:"nonce"`
	Home           string `json:"home"`
	GuardDirectory string `json:"guard_directory"`
	PublicKey      string `json:"public_key"`
	NodeID         string `json:"node_id"`
	KeySHA256      string `json:"key_sha256"`
	NodeKeySHA256  string `json:"node_key_sha256"`
	InitialState   string `json:"initial_state_hex"`
	CustodyRole    string `json:"custody_role,omitempty"`
}
type binding struct {
	RunID                 string `json:"run_id"`
	CECConfigHash         string `json:"cec_config_hash"`
	GenesisSHA256         string `json:"genesis_sha256"`
	ChainID               string `json:"chain_id"`
	ValidatorIndex        int32  `json:"validator_index"`
	NativeConfigSHA256    string `json:"native_config_sha256"`
	Operational           bool   `json:"operational,omitempty"`
	LeaseDevice           uint64 `json:"lease_device,omitempty"`
	LeaseInode            uint64 `json:"lease_inode,omitempty"`
	A7AuthorizationSHA256 string `json:"a7_authorization_sha256,omitempty"`
	A8AuthorizationSHA256 string `json:"a8_authorization_sha256,omitempty"`
	S01ProfileHex         string `json:"s01_profile_hex,omitempty"`
	S02ProfileHex         string `json:"s02_profile_hex,omitempty"`
}
type intent struct {
	Kind                string `json:"kind"`
	Request             string `json:"request_hex"`
	PreviousStateSHA256 string `json:"previous_state_sha256"`
	AuthoritySequence   uint64 `json:"authority_sequence,omitempty"`
}
type result struct {
	IntentSequence uint64 `json:"intent_sequence"`
	Response       string `json:"response_hex"`
	NativeState    string `json:"native_state_hex"`
}
type rejection struct {
	IntentSequence uint64 `json:"intent_sequence"`
	StateSHA256    string `json:"state_sha256"`
}
type record struct {
	Sequence uint64          `json:"sequence"`
	Previous string          `json:"previous"`
	Kind     string          `json:"kind"`
	Data     json.RawMessage `json:"data"`
}
type journal struct {
	file     *os.File
	size     int64
	sequence uint64
	tip      string
	disk     diskOps
	growing  bool
	// Used only by the read-only signer observation. An unexpected change
	// cannot be re-certified by a later append to the same open journal.
	stamp   journalStamp
	stamped bool
}

type journalStamp struct {
	size     int64
	modified syscall.Timespec
	changed  syscall.Timespec
}

func journalMetadata(info os.FileInfo) (journalStamp, bool) {
	if info == nil {
		return journalStamp{}, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return journalStamp{}, false
	}
	return journalStamp{size: stat.Size, modified: stat.Mtim, changed: stat.Ctim}, true
}

func (j *journal) matchesStamp(info os.FileInfo) bool {
	stamp, ok := journalMetadata(info)
	return j.stamped && ok && stamp == j.stamp
}

func newJournal(f *os.File, d diskOps) *journal {
	return &journal{file: f, tip: hex.EncodeToString(make([]byte, 32)), disk: d}
}

func (j *journal) fitsFrame(length int64) bool {
	const overhead = 4 + sha256.Size
	if length <= 0 || length > maxPrivateFile || j.sequence == math.MaxUint64 ||
		j.size > math.MaxInt64-overhead-length {
		return false
	}
	return j.growing || (j.sequence < maxRecords && j.size <= maxJournal-overhead-length)
}

func (j *journal) read(accept func(record) error) error {
	initial, _ := j.file.Stat()
	if _, err := j.file.Seek(0, io.SeekStart); err != nil {
		return errors.New("journal seek")
	}
	input := bufio.NewReader(j.file)
	for {
		var frame [4]byte
		n, err := io.ReadFull(input, frame[:])
		if err == io.EOF && n == 0 {
			break
		}
		if err != nil {
			return errors.New("incomplete journal frame")
		}
		length := binary.BigEndian.Uint32(frame[:])
		if !j.fitsFrame(int64(length)) {
			return errors.New("journal bound")
		}
		raw := make([]byte, length)
		var checksum [32]byte
		if _, err = io.ReadFull(input, raw); err != nil {
			return errors.New("incomplete journal record")
		}
		if _, err = io.ReadFull(input, checksum[:]); err != nil {
			return errors.New("incomplete journal checksum")
		}
		actual := sha256.Sum256(raw)
		if actual != checksum {
			return errors.New("journal checksum")
		}
		var r record
		if err = strictJSON(raw, &r); err != nil {
			return err
		}
		canonical, err := json.Marshal(r)
		if err != nil || !bytes.Equal(canonical, raw) || r.Sequence != j.sequence+1 || r.Previous != j.tip {
			return errors.New("journal sequence/encoding")
		}
		if err = accept(r); err != nil {
			return err
		}
		j.sequence = r.Sequence
		j.tip = hex.EncodeToString(checksum[:])
		j.size += int64(length) + 36
	}
	if j.sequence == 0 {
		return errors.New("empty journal")
	}
	info, err := j.file.Stat()
	if err != nil || info.Size() != j.size {
		return errors.New("journal length changed or incomplete EOF")
	}
	if err = sameNamedFile(j.file); err != nil {
		return err
	}
	before, beforeOK := journalMetadata(initial)
	after, afterOK := journalMetadata(info)
	j.stamp, j.stamped = after, beforeOK && afterOK && before == after
	return nil
}

func (j *journal) append(kind string, data interface{}, stage string) (uint64, error) {
	if err := sameNamedFile(j.file); err != nil {
		return 0, err
	}
	s, err := j.file.Stat()
	if err != nil || s.Size() != j.size {
		return 0, errors.New("journal length changed")
	}
	j.stamped = j.matchesStamp(s)
	body, err := json.Marshal(data)
	if err != nil {
		return 0, errors.New("journal payload encoding")
	}
	if j.sequence == math.MaxUint64 {
		return 0, errors.New("journal sequence exhausted")
	}
	r := record{Sequence: j.sequence + 1, Previous: j.tip, Kind: kind, Data: body}
	raw, err := json.Marshal(r)
	if err != nil || !j.fitsFrame(int64(len(raw))) {
		return 0, errors.New("journal append bound")
	}
	checksum := sha256.Sum256(raw)
	frame := make([]byte, 4+len(raw)+32)
	binary.BigEndian.PutUint32(frame[:4], uint32(len(raw)))
	copy(frame[4:], raw)
	copy(frame[4+len(raw):], checksum[:])
	if err = j.disk.barrier("before_" + stage + "_write"); err != nil {
		return 0, err
	}
	n, err := j.disk.write(j.file, frame)
	if err != nil || n != len(frame) {
		return 0, errors.New("journal write failed")
	}
	if err = j.disk.barrier("after_" + stage + "_write"); err != nil {
		return 0, err
	}
	if err = j.disk.barrier("before_" + stage + "_sync"); err != nil {
		return 0, err
	}
	if err = j.disk.sync(j.file); err != nil {
		return 0, errors.New("journal sync failed")
	}
	if err = sameNamedFile(j.file); err != nil {
		return 0, err
	}
	if err = j.disk.barrier("after_" + stage + "_sync"); err != nil {
		return 0, err
	}
	j.sequence = r.Sequence
	j.tip = hex.EncodeToString(checksum[:])
	j.size += int64(len(frame))
	if j.stamped {
		info, _ := j.file.Stat()
		stamp, ok := journalMetadata(info)
		j.stamp, j.stamped = stamp, ok && stamp.size == j.size
	}
	return r.Sequence, nil
}

func createPrivate(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_APPEND|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return nil, errors.New("fresh private file required")
	}
	return os.NewFile(uintptr(fd), path), nil
}
