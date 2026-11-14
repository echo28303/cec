package main

// One original S09 H1 export supplies public transport during Comet's pre-RPC
// handshake. It grants no native/app/signing authority and reads no signer key
// or signing journal. The normal pinned observer rechecks the callback context.
import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/cometbft/cometbft/types"
)

const s09HandshakeRoot = "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S09-P2/r1/native"

func s09HandshakePin(args []string) (string, error) {
	if len(args) != 3 || args[0] != "--s09-initial-handshake" || args[1] != "--manifest-sha256" || !lowerHex(args[2], 32) {
		return "", errors.New("S09_HANDSHAKE_OPTIONS")
	}
	return args[2], nil
}

// This is the precise retained mismatch: initial native state, one signed
// original block in the block store, and no applied FinalizeBlock result yet.
func s09HandshakePair(c *s12CaptureStore, gen *types.GenesisDoc, config string) ([]byte, []byte, error) {
	descriptor, err := readDposP3Descriptor(gen, config)
	if err != nil || descriptor == nil || descriptor.Schema != "cec-network-swaps-s09-local-v1" || descriptor.Staking.Profile != swapsS09Profile {
		return nil, nil, errors.New("S09_HANDSHAKE_PROFILE")
	}
	st, err := c.state.Load()
	if err != nil || st.LastBlockHeight != 0 || st.InitialHeight != 1 || st.ChainID != gen.ChainID ||
		c.blocks.Height() != 1 || c.blocks.Base() != 1 || !reflect.DeepEqual(st.ConsensusParams, *gen.ConsensusParams) {
		return nil, nil, errors.New("S09_HANDSHAKE_SOURCE_HEIGHT")
	}
	original := make([]*types.Validator, 0, len(gen.Validators))
	for _, v := range gen.Validators {
		original = append(original, types.NewValidator(v.PubKey, v.Power))
	}
	validators := types.NewValidatorSet(original)
	if len(original) != 4 || !operationalEqualSet(validators, st.Validators) || !operationalEqualSet(validators, st.NextValidators) {
		return nil, nil, errors.New("S09_HANDSHAKE_ORIGINAL_AUTHORITY")
	}
	blockJSON, commitJSON, err := capturePair(c.blocks, 1, gen.ChainID,
		types.MaxDataBytes(gen.ConsensusParams.Block.MaxBytes, gen.ConsensusParams.Evidence.MaxBytes, 4), 1, s12RecordLimit)
	if err != nil {
		return nil, nil, err
	}
	block, meta := c.blocks.LoadBlock(1), c.blocks.LoadBlockMeta(1)
	parts, err := block.MakePartSet(types.BlockPartSizeBytes)
	if err != nil || !parts.Header().Equals(meta.BlockID.PartSetHeader) || !bytes.Equal(block.AppHash, st.AppHash) ||
		!block.Time.Equal(gen.GenesisTime) || !block.LastBlockID.IsZero() || block.LastCommit == nil || len(block.LastCommit.Signatures) != 0 ||
		len(block.Txs) != 0 || len(block.Evidence.Evidence) != 0 || !validators.HasAddress(block.ProposerAddress) ||
		!bytes.Equal(block.ValidatorsHash, validators.Hash()) || !bytes.Equal(block.NextValidatorsHash, validators.Hash()) ||
		!bytes.Equal(block.ConsensusHash, gen.ConsensusParams.Hash()) ||
		operationalVerifyCommit(block, validators, meta.BlockID, c.blocks.LoadSeenCommit(1)) != nil {
		return nil, nil, errors.New("S09_HANDSHAKE_SIGNED_BLOCK")
	}
	return blockJSON, commitJSON, nil
}

func s09HandshakeExport(pin string, out io.Writer, start time.Time) (err error) {
	work, final := start.Add(45*time.Second), start.Add(60*time.Second)
	root := s09HandshakeRoot
	home, guard := filepath.Join(root, "validators/v000/comet-home"), filepath.Join(root, "validators/v000/native-guard")
	output := filepath.Join(root, "s09-initial-handshake-blocks")
	if privateDir(root) != nil {
		return errors.New("S09_HANDSHAKE_ROOT")
	}
	if _, e := os.Lstat(output); !os.IsNotExist(e) {
		return errors.New("S09_HANDSHAKE_FRESH_OUTPUT")
	}
	var gen *types.GenesisDoc
	var config, genesisHash string
	snapshot := func(deadline time.Time) ([]s12Stamp, error) {
		var stamps []s12Stamp
		raw, stamp, e := s12ReadContextFile(filepath.Join(root, "manifest.json"), 4*1024*1024, false, deadline)
		if e != nil || sha(raw) != pin {
			return nil, errors.New("S09_HANDSHAKE_MANIFEST")
		}
		stamps = append(stamps, stamp)
		var manifest struct {
			Schema  string            `json:"schema"`
			Config  string            `json:"config_hash_hex"`
			Genesis string            `json:"engine_genesis_sha256"`
			Files   map[string]string `json:"immutable_files_sha256"`
		}
		if json.Unmarshal(raw, &manifest) != nil || manifest.Schema != "cec-lab-manifest-v0" || !lowerHex(manifest.Config, 32) || !lowerHex(manifest.Genesis, 32) {
			return nil, errors.New("S09_HANDSHAKE_MANIFEST")
		}
		config, genesisHash = manifest.Config, manifest.Genesis
		for _, item := range []struct {
			path, pin string
			max       int64
		}{
			{filepath.Join(root, "engine-genesis.json"), manifest.Genesis, 64 * 1024 * 1024},
			{filepath.Join(home, "config/genesis.json"), manifest.Genesis, 64 * 1024 * 1024},
			{filepath.Join(home, "config/config.toml"), manifest.Files["validators/v000/comet-home/config/config.toml"], 1024 * 1024},
		} {
			raw, stamp, e = s12ReadContextFile(item.path, item.max, false, deadline)
			if e != nil || sha(raw) != item.pin {
				return nil, errors.New("S09_HANDSHAKE_CONTEXT")
			}
			stamps = append(stamps, stamp)
			if item.path == filepath.Join(root, "engine-genesis.json") {
				gen, e = types.GenesisDocFromJSON(raw)
				if e != nil || gen.ValidateAndComplete() != nil {
					return nil, errors.New("S09_HANDSHAKE_GENESIS")
				}
			}
		}
		return stamps, nil
	}
	c, e := captureOpen(home, guard, 1, work, final, s12ReadCalls, s12ReadBytes, func(_ *s12CaptureStore) (func() error, error) {
		before, e := snapshot(work)
		return func() error {
			after, e := snapshot(final)
			if e != nil || !reflect.DeepEqual(before, after) {
				return errors.New("S09_HANDSHAKE_CONTEXT_CHANGED")
			}
			return nil
		}, e
	}, nil, false)
	if e != nil {
		return e
	}
	closed := false
	defer func() {
		if recover() != nil {
			err = errors.New("S09_HANDSHAKE_DECODE")
		}
		if !closed {
			err = errors.Join(err, c.Close(nil))
		}
	}()
	block, commit, e := s09HandshakePair(c, gen, config)
	if e != nil {
		return e
	}
	closed = true
	if e = c.Close(nil); e != nil {
		return e
	}
	if os.Mkdir(output, 0700) != nil {
		return errors.New("S09_HANDSHAKE_OUTPUT")
	}
	var total int64
	files := make([]nsrCapturedFile, 0, 2)
	for _, item := range []struct {
		name string
		raw  []byte
	}{{"block-1.json", block}, {"commit-1.json", commit}} {
		file, e := s12Write(output, item.name, item.raw, &total)
		if e != nil {
			return e
		}
		files = append(files, file)
	}
	closure, e := s12Manifest(files)
	if e != nil {
		return e
	}
	image, e := s12Image()
	if e != nil {
		return e
	}
	return s12Finish(output, map[string]interface{}{
		"schema": "cec-swaps-s09-initial-handshake-export-v1", "status": "DATA", "height": 1,
		"scope":                    "same original signed H1 public transport; no post-state or signing authority",
		"original_manifest_sha256": pin, "engine_genesis_sha256": genesisHash, "config_hash": config,
		"profile_hash": swapsS09Profile, "source_unchanged": true, "closure_files": files,
		"closure_sha256": closure, "exporter_sha256": image,
	}, out, final)
}

func s09HandshakeRun(args []string, out, stderr io.Writer) int {
	pin, e := s09HandshakePin(args)
	if e == nil {
		e = s09HandshakeExport(pin, out, time.Now())
	}
	if e != nil {
		code := 2
		message := "S09_HANDSHAKE_EXPORT_REFUSED\n"
		if errors.Is(e, s12ErrTimeout) {
			code = 124
			message = "S09_HANDSHAKE_EXPORT_TIMEOUT\n"
		}
		_, _ = io.WriteString(stderr, message)
		return code
	}
	return 0
}
