// Offline aggregate sizing of already authenticated retained native blocks.
// Build in the pinned CometBFT module. Never reads wallets, keys or node DBs.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"

	cmtjson "github.com/cometbft/cometbft/libs/json"
	rpctypes "github.com/cometbft/cometbft/rpc/core/types"
)

type size struct {
	Initial          bool `json:"initial_block"`
	Transactions     int  `json:"native_transactions"`
	NativeBlockBytes int  `json:"native_protobuf_block_bytes"`
	NativeDataBytes  int  `json:"native_protobuf_data_bytes"`
	PayloadBytes     int  `json:"cec_checkpoint_payload_bytes"`
	CommitSignatures int  `json:"previous_commit_signature_slots"`
}

func measure(directory string, height int) error {
	if !filepath.IsAbs(directory) || height < 1 || height > 4096 {
		return errors.New("SIZE_ARGUMENTS")
	}
	counts := make(map[size]int)
	for h := 1; h <= height; h++ {
		path := filepath.Join(directory, fmt.Sprintf("block-%d.json", h))
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 64*1024*1024 {
			return errors.New("SIZE_INPUT")
		}
		file, err := os.Open(path)
		if err != nil {
			return errors.New("SIZE_INPUT")
		}
		raw, err := io.ReadAll(io.LimitReader(file, 64*1024*1024+1))
		file.Close()
		if err != nil || len(raw) > 64*1024*1024 {
			return errors.New("SIZE_INPUT")
		}
		var envelope struct {
			Result json.RawMessage
			Error  json.RawMessage
		}
		if json.Unmarshal(raw, &envelope) != nil || (len(envelope.Error) != 0 && string(envelope.Error) != "null") {
			return errors.New("SIZE_RPC")
		}
		if len(envelope.Result) != 0 {
			raw = envelope.Result
		}
		var result rpctypes.ResultBlock
		if cmtjson.Unmarshal(raw, &result) != nil || result.Block == nil {
			return errors.New("SIZE_BLOCK")
		}
		block := result.Block
		if block.Height != int64(h) || block.ValidateBasic() != nil || !bytes.Equal(block.Hash(), result.BlockID.Hash) {
			return errors.New("SIZE_BLOCK_IDENTITY")
		}
		pb, err := block.ToProto()
		if err != nil {
			return errors.New("SIZE_PROTOBUF")
		}
		encoded, err := pb.Marshal()
		if err != nil || len(encoded) != pb.Size() || pb.Size() != block.Size() {
			return errors.New("SIZE_ENCODING_MISMATCH")
		}
		payload := 0
		for _, tx := range block.Txs {
			payload += len(tx)
		}
		counts[size{h == 1, len(block.Txs), len(encoded), pb.Data.Size(), payload, len(block.LastCommit.Signatures)}]++
	}
	keys := make([]size, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Initial != keys[j].Initial {
			return keys[i].Initial
		}
		if keys[i].Transactions != keys[j].Transactions {
			return keys[i].Transactions < keys[j].Transactions
		}
		return keys[i].NativeBlockBytes < keys[j].NativeBlockBytes
	})
	type row struct {
		size
		Count int `json:"count"`
	}
	rows := make([]row, 0, len(keys))
	for _, key := range keys {
		rows = append(rows, row{key, counts[key]})
	}
	return json.NewEncoder(os.Stdout).Encode(struct {
		Schema string `json:"schema"`
		Blocks int    `json:"blocks"`
		Rows   []row  `json:"groups"`
	}{"cec-retained-block-size-v1", height, rows})
}

func main() {
	directory := flag.String("blocks", "", "retained authenticated block JSON directory")
	height := flag.Int("height", 0, "retained verified height")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "SIZE_ARGUMENTS")
		os.Exit(1)
	}
	if err := measure(*directory, *height); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
