package main

// Uses the separate fixture author's ephemeral, public two-height history.
// These tests are staged and NOT_RUN until the root activates exact sources.
import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func llwrSuffixPrefix(t *testing.T, raw []byte, height int64) nativePrefix {
	t.Helper()
	decoder := newReplayTestDecoder(raw)
	var selected nativePrefix
	found, complete := false, false
	for {
		var row struct {
			Schema string       `json:"schema"`
			Prefix nativePrefix `json:"prefix"`
		}
		err := decoder.Decode(&row)
		if err == io.EOF {
			break
		}
		if err != nil || complete {
			t.Fatal("invalid or trailing native output")
		}
		if decoder.kind == 2 && row.Prefix.Height == height {
			selected, found = row.Prefix, true
		}
		if decoder.kind == 3 {
			complete = true
		}
	}
	if !found || !complete {
		t.Fatal("missing completed native prefix")
	}
	return selected
}
func TestLLWRSuffixPreservesFullNativePrefix(t *testing.T) {
	genesis, sha, directory := llwrShortHistory(t)
	var full bytes.Buffer
	if err := runFrom(genesis, sha, directory, 2, nil, &full); err != nil {
		t.Fatal(err)
	}
	first := llwrSuffixPrefix(t, full.Bytes(), 1)
	wanted := llwrSuffixPrefix(t, full.Bytes(), 2)
	// An authenticated continuation must not reread the old checkpoint files.
	for _, name := range []string{"block-1.json", "commit-1.json"} {
		if err := os.Remove(filepath.Join(directory, name)); err != nil {
			t.Fatal(err)
		}
	}
	var suffix bytes.Buffer
	if err := runFrom(genesis, sha, directory, 2, &first, &suffix); err != nil {
		t.Fatal(err)
	}
	if got := llwrSuffixPrefix(t, suffix.Bytes(), 2); !reflect.DeepEqual(got, wanted) {
		t.Fatal("full/suffix native continuation differs")
	}
}
func TestLLWRSuffixRejectsChangedContinuation(t *testing.T) {
	genesis, sha, directory := llwrShortHistory(t)
	var full bytes.Buffer
	if err := runFrom(genesis, sha, directory, 1, nil, &full); err != nil {
		t.Fatal(err)
	}
	original := llwrSuffixPrefix(t, full.Bytes(), 1)
	cases := map[string]func(*nativePrefix){
		"block hash":     func(p *nativePrefix) { p.BlockHash = strings.Repeat("00", 32) },
		"part set hash":  func(p *nativePrefix) { p.PartSetHash = strings.Repeat("00", 32) },
		"part set total": func(p *nativePrefix) { p.PartSetTotal++ },
		"results":        func(p *nativePrefix) { p.ResultsHash = strings.Repeat("00", 32) },
		"time":           func(p *nativePrefix) { p.TimeSeconds += 86400 },
		"genesis":        func(p *nativePrefix) { p.GenesisSHA = strings.Repeat("00", 32) },
		"validators":     func(p *nativePrefix) { p.ValidatorsHash = strings.Repeat("00", 32) },
		"consensus":      func(p *nativePrefix) { p.ConsensusHash = strings.Repeat("00", 32) },
		"block version":  func(p *nativePrefix) { p.BlockVersion++ },
		"app version":    func(p *nativePrefix) { p.AppVersion++ },
		"zero prefix":    func(p *nativePrefix) { p.Height = 0 },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			p := original
			change(&p)
			if runFrom(genesis, sha, directory, 2, &p, io.Discard) == nil {
				t.Fatal("changed continuation accepted")
			}
		})
	}
}
func TestLLWRSuffixPrefixInputFiniteAndStrict(t *testing.T) {
	for _, raw := range []string{strings.Repeat(" ", int(maxPrefixBytes)+1), `{"unknown":1}`, `{} {}`, `{"height":9223372036854775808}`} {
		if _, err := decodePrefix(strings.NewReader(raw)); err == nil {
			t.Fatal("invalid prefix encoding accepted")
		}
	}
	if runFrom("", "", "", maxReplayBatch+1, nil, io.Discard) == nil {
		t.Fatal("unbounded full batch accepted")
	}
	if runFrom("", "", "", 1, &nativePrefix{Height: 2}, io.Discard) == nil {
		t.Fatal("rewinding batch accepted")
	}
}
