package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func s12TestArgs() []string {
	return []string{
		"--home", "/private/home", "--guard-dir", "/private/guard", "--output", "/private/output", "--height", "4",
		"--run-id", strings.Repeat("01", 16), "--genesis-sha256", strings.Repeat("02", 32), "--config-hash", strings.Repeat("03", 32),
		"--profile-hash", operationalProfile, "--native-config-sha256", strings.Repeat("04", 32), "--provision-receipt", "/private/receipt",
		"--provision-receipt-sha256", strings.Repeat("05", 32),
	}
}
func TestS12StrictDispatchDATA(t *testing.T) {
	valid := s12TestArgs()
	if o, e := s12Parse(valid); e != nil || o.Height != 4 {
		t.Fatal("valid options refused")
	}
	cases := [][]string{nil, append([]string{"--help"}, valid...), append(valid, "extra"), append([]string{"--home=/private/home"}, valid[2:]...)}
	for _, bad := range []string{"0", "01", "+1", "-1", "2049", "1.0", " 1", ""} {
		a := append([]string(nil), valid...)
		a[7] = bad
		cases = append(cases, a)
	}
	for _, index := range []int{0, 10, 18} {
		a := append([]string(nil), valid...)
		a[index] = "--height"
		cases = append(cases, a)
	}
	for _, index := range []int{1, 3, 5, 19} {
		a := append([]string(nil), valid...)
		a[index] = "relative"
		cases = append(cases, a)
	}
	a := append([]string(nil), valid...)
	a[15] = strings.Repeat("ab", 32)
	cases = append(cases, a)
	for i, a := range cases {
		var out, err bytes.Buffer
		if code := s12Run(a, &out, &err); code != 2 || out.Len() != 0 || err.Len() > 16384 {
			t.Fatalf("case%d unsafe dispatch", i)
		}
	}
	var out, err bytes.Buffer
	if s12Run([]string{"--help"}, &out, &err) != 0 || out.String() != s12Usage || err.Len() != 0 {
		t.Fatal("standalone help")
	}
}

type s12FailWriter struct{ short, flush bool }

func (w s12FailWriter) Write(p []byte) (int, error) {
	if w.flush {
		return len(p), nil
	}
	if w.short {
		return len(p) - 1, nil
	}
	return 0, io.ErrClosedPipe
}
func (w s12FailWriter) Flush() error {
	if w.flush {
		return errors.New("flush")
	}
	return nil
}
func TestS12ReportAndLateFailuresDATA(t *testing.T) {
	r := s12Report{Schema: "cec-dpos-stopped-native-history-export-v1", Status: "DATA", Scope: s12Scope, Height: 4, Files: 14, Unchanged: true}
	for _, name := range []string{"success", "stdout", "short", "flush", "expired", "collision"} {
		t.Run(name, func(t *testing.T) {
			d := t.TempDir()
			if os.Chmod(d, 0700) != nil {
				t.Fatal("mode")
			}
			var out bytes.Buffer
			var sink io.Writer = &out
			deadline := time.Now().Add(time.Minute)
			switch name {
			case "stdout":
				sink = s12FailWriter{}
			case "short":
				sink = s12FailWriter{short: true}
			case "flush":
				sink = s12FailWriter{flush: true}
			case "expired":
				deadline = time.Now().Add(-time.Second)
			case "collision":
				if os.WriteFile(filepath.Join(d, "export.json"), []byte("retained"), 0600) != nil {
					t.Fatal("fixture")
				}
			}
			e := s12Finish(d, r, sink, deadline)
			if name != "success" {
				if e == nil {
					t.Fatal("late failure accepted")
				}
				if name == "expired" && !errors.Is(e, s12ErrTimeout) {
					t.Fatal("timeout lost")
				}
				if name == "collision" {
					raw, _ := os.ReadFile(filepath.Join(d, "export.json"))
					if string(raw) != "retained" {
						t.Fatal("clobber")
					}
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			raw, e := os.ReadFile(filepath.Join(d, "export.json"))
			if e != nil || !bytes.Equal(raw, out.Bytes()) || len(raw) > 65536 {
				t.Fatal("stdout/report mismatch")
			}
			var fields map[string]json.RawMessage
			if json.Unmarshal(raw, &fields) != nil || len(fields) != 20 {
				t.Fatal("report is not closed20 fields")
			}
			var canonical bool
			if json.Unmarshal(fields["tip_commit_canonical"], &canonical) != nil || canonical {
				t.Fatal("tip canonical")
			}
			entries, _ := os.ReadDir(d)
			if len(entries) != 1 {
				t.Fatal("unexpected output")
			}
		})
	}
}
func TestS12PathProtectionDATA(t *testing.T) {
	base := t.TempDir()
	if os.Chmod(base, 0700) != nil {
		t.Fatal("mode")
	}
	o := s12Options{Home: filepath.Join(base, "home"), Guard: filepath.Join(base, "guard"), Output: filepath.Join(base, "new"), Receipt: filepath.Join(base, "receipt")}
	for _, p := range []string{o.Home, o.Guard, filepath.Join(o.Home, "config"), filepath.Join(o.Home, "data")} {
		if os.Mkdir(p, 0700) != nil {
			t.Fatal("fixture")
		}
	}
	if os.WriteFile(o.Receipt, []byte("public"), 0664) != nil {
		t.Fatal("receipt")
	}
	if e := s12Paths(o); e != nil {
		t.Fatal(e)
	}
	for _, p := range []string{o.Home, o.Guard, o.Receipt, filepath.Join(o.Home, "data", "out"), filepath.Join(o.Guard, "out"), base} {
		a := o
		a.Output = p
		if s12Paths(a) == nil {
			t.Fatal("overlap accepted")
		}
	}
	link := filepath.Join(base, "link")
	if os.Symlink(o.Receipt, link) != nil {
		t.Fatal("symlink")
	}
	a := o
	a.Receipt = link
	if s12Paths(a) == nil {
		t.Fatal("symlink receipt")
	}
	// Historical public mode is accepted without chmod and with bounded metadata.
	before, _ := os.Stat(o.Receipt)
	raw, stamp, e := s12ReadContextFile(o.Receipt, 65536, true, time.Now().Add(time.Minute))
	after, _ := os.Stat(o.Receipt)
	if e != nil || string(raw) != "public" || stamp.Digest != sha(raw) || before.Mode() != after.Mode() {
		t.Fatal("public receipt handling")
	}
	if _, _, e = s12ReadContextFile(o.Receipt, 1, true, time.Now().Add(time.Minute)); e == nil {
		t.Fatal("bound ignored")
	}
	if _, _, e = s12ReadContextFile(o.Receipt, 65536, true, time.Now().Add(-time.Second)); !errors.Is(e, s12ErrTimeout) {
		t.Fatal("deadline")
	}
}
