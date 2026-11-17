package main

// Closed operational selections reuse one exact grammar; bytes cannot appoint
// another root, schema, source, allowance or clock.
import (
	"errors"
	"os"
	"path/filepath"
	"time"
)

type b10A6CurrentSelection struct{ root, prefix, tag, invocation, execution string }

func b10A6V3Selection() b10A6CurrentSelection {
	return b10A6CurrentSelection{b10A6V3Root, "CEC_B10_A6_V3", "B10_A6_V3", b10A6V3InvocationSchema, b10A6V3ExecutionSchema}
}
func b10A6V4Selection() b10A6CurrentSelection {
	return b10A6CurrentSelection{b10A6V4Root, "CEC_B10_A6_V4", "B10_A6_V4", b10A6V4InvocationSchema, b10A6V4ExecutionSchema}
}
func b10A6V5Selection() b10A6CurrentSelection {
	return b10A6CurrentSelection{b10A6V5Root, "CEC_B10_A6_V5", "B10_A6_V5", b10A6V5InvocationSchema, b10A6V5ExecutionSchema}
}
func b10A6V6Selection() b10A6CurrentSelection {
	return b10A6CurrentSelection{b10A6V6Root, "CEC_B10_A6_V6", "B10_A6_V6", b10A6V6InvocationSchema, b10A6V6ExecutionSchema}
}
func (s b10A6CurrentSelection) closed() bool {
	return s == b10A6V3Selection() || s == b10A6V4Selection() || s == b10A6V5Selection() || s == b10A6V6Selection()
}
func b10A6CurrentParseInvocation(selected b10A6CurrentSelection, raw []byte, path, expected, source string, now int64, cleanup bool) (b10A6Invocation, error) {
	var p b10A6Invocation
	if !selected.closed() || path != filepath.Join(selected.root, "invocations/01.json") {
		return p, errors.New(selected.tag + "_INVOCATION_PATH")
	}
	if !b10A2Hex(expected, 64) || digest(raw) != expected || !b10A2Hex(source, 40) || llwrDecode(raw, &p) != nil || !b10A3Canonical(raw, 12) {
		return p, errors.New(selected.tag + "_INVOCATION_ENCODING")
	}
	if p.Schema != selected.invocation || p.Root != selected.root || p.Source != source || p.Sequence != 1 || p.Maximum != 64 || p.Fresh != 2 || p.Originals != 12 || p.Markers != 8 || p.Handovers != 8 || p.NotBefore <= 0 || p.Work <= p.NotBefore || p.Expires <= p.Work || p.Work-p.NotBefore != 1500 || p.Expires-p.Work != 300 {
		return p, errors.New(selected.tag + "_INVOCATION_BINDING")
	}
	deadline := p.Work
	if cleanup {
		deadline = p.Expires
	}
	if now < p.NotBefore || now >= deadline {
		return p, errors.New(selected.tag + "_INVOCATION_EXPIRED")
	}
	return p, nil
}

func b10A6CurrentParseExecution(selected b10A6CurrentSelection, raw []byte, source string) (b10A6Execution, error) {
	var p b10A6Execution
	if !selected.closed() || !b10A2Hex(source, 40) || llwrDecode(raw, &p) != nil || !b10A3Canonical(raw, 11) || p.Schema != selected.execution || p.Root != selected.root || p.Source != source || p.Profile != b10A6V2Profile || !b10A2Hex(p.Init, 64) || !b10A2Hex(p.AppState, 64) || p.Maximum != 64 || p.Fresh != 2 || p.Originals != 12 || p.Markers != 8 || p.Handovers != 8 {
		return p, errors.New(selected.tag + "_ORIGINAL_EXECUTION")
	}
	return p, nil
}

func b10A6CurrentSelectExecution(selected b10A6CurrentSelection, f *s03Fixture, cleanup bool) (b10A6Execution, error) {
	var execution b10A6Execution
	if !selected.closed() {
		return execution, errors.New("B10_A6_CURRENT_SELECTION")
	}
	if f.root != filepath.Join(selected.root, "public") {
		return execution, nil
	}
	if selected == b10A6V6Selection() && f.a6H19Checked != nil {
		p, original, err := f.a6H19Checked.current(f, cleanup)
		if err != nil {
			return execution, err
		}
		f.a1WorkExpires, f.a1Expires = p.Work, p.Expires
		return original, nil
	}
	if selected == b10A6V6Selection() && f.a6H18Checked != nil {
		p, original, err := f.a6H18Checked.current(f, cleanup)
		if err != nil {
			return execution, err
		}
		f.a1WorkExpires, f.a1Expires = p.Work, p.Expires
		return original, nil
	}
	if selected == b10A6V6Selection() && f.a6H17Continuation {
		p, original, err := f.a6H17Checked.current(f, cleanup)
		if err != nil {
			return execution, err
		}
		f.a1WorkExpires, f.a1Expires = p.Work, p.Expires
		return original, nil
	}
	path := os.Getenv(selected.prefix + "_INVOCATION_PATH")
	if !selected.closed() || path != filepath.Join(selected.root, "invocations/01.json") {
		return execution, errors.New(selected.tag + "_INVOCATION_PATH")
	}
	raw, err := b10A2ReadInvocation(path)
	if err != nil {
		return execution, err
	}
	source := os.Getenv(selected.prefix + "_SOURCE_COMMIT")
	p, err := b10A6CurrentParseInvocation(selected, raw, path, os.Getenv(selected.prefix+"_INVOCATION_SHA256"), source, time.Now().Unix(), cleanup)
	if err != nil {
		return execution, err
	}
	permit, err := b10A2ReadInvocation(filepath.Join(selected.root, "execution.json"))
	if err != nil {
		return execution, err
	}
	execution, err = b10A6CurrentParseExecution(selected, permit, source)
	if err != nil {
		return execution, err
	}
	if f.genesis != nil && digest(f.genesis.AppState) != execution.AppState {
		return execution, errors.New(selected.tag + "_ORIGINAL_APP_STATE")
	}
	f.a1WorkExpires, f.a1Expires = p.Work, p.Expires
	return execution, nil
}
func b10A6CurrentCheckInvocation(selected b10A6CurrentSelection, f *s03Fixture, cleanup bool) error {
	_, err := b10A6CurrentSelectExecution(selected, f, cleanup)
	return err
}
func b10A6CurrentCheckInit(selected b10A6CurrentSelection, f *s03Fixture, raw []byte) error {
	if f.root != filepath.Join(selected.root, "public") {
		return nil
	}
	p, err := b10A6CurrentSelectExecution(selected, f, false)
	if err != nil {
		return err
	}
	return b10A6ValidateInit(p, raw)
}
