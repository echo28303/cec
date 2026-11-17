package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestA7StoppedExactDispatch(t *testing.T) {
	pins := s12TestArgs()
	pins[15] = a7Profile
	valid := append([]string{"--a7-live-local"}, pins...)
	valid = append(valid, "--a7-authorization-sha256", strings.Repeat("11", 32), "--a7-source-commit", strings.Repeat("22", 20))
	if opts, err := s12Parse(valid); err != nil || !opts.a7() || opts.Profile != a7Profile || opts.Height != 4 {
		t.Fatal("valid A7 read-only selection refused", err)
	}
	mutations := []struct {
		index int
		value string
	}{
		{16, operationalProfile},
		{16, strings.Repeat("33", 32)},
		{24, strings.Repeat("00", 32)},
		{26, strings.Repeat("22", 32)},
		{23, "--effective-rotation-id"},
		{25, "--a7-authorization-sha256"},
	}
	for _, mutation := range mutations {
		bad := append([]string(nil), valid...)
		bad[mutation.index] = mutation.value
		if _, err := s12Parse(bad); err == nil {
			t.Fatalf("crossed A7 option at index %d accepted", mutation.index)
		}
	}
	if _, err := s12Parse(valid[1:]); err == nil {
		t.Fatal("A7 profile pinned without A7 selection")
	}
	if _, err := s12Parse(pins); err == nil {
		t.Fatal("A7 profile accepted in historical lane")
	}
}

func TestA7StoppedWriterOwnership(t *testing.T) {
	const childEnv = "CEC_A7_TEST_WRITER_LOCK"
	if path := os.Getenv(childEnv); path != "" {
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		err = syscall.FcntlFlock(f.Fd(), syscall.F_SETLK, &syscall.Flock_t{Type: syscall.F_WRLCK})
		switch os.Getenv("CEC_A7_TEST_WRITER_LOCK_EXPECT") {
		case "blocked":
			if !errors.Is(err, syscall.EAGAIN) && !errors.Is(err, syscall.EACCES) {
				t.Fatal("writer did not conflict with exporter ownership", err)
			}
		case "free":
			if err != nil {
				t.Fatal("writer ownership remained locked", err)
			}
		default:
			t.Fatal("missing lock test case")
		}
		return
	}
	path := filepath.Join(t.TempDir(), "LOCK")
	if _, err := a7LockStoppedWriter(path); !errors.Is(err, errA7Writer) {
		t.Fatal("missing stopped lock was created", err)
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	runChild := func(want string) {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestA7StoppedWriterOwnership$")
		cmd.Env = append(os.Environ(), childEnv+"="+path, "CEC_A7_TEST_WRITER_LOCK_EXPECT="+want)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("writer test expected %s: %v %s", want, err, out)
		}
	}
	f, err := a7LockStoppedWriter(path)
	if err != nil {
		t.Fatal(err)
	}
	runChild("blocked")
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	runChild("free")
}
