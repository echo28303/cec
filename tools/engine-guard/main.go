package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"syscall"
)

func options(command string, args []string) (launchOptions, error) {
	var o launchOptions
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	f.StringVar(&o.Home, "home", "", "existing native home (new absent directory for provision)")
	f.StringVar(&o.GuardDirectory, "guard-dir", "", "separate retained guard directory")
	if command != "provision" {
		f.StringVar(&o.RunID, "run-id", "", "frozen 16-byte run identity in lowercase hex")
		f.StringVar(&o.CECConfigHash, "cec-config-hash", "", "frozen CEC descriptor hash in lowercase hex")
		f.StringVar(&o.GenesisSHA256, "genesis-sha256", "", "exact native genesis file SHA-256")
		f.StringVar(&o.A7AuthorizationSHA256, "a7-authorization-sha256", "", "independently pinned A7 live permit")
		f.StringVar(&o.A7SourceCommit, "a7-source-commit", "", "selected A7 executable source revision")
		f.StringVar(&o.A8AuthorizationSHA256, "a8-authorization-sha256", "", "independently pinned A8, S01, or S02 live permit")
		f.StringVar(&o.A8SourceCommit, "a8-source-commit", "", "selected A8, S01, or S02 executable source revision")
	}
	if command == "start" {
		f.StringVar(&o.SuccessorHome, "successor-home", "", "bound successor FilePV home")
		f.StringVar(&o.SuccessorGuardDirectory, "successor-guard-dir", "", "bound successor guard directory")
		f.StringVar(&o.Floor, "floor", "", "exact retained operational handoff floor JSON")
	}
	if err := f.Parse(args); err != nil {
		return o, err
	}
	if f.NArg() != 0 {
		return o, errors.New("unexpected positional arguments")
	}
	if _, err := absolute(o.Home); err != nil {
		return o, err
	}
	if _, err := absolute(o.GuardDirectory); err != nil {
		return o, err
	}
	if o.SuccessorHome != "" || o.SuccessorGuardDirectory != "" {
		if o.A8AuthorizationSHA256 != "" || o.A8SourceCommit != "" || o.Floor == "" {
			return o, errors.New("successor requires its exact slot invocation")
		}
		if _, err := absolute(o.SuccessorHome); err != nil {
			return o, err
		}
		if _, err := absolute(o.SuccessorGuardDirectory); err != nil {
			return o, err
		}
	}
	if o.Floor != "" {
		if o.SuccessorHome == "" && o.A8AuthorizationSHA256 == "" {
			return o, errors.New("standalone floor requires A8 membership selection")
		}
		if _, err := decodeOperationalFloor(o.Floor); err != nil {
			return o, err
		}
	}
	return o, nil
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("command required: provision, bind, start")
	}
	command := args[0]
	if command == "successor-provision" || command == "rotation-pop" || command == "successor-bind" {
		return runRotationCustody(command, args[1:])
	}
	if command == "genesis-pop" || command == "continuity-pop" {
		return runGenesisPop(args[1:])
	}
	if command != "provision" && command != "bind" && command != "start" {
		return errors.New("unsupported command")
	}
	o, err := options(command, args[1:])
	if err != nil {
		return err
	}
	switch command {
	case "provision":
		id, err := provision(o.Home, o.GuardDirectory)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]string{"schema": "cec-native-guard-provision-v0", "public_key_hex": id.PublicKey, "node_id": id.NodeID})
	case "bind":
		if err = bindFresh(o); err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]string{"schema": "cec-native-guard-bind-v0", "status": "BOUND", "run_id": o.RunID})
	case "start":
		// The terminal lifecycle owner keeps the guard until all native and
		// control work has stopped. Never add a deferred guard Close here.
		return runGuardedNativeWithControl(o)
	}
	return errors.New("unsupported command")
}

func main() {
	syscall.Umask(0077)
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, safeError(err))
		os.Exit(1)
	}
}
