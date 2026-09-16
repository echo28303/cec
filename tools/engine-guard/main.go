package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/cometbft/cometbft/libs/log"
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
	return o, nil
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("command required: provision, bind, start")
	}
	command := args[0]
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
		c, err := loadConfiguration(o.Home)
		if err != nil {
			return err
		}
		provider := &guardedProvider{options: o}
		logger := log.NewTMJSONLogger(log.NewSyncWriter(os.Stdout))
		n, err := provider.provide(c, logger)
		if provider.signer != nil {
			defer provider.signer.Close()
		}
		if err != nil {
			return errors.New("guarded native provider failed")
		}
		if err = n.Start(); err != nil {
			return errors.New("guarded native node start failed")
		}
		stop := make(chan os.Signal, 1)
		signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
		defer signal.Stop(stop)
		<-stop
		if n.IsRunning() {
			if err = n.Stop(); err != nil {
				return errors.New("guarded native stop failed")
			}
		}
		n.Wait()
		return nil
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
