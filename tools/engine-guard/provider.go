package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	cfg "github.com/cometbft/cometbft/config"
	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	"github.com/cometbft/cometbft/libs/log"
	"github.com/cometbft/cometbft/node"
	"github.com/cometbft/cometbft/p2p"
	"github.com/cometbft/cometbft/privval"
	"github.com/cometbft/cometbft/proxy"
	"github.com/cometbft/cometbft/types"
	"github.com/spf13/viper"
)

// Explicit fresh provisioning is separate from startup and never imports a key.
// Failure leaves a refused, incomplete directory for diagnosis; it is not reused.
func provision(home, directory string) (out identity, err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("fresh native provisioning failed")
		}
	}()
	for _, path := range []string{home, directory} {
		if _, err = absolute(path); err != nil {
			return out, err
		}
		if err = privateDir(filepath.Dir(path)); err != nil {
			return out, err
		}
		if _, statErr := os.Lstat(path); !os.IsNotExist(statErr) {
			return out, errors.New("provision requires new absent directories")
		}
	}
	if directory == home || stringsWithin(home, directory) || stringsWithin(directory, home) {
		return out, errors.New("separate new native/guard directories required")
	}
	for _, path := range []string{home, filepath.Join(home, "config"), filepath.Join(home, "data"), directory} {
		if err = os.Mkdir(path, 0700); err != nil {
			return out, errors.New("fresh directory creation failed")
		}
	}
	keyPath, statePath, nodePath := nativePaths(home)
	pv := privval.GenFilePV(keyPath, statePath)
	pv.Save()
	nodeKey := &p2p.NodeKey{PrivKey: ed25519.GenPrivKey()}
	if err = nodeKey.SaveAs(nodePath); err != nil {
		return out, errors.New("fresh node key save failed")
	}
	key, err := readFile(keyPath, true, maxPrivateFile)
	if err != nil {
		return out, err
	}
	defer clear(key)
	nodeRaw, err := readFile(nodePath, true, maxPrivateFile)
	if err != nil {
		return out, err
	}
	defer clear(nodeRaw)
	state, err := readFile(statePath, true, maxPrivateFile)
	if err != nil {
		return out, err
	}
	for path, raw := range map[string][]byte{keyPath: key, nodePath: nodeRaw, statePath: state} {
		if err = syncNative(path, raw, osDisk{}); err != nil {
			return out, err
		}
	}
	var nonce [32]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return out, errors.New("identity entropy unavailable")
	}
	pub, err := pv.GetPubKey()
	if err != nil {
		return out, errors.New("fresh native public key failed")
	}
	out = identity{Schema: journalSchema, Nonce: hex.EncodeToString(nonce[:]), Home: home, GuardDirectory: directory, PublicKey: hex.EncodeToString(pub.Bytes()), NodeID: string(nodeKey.ID()), KeySHA256: sha(key), NodeKeySHA256: sha(nodeRaw), InitialState: hex.EncodeToString(state)}
	lock, err := createPrivate(filepath.Join(directory, "owner.lock"))
	if err != nil {
		return out, err
	}
	if err = lock.Sync(); err != nil {
		lock.Close()
		return out, errors.New("identity lock sync failed")
	}
	if err = lock.Close(); err != nil {
		return out, errors.New("identity lock close failed")
	}
	f, err := createPrivate(filepath.Join(directory, "journal.bin"))
	if err != nil {
		return out, err
	}
	j := newJournal(f, osDisk{})
	_, err = j.append("CREATE", out, "identity")
	closeErr := f.Close()
	if err != nil {
		return out, err
	}
	if closeErr != nil {
		return out, errors.New("identity journal close failed")
	}
	for _, path := range []string{directory, home, filepath.Dir(directory), filepath.Dir(home)} {
		if err = syncDirectory(path, osDisk{}, "provision_directory"); err != nil {
			return out, err
		}
	}
	return out, nil
}

type launchOptions struct {
	Home           string
	GuardDirectory string
	RunID          string
	CECConfigHash  string
	GenesisSHA256  string
}

func validatedGenesis(home string, id identity, opts launchOptions) (*types.GenesisDoc, binding, error) {
	var b binding
	if !lowerHex(opts.RunID, 16) || !lowerHex(opts.CECConfigHash, 32) || !lowerHex(opts.GenesisSHA256, 32) {
		return nil, b, errors.New("required frozen context identifiers")
	}
	raw, err := readFile(filepath.Join(home, "config", "genesis.json"), false, 64*1024*1024)
	if err != nil || sha(raw) != opts.GenesisSHA256 {
		return nil, b, errors.New("genesis digest mismatch")
	}
	var gen types.GenesisDoc
	if err = cmtjson.Unmarshal(raw, &gen); err != nil {
		return nil, b, errors.New("native genesis encoding")
	}
	if gen.InitialHeight != 1 || gen.GenesisTime.IsZero() || gen.ConsensusParams == nil || gen.ConsensusParams.ABCI.VoteExtensionsEnableHeight != 0 || len(gen.Validators) < 1 || len(gen.Validators) > 1024 {
		return nil, b, errors.New("native genesis context")
	}
	vals := make([]*types.Validator, 0, len(gen.Validators))
	seen := map[string]bool{}
	p3, p3err := dposP3Descriptor(&gen, opts.CECConfigHash)
	if p3err != nil {
		return nil, b, p3err
	}
	power := gen.Validators[0].Power
	total := int64(0)
	if !p3 && (power < 1 || power > types.MaxTotalVotingPower/int64(len(gen.Validators))) {
		return nil, b, errors.New("native equal power bound")
	}
	for _, v := range gen.Validators {
		if v.PubKey == nil || v.PubKey.Type() != "ed25519" || len(v.PubKey.Bytes()) != 32 || (!p3 && v.Power != power) || v.Power < 1 || v.Power > types.MaxTotalVotingPower || total > types.MaxTotalVotingPower-v.Power || seen[string(v.PubKey.Address())] || (len(v.Address) != 0 && !bytes.Equal(v.Address, v.PubKey.Address())) {
			return nil, b, errors.New("native static roster mismatch")
		}
		total += v.Power
		seen[string(v.PubKey.Address())] = true
		vals = append(vals, types.NewValidator(v.PubKey, v.Power))
	}
	if err = gen.ValidateAndComplete(); err != nil {
		return nil, b, errors.New("native genesis validation")
	}
	pub, _ := hex.DecodeString(id.PublicKey)
	index, val := types.NewValidatorSet(vals).GetByAddress(ed25519.PubKey(pub).Address())
	if val == nil || !bytes.Equal(val.PubKey.Bytes(), pub) {
		return nil, b, errors.New("native key absent from genesis")
	}
	configRaw, err := readFile(filepath.Join(home, "config", "config.toml"), false, 1024*1024)
	if err != nil {
		return nil, b, err
	}
	b = binding{RunID: opts.RunID, CECConfigHash: opts.CECConfigHash, GenesisSHA256: opts.GenesisSHA256, ChainID: gen.ChainID, ValidatorIndex: index, NativeConfigSHA256: sha(configRaw)}
	return &gen, b, nil
}

func bindFresh(opts launchOptions) error {
	g, err := openGuard(opts.Home, opts.GuardDirectory, true)
	if err != nil {
		return err
	}
	defer g.Close()
	if g.bound != nil || !((g.journal.sequence == 1 && g.genesisPopIntent == nil && g.genesisPopResult == nil) ||
		(g.journal.sequence == 3 && g.genesisPopIntent != nil && g.genesisPopResult != nil)) {
		return errors.New("identity already bound")
	}
	gen, b, err := validatedGenesis(opts.Home, g.id, opts)
	if err != nil {
		return err
	}
	if _, err = dposP3SyncKeys(gen, b, g.id, g.genesisPopIntent, g.genesisPopResult); err != nil {
		return err
	}
	configuration, err := loadConfiguration(opts.Home)
	if err != nil {
		return err
	}
	if err = checkConfiguration(configuration, opts.Home); err != nil {
		return err
	}
	_, err = g.journal.append("BIND", b, "binding")
	return err
}

func loadConfiguration(home string) (*cfg.Config, error) {
	raw, err := readFile(filepath.Join(home, "config", "config.toml"), false, 1024*1024)
	if err != nil {
		return nil, err
	}
	v := viper.New()
	v.SetConfigType("toml")
	if err = v.ReadConfig(bytes.NewReader(raw)); err != nil {
		return nil, errors.New("native configuration parse")
	}
	configuration := cfg.DefaultConfig()
	if err = v.UnmarshalExact(configuration); err != nil {
		return nil, errors.New("native configuration schema")
	}
	configuration.SetRoot(home)
	if err = configuration.ValidateBasic(); err != nil {
		return nil, errors.New("native configuration validation")
	}
	return configuration, nil
}

func loopbackAddress(address string) bool {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "tcp" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return false
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		return false
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNumber == 0 {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func checkConfiguration(c *cfg.Config, home string) error {
	key, state, nodeKey := nativePaths(home)
	if c.RootDir != home || c.PrivValidatorKeyFile() != key || c.PrivValidatorStateFile() != state || c.NodeKeyFile() != nodeKey || c.GenesisFile() != filepath.Join(home, "config", "genesis.json") {
		return errors.New("native identity paths changed")
	}
	if c.DBDir() != filepath.Join(home, "data") || c.Consensus.WalFile() != filepath.Join(home, "data", "cs.wal", "wal") || c.P2P.AddrBookFile() != filepath.Join(home, "config", "addrbook.json") || c.Mempool.WalPath != "" {
		return errors.New("native write paths changed")
	}
	if c.DBBackend != "goleveldb" || (c.TxIndex.Indexer != "kv" && c.TxIndex.Indexer != "null") || c.TxIndex.PsqlConn != "" {
		return errors.New("unsupported native database/index service")
	}
	if c.PrivValidatorListenAddr != "" {
		return errors.New("external signer override forbidden")
	}
	if c.StateSync.Enable || c.RPC.GRPCListenAddress != "" || c.RPC.PprofListenAddress != "" || c.RPC.Unsafe || c.Instrumentation.Prometheus {
		return errors.New("unsupported native service enabled")
	}
	if !loopbackAddress(c.ProxyApp) || !loopbackAddress(c.P2P.ListenAddress) || !loopbackAddress(c.RPC.ListenAddress) || c.ABCI != "socket" {
		return errors.New("loopback native endpoints required")
	}
	if c.P2P.PexReactor || c.P2P.SeedMode || c.P2P.Seeds != "" || c.P2P.TestDialFail || c.P2P.TestFuzz {
		return errors.New("unsupported native peer discovery or test mode")
	}
	if c.P2P.ExternalAddress != "" && !loopbackAddress("tcp://"+strings.TrimPrefix(c.P2P.ExternalAddress, "tcp://")) {
		return errors.New("external native address forbidden")
	}
	for _, peer := range strings.Split(c.P2P.PersistentPeers, ",") {
		if peer == "" {
			continue
		}
		parts := strings.Split(peer, "@")
		if len(parts) != 2 || !lowerHex(parts[0], 20) || !loopbackAddress("tcp://"+parts[1]) {
			return errors.New("nonlocal native persistent peer")
		}
	}
	return nil
}

// The owner retains the guard until the entire native node has stopped. The
// delegate is never returned, and a remote signer cannot replace this object.
type guardedProvider struct {
	options launchOptions
	signer  *guard
	storage *nativeStorageRegistry
}

func (p *guardedProvider) provide(c *cfg.Config, logger log.Logger) (*node.Node, error) {
	if p.signer != nil {
		return nil, errors.New("provider already used")
	}
	if err := checkConfiguration(c, p.options.Home); err != nil {
		return nil, err
	}
	g, err := openGuard(p.options.Home, p.options.GuardDirectory, false)
	if err != nil {
		return nil, err
	}
	gen, expected, err := validatedGenesis(p.options.Home, g.id, p.options)
	if err != nil {
		g.Close()
		return nil, err
	}
	if *g.bound != expected {
		g.Close()
		return nil, errors.New("bound native startup context changed")
	}
	if _, err = dposP3SyncKeys(gen, expected, g.id, g.genesisPopIntent, g.genesisPopResult); err != nil {
		g.Close()
		return nil, err
	}
	descriptor, err := readDposP3Descriptor(gen, expected.CECConfigHash)
	if err != nil {
		g.Close()
		return nil, err
	}
	g.terminalProfile = descriptor != nil && descriptor.Schema == "cec-network-dpos-s07-core-v1"
	if g.terminalFence != nil && !g.terminalProfile {
		g.Close()
		return nil, errors.New("retained terminal fence outside S07 refused")
	}
	_, _, nodePath := nativePaths(p.options.Home)
	key, err := p2p.LoadNodeKey(nodePath)
	if err != nil {
		g.Close()
		return nil, errors.New("existing native node key unavailable")
	}
	if string(key.ID()) != g.id.NodeID {
		g.Close()
		return nil, errors.New("loaded native node identity changed")
	}
	p.signer = g
	p.storage = newNativeStorageRegistry(syncContext{RunID: expected.RunID, CECConfigHash: expected.CECConfigHash, GenesisSHA256: expected.GenesisSHA256, NodeID: g.id.NodeID}, c)
	clients := terminalClientCreator{ClientCreator: proxy.DefaultClientCreator(c.ProxyApp, c.ABCI, c.DBDir()), guard: g}
	n, err := node.NewNode(c, g, key, clients, func() (*types.GenesisDoc, error) { return gen, nil }, p.storage.provide, node.DefaultMetricsProvider(c.Instrumentation), logger)
	if err != nil {
		g.Close()
		return nil, err
	}
	return n, nil
}

var _ node.Provider = (&guardedProvider{}).provide
