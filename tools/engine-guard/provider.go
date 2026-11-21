package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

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
func provision(home, directory string) (identity, error) {
	return provisionIdentity(home, directory, false)
}

func provisionIdentity(home, directory string, successor bool) (out identity, err error) {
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
	var nodeID, nodeSHA, role string
	if successor {
		role = rotationCustodyRole
	} else {
		nodeKey := &p2p.NodeKey{PrivKey: ed25519.GenPrivKey()}
		if err = nodeKey.SaveAs(nodePath); err != nil {
			return out, errors.New("fresh node key save failed")
		}
		nodeRaw, err := readFile(nodePath, true, maxPrivateFile)
		if err != nil {
			return out, err
		}
		defer clear(nodeRaw)
		if err = syncNative(nodePath, nodeRaw, osDisk{}); err != nil {
			return out, err
		}
		nodeID, nodeSHA = string(nodeKey.ID()), sha(nodeRaw)
	}
	key, err := readFile(keyPath, true, maxPrivateFile)
	if err != nil {
		return out, err
	}
	defer clear(key)
	state, err := readFile(statePath, true, maxPrivateFile)
	if err != nil {
		return out, err
	}
	for path, raw := range map[string][]byte{keyPath: key, statePath: state} {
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
	out = identity{Schema: journalSchema, Nonce: hex.EncodeToString(nonce[:]), Home: home, GuardDirectory: directory, PublicKey: hex.EncodeToString(pub.Bytes()), NodeID: nodeID, KeySHA256: sha(key), NodeKeySHA256: nodeSHA, CustodyRole: role, InitialState: hex.EncodeToString(state)}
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
	Home                    string
	GuardDirectory          string
	RunID                   string
	CECConfigHash           string
	GenesisSHA256           string
	SuccessorHome           string
	SuccessorGuardDirectory string
	Floor                   string
	A7AuthorizationSHA256   string
	A7SourceCommit          string
	A8AuthorizationSHA256   string
	A8SourceCommit          string
}

func validatedGenesis(home string, id identity, opts launchOptions) (*types.GenesisDoc, binding, error) {
	return validatedGenesisSelected(home, id, opts, nil)
}

func validatedGenesisSelected(home string, id identity, opts launchOptions, selected *a7Authorization) (*types.GenesisDoc, binding, error) {
	return validatedGenesisWithAuthorization(home, id, opts, selected, readA7Authorization)
}

func validatedGenesisWithAuthorization(home string, id identity, opts launchOptions, selected *a7Authorization,
	readA7 func(launchOptions, identity, *dposP3DescriptorData, binding) (*a7Authorization, error),
) (*types.GenesisDoc, binding, error) {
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
	descriptor, p3err := readDposP3Descriptor(&gen, opts.CECConfigHash)
	if p3err != nil {
		return nil, b, p3err
	}
	if descriptor != nil && descriptor.Schema == b08DescriptorSchema {
		matched := false
		for i := 0; i < 4; i++ {
			if home == filepath.Join(b08ServiceRunRoot, fmt.Sprintf("v%d/engine", i)) && opts.GuardDirectory == filepath.Join(b08ServiceRunRoot, fmt.Sprintf("v%d/guard", i)) {
				matched = true
			}
		}
		if !matched {
			return nil, b, errors.New("B08 exact native home refused")
		}
	}
	if descriptor != nil && descriptor.Schema == b07DescriptorSchema {
		matched := false
		for i := 0; i < 4; i++ {
			if home == filepath.Join(b07ServiceRunRoot, fmt.Sprintf("v%d/engine", i)) && opts.GuardDirectory == filepath.Join(b07ServiceRunRoot, fmt.Sprintf("v%d/guard", i)) {
				matched = true
			}
		}
		if !matched {
			return nil, b, errors.New("B07 exact native home refused")
		}
	}
	p3 := descriptor.fixedGenesisRoster()
	operational := p3 && operationalDescriptor(descriptor.Schema)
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
		if descriptor == nil || (descriptor.Schema == b07DescriptorSchema || descriptor.Schema == b08DescriptorSchema) || !(continuityDescriptor(descriptor.Schema) || membershipDescriptor(descriptor.Schema)) {
			return nil, b, errors.New("native key absent from genesis")
		}
		// This is only a context projection. BIND/start still require retained PoP,
		// authenticated full control history and the joined durable native floor.
		index = -1
	}
	configRaw, err := readFile(filepath.Join(home, "config", "config.toml"), false, 1024*1024)
	if err != nil {
		return nil, b, err
	}
	b = binding{RunID: opts.RunID, CECConfigHash: opts.CECConfigHash, GenesisSHA256: opts.GenesisSHA256, ChainID: gen.ChainID, ValidatorIndex: index, NativeConfigSHA256: sha(configRaw), Operational: operational}
	if descriptor != nil && retainedLiveDescriptor(descriptor.Schema) {
		authorization, err := readA7(opts, id, descriptor, b)
		if err != nil {
			return nil, binding{}, err
		}
		if selected != nil {
			*selected = *authorization
		}
		b.A7AuthorizationSHA256, b.A8AuthorizationSHA256 = opts.A7AuthorizationSHA256, opts.A8AuthorizationSHA256
		switch descriptor.Schema {
		case s01DescriptorSchema:
			b.S01ProfileHex = s01Profile
		case s02DescriptorSchema:
			b.S02ProfileHex = s02Profile
		}
	} else if opts.A7AuthorizationSHA256 != "" || opts.A7SourceCommit != "" || opts.A8AuthorizationSHA256 != "" || opts.A8SourceCommit != "" {
		return nil, binding{}, errors.New("live selection requires its native descriptor")
	}
	return &gen, b, nil
}

func bindFresh(opts launchOptions) error {
	g, err := openGuard(opts.Home, opts.GuardDirectory, true)
	if err != nil {
		return err
	}
	defer g.Close()
	if g.id.CustodyRole != "" || g.bound != nil || !((g.journal.sequence == 1 && g.genesisPopIntent == nil && g.genesisPopResult == nil) ||
		(g.journal.sequence == 3 && g.genesisPopIntent != nil && g.genesisPopResult != nil)) {
		return errors.New("identity already bound")
	}
	var selection a7Authorization
	gen, b, err := validatedGenesisSelected(opts.Home, g.id, opts, &selection)
	if err != nil {
		return err
	}
	if _, err = dposP3SyncKeys(gen, b, g.id, g.genesisPopIntent, g.genesisPopResult); err != nil {
		return err
	}
	if selection.Member != nil && !selection.Member.matchesRequest(selection.Network, g.genesisPopIntent) {
		return errors.New("A8 selected custody role differs from retained possession")
	}
	configuration, err := loadConfiguration(opts.Home)
	if err != nil {
		return err
	}
	if err = checkConfiguration(configuration, opts.Home); err != nil {
		return err
	}
	if b.Operational {
		if err = checkOperationalConfig(configuration); err != nil {
			return err
		}
		b.LeaseDevice, b.LeaseInode, err = lockIdentity(g.directoryLock)
		if err != nil {
			return err
		}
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

func checkOperationalConfig(c *cfg.Config) error {
	if c.Consensus.TimeoutCommit != 12*time.Second || c.Consensus.SkipTimeoutCommit ||
		!c.Consensus.CreateEmptyBlocks || c.Consensus.CreateEmptyBlocksInterval != 12*time.Second ||
		c.Storage.DiscardABCIResponses {
		return errors.New("operational entry requires pinned cadence and retained ABCI results")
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
	signerHome, guardDirectory := p.options.Home, p.options.GuardDirectory
	if p.options.SuccessorHome != "" {
		signerHome, guardDirectory = p.options.SuccessorHome, p.options.SuccessorGuardDirectory
	}
	auditStarted := time.Now()
	g, err := openGuard(signerHome, guardDirectory, false)
	if err != nil {
		return nil, err
	}
	if g.bound.A7AuthorizationSHA256 != "" || g.bound.A8AuthorizationSHA256 != "" {
		event := "CEC_A7_PRIVATE_CUSTODY_AUDITED"
		if g.bound.A8AuthorizationSHA256 != "" {
			event = "CEC_A8_PRIVATE_CUSTODY_AUDITED"
		}
		if g.bound.S01ProfileHex == s01Profile {
			event = "CEC_S01_PRIVATE_CUSTODY_AUDITED"
		}
		if g.bound.S02ProfileHex == s02Profile {
			event = "CEC_S02_PRIVATE_CUSTODY_AUDITED"
		}
		logger.Info(event, "elapsed_ms", time.Since(auditStarted).Milliseconds(),
			"records", g.journal.sequence, "journal_bytes", g.journal.size)
	}
	ready := false
	defer func() {
		if !ready {
			g.Close()
		}
	}()

	// Only the original genesis key is looked up in the immutable validator
	// set. The separate successor binding supplies its own proof and no index.
	original := g.id
	nodeID := g.id.NodeID
	if p.options.SuccessorHome != "" {
		if g.successor == nil || !g.bound.Operational {
			return nil, errors.New("successor startup requires its retained binding")
		}
		if err = g.checkRotationSuccessorOriginal(p.options); err != nil {
			return nil, err
		}
		g.slotLease, err = g.successorLease()
		if err != nil {
			return nil, err
		}
		// Recheck after exclusive lease acquisition.
		if err = g.checkRotationSuccessorOriginal(p.options); err != nil {
			return nil, err
		}
		original.PublicKey, nodeID = g.successor.OriginalNativeKey, g.successor.OriginalNodeID
	} else if g.successor != nil || g.id.CustodyRole != "" {
		return nil, errors.New("successor requires its exact slot invocation")
	}
	var a7Selection a7Authorization
	gen, expected, err := validatedGenesisSelected(p.options.Home, original, p.options, &a7Selection)
	if err != nil {
		return nil, err
	}
	if g.successor != nil {
		expected.ValidatorIndex = -1
	}
	if expected.Operational {
		if err = checkOperationalConfig(c); err != nil {
			return nil, err
		}
		if g.successor == nil {
			expected.LeaseDevice, expected.LeaseInode, err = lockIdentity(g.directoryLock)
			if err != nil {
				return nil, err
			}
		} else {
			expected.LeaseDevice, expected.LeaseInode, err = lockIdentity(g.slotLease)
			if err != nil {
				return nil, err
			}
		}
	}
	if *g.bound != expected {
		return nil, errors.New("bound native startup context changed")
	}
	if g.successor == nil {
		if _, err = dposP3SyncKeys(gen, expected, g.id, g.genesisPopIntent, g.genesisPopResult); err != nil {
			return nil, err
		}
	}
	descriptor, err := readDposP3Descriptor(gen, expected.CECConfigHash)
	if err != nil {
		return nil, err
	}
	g.terminalProfile = descriptor != nil && (descriptor.Schema == "cec-network-dpos-s07-core-v1" || expected.Operational)
	if g.terminalFence != nil && !g.terminalProfile {
		return nil, errors.New("retained terminal fence outside supported profile refused")
	}
	_, _, nodePath := nativePaths(p.options.Home)
	key, err := p2p.LoadNodeKey(nodePath)
	if err != nil {
		return nil, errors.New("existing native node key unavailable")
	}
	if string(key.ID()) != nodeID {
		return nil, errors.New("loaded native node identity changed")
	}
	if expected.Operational {
		// Initial startup also goes through the pinned projection join. During
		// NewNode the ABCI wrapper refuses all pre-RPC FinalizeBlock replay.
		g.operational = &operationalAuthority{home: p.options.Home, genesis: gen, descriptor: descriptor, logger: logger}
		if retainedLiveDescriptor(descriptor.Schema) {
			g.operational.a7 = &a7Selection
		}
	}

	p.signer = g
	p.storage = newNativeStorageRegistry(syncContext{RunID: expected.RunID, CECConfigHash: expected.CECConfigHash, GenesisSHA256: expected.GenesisSHA256, NodeID: nodeID}, c)
	clients := terminalClientCreator{ClientCreator: proxy.DefaultClientCreator(c.ProxyApp, c.ABCI, c.DBDir()), guard: g}
	n, err := node.NewNode(c, g, key, clients, func() (*types.GenesisDoc, error) { return gen, nil }, p.storage.provide, node.DefaultMetricsProvider(c.Instrumentation), logger)
	if err != nil {
		return nil, err
	}
	if g.operational != nil {
		if err = g.installOperationalAuthority(n, p.options.Floor); err != nil {
			// No signing loop or transport is running. Preserve the original
			// histories and stop the already started ABCI proxy.
			if proxyApp := n.ProxyApp(); proxyApp != nil && proxyApp.IsRunning() {
				if proxyApp.Stop() == nil {
					// Match the existing native lifecycle adapter. AppConns
					// exposes Service.Quit rather than BaseService.Wait.
					<-proxyApp.Quit()
				}
			}
			return nil, err
		}
	}
	ready = true
	return n, nil
}

var _ node.Provider = (&guardedProvider{}).provide
