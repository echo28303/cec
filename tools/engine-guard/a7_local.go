package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	a7DescriptorSchema     = "cec-network-dpos-b10-retained-frontier-live-local-v1"
	a7Profile              = "8d26f3fd8679320a0e91d7235f2c262850f97962466099051e824f848fbad03d"
	a7AuthorizationSchema  = "cec-dpos-b10-a7-live-local-authorization-v1"
	a7GenesisPopSchema     = "cec-dpos-b10-a7-genesis-pop-v1"
	a8DescriptorSchema     = "cec-network-dpos-b10-retained-frontier-live-membership-v1"
	a8AuthorizationSchema  = "cec-dpos-b10-a8-live-membership-authorization-v1"
	a8Profile              = "7f16e0ef3d711c0673e38c0b6e3ac44dd1d2cb30ab11999b80aac0b14dafab10"
	a8GenesisPopSchema     = "cec-dpos-b10-a8-genesis-pop-v1"
	s01DescriptorSchema    = "cec-network-dpos-s01-synthetic-candidate-v1"
	s01AuthorizationSchema = "cec-dpos-s01-isolated-authorization-v1"
	s01Profile             = "78234d4a98243889157f164ec6a870e1adf4c071a0a485a3ad8f792fcd0ce412"
	s01GenesisPopSchema    = "cec-dpos-s01-genesis-pop-v1"
	s01Namespace           = "dpos-s01"
	s02DescriptorSchema    = "cec-network-dpos-s02-synthetic-candidate-v1"
	s02AuthorizationSchema = "cec-dpos-s02-isolated-authorization-v1"
	s02Profile             = "cc84e4fa9855750ce4595327b35b96ad388183a94cb120fccc14502d6eb01ef4"
	s02GenesisPopSchema    = "cec-dpos-s02-genesis-pop-v1"
	s02Namespace           = "dpos-s02"
	// The native height representation leaves room for bounded height offsets.
	nativeMaxHeight = math.MaxInt64 - 7
)

type a7Execution struct {
	NotBefore     int64  `json:"not_before_unix"`
	Expires       int64  `json:"expires_unix"`
	MaxHeight     int64  `json:"max_native_height"`
	MaxFreshWork  uint64 `json:"max_fresh_work"`
	MinFreeBytes  uint64 `json:"min_free_bytes"`
	MinFreeInodes uint64 `json:"min_free_inodes"`
}

type a7Authorization struct {
	Root      string
	Network   string
	Execution a7Execution
	Synthetic bool
	Member    *a8Member
}

type a8Member struct {
	Key         string
	Action      byte
	Financial   string
	Predecessor string
	Operator    string
	Pool        string
}

func (m a8Member) matchesRequest(network string, pop *genesisPopRequest) bool {
	if pop == nil || pop.Schema != continuityLivePopSchema {
		return false
	}
	raw, _ := hex.DecodeString(pop.ContinuityHex)
	return len(raw) >= 273 && raw[272] == m.Action &&
		hex.EncodeToString(raw[8:40]) == network && pop.Registration.Consensus == m.Key &&
		(m.Operator == "" || pop.Registration.Operator == m.Operator && pop.Registration.Pool == m.Pool) &&
		(m.Action != 8 || len(raw) == 337 && hex.EncodeToString(raw[273:305]) == m.Predecessor)
}

func (m a8Member) checkedPossession(view *operationalView, identity string) (a8ControlPossession, error) {
	refused := errors.New("A8 selected membership differs from authenticated control and financial history")
	if view == nil || view.a7History == nil || view.a7History.fold == nil {
		return a8ControlPossession{}, refused
	}
	fold := view.a7History.fold
	fact, found := fold.a8Possessions[m.Key]
	if !found || identity != fact.identity || m.Action != fact.action || m.Predecessor != fact.preceding ||
		(m.Action == 8 && fold.keys.continuity.pools[fact.pool].originKey != m.Predecessor) {
		return a8ControlPossession{}, refused
	}
	for i, entry := range fold.mapping {
		if entry.PoolHex == fact.pool && entry.KeyHex == m.Financial && i == 4 {
			return fact, nil
		}
	}
	return a8ControlPossession{}, refused
}

func retainedLiveDescriptor(schema string) bool {
	return schema == a7DescriptorSchema || membershipDescriptor(schema)
}

func membershipDescriptor(schema string) bool {
	return schema == a8DescriptorSchema || syntheticDescriptor(schema)
}

func syntheticDescriptor(schema string) bool {
	return schema == s01DescriptorSchema || schema == s02DescriptorSchema
}

func nativeRunNamespace(root, namespace string) bool {
	area := filepath.Dir(root)
	return filepath.Base(area) == namespace && filepath.Base(filepath.Dir(area)) == ".local"
}

func syntheticCustodyPaths(home, directory, namespace string) bool {
	slot := filepath.Dir(home)
	switch filepath.Base(slot) {
	case "v0", "v1", "v2", "v3", "v4", "v4-successor":
		return home == filepath.Join(slot, "engine") && directory == filepath.Join(slot, "guard") &&
			nativeRunNamespace(filepath.Dir(slot), namespace)
	default:
		return false
	}
}

func liveSelectionRefused(schema string) error {
	switch schema {
	case s02DescriptorSchema:
		return errors.New("S02 exact synthetic-local selection refused")
	case s01DescriptorSchema:
		return errors.New("S01 exact synthetic-local selection refused")
	case a8DescriptorSchema:
		return errors.New("A8 exact live-local selection refused")
	default:
		return errors.New("A7 exact live-local selection refused")
	}
}

type livePermitNode struct {
	CEC       string `json:"cec_public_key_hex"`
	Consensus string `json:"comet_public_key_hex"`
	Peer      string `json:"transport_peer_id"`
	NodeID    string `json:"engine_node_id"`
	API       string `json:"api_address"`
	ABCI      string `json:"abci_address"`
	RPC       string `json:"engine_rpc"`
	P2P       string `json:"engine_p2p_address"`
	Transport string `json:"transport_address"`
	Config    string `json:"engine_config_path"`
	ConfigSHA string `json:"engine_config_sha256_hex"`
}

// The launcher pins the reviewed selection independently of the on-disk
// permit. Native BIND retains that pin before entering the ordinary signer.
func readA7Authorization(opts launchOptions, id identity, d *dposP3DescriptorData, b binding) (*a7Authorization, error) {
	selection, err := readA7AuthorizationPinned(opts, id, d, b, a7RunningGuard)
	if err != nil {
		return nil, err
	}
	if err := selection.check(time.Now(), 1); err != nil {
		return nil, liveSelectionRefused(d.Schema)
	}
	return selection, nil
}

// The signing caller must bind the running image and consume the active lease.
// A stopped read can use these same immutable permit checks for its retained image.
func readA7AuthorizationPinned(opts launchOptions, id identity, d *dposP3DescriptorData, b binding, guardImage func(string, string) bool) (*a7Authorization, error) {
	refused := liveSelectionRefused(d.Schema)
	membership := membershipDescriptor(d.Schema)
	synthetic := syntheticDescriptor(d.Schema)
	digest, source := opts.A7AuthorizationSHA256, opts.A7SourceCommit
	namespaceName, schema, profile := "dpos-b10-p7-a7", a7AuthorizationSchema, a7Profile
	if membership {
		if digest != "" || source != "" {
			return nil, refused
		}
		digest, source = opts.A8AuthorizationSHA256, opts.A8SourceCommit
		namespaceName, schema, profile = "dpos-b10-p7-a8", a8AuthorizationSchema, a8Profile
		switch d.Schema {
		case s01DescriptorSchema:
			namespaceName, schema, profile = s01Namespace, s01AuthorizationSchema, s01Profile
		case s02DescriptorSchema:
			namespaceName, schema, profile = s02Namespace, s02AuthorizationSchema, s02Profile
		}
	} else if d.Schema != a7DescriptorSchema || opts.A8AuthorizationSHA256 != "" || opts.A8SourceCommit != "" {
		return nil, refused
	}
	if !nonzeroRotationID(digest) || !lowerHex(source, 20) ||
		opts.SuccessorHome != "" || opts.SuccessorGuardDirectory != "" {
		return nil, refused
	}
	slot := filepath.Dir(opts.Home)
	root := filepath.Dir(slot)
	switch filepath.Base(slot) {
	case "v0", "v1", "v2", "v3":
		if b.ValidatorIndex < 0 {
			return nil, refused
		}
	case "v4", "v4-successor":
		if !membership || b.ValidatorIndex != -1 {
			return nil, refused
		}
	default:
		return nil, refused
	}
	if !nativeRunNamespace(root, namespaceName) ||
		opts.Home != filepath.Join(slot, "engine") || opts.GuardDirectory != filepath.Join(slot, "guard") ||
		privateDir(root) != nil || privateDir(slot) != nil {
		return nil, refused
	}
	raw, err := readFile(filepath.Join(root, "authorization.json"), true, maxPrivateFile)
	if err != nil || sha(raw) != digest {
		return nil, refused
	}
	var permit struct {
		Schema          string          `json:"schema_version"`
		Root            string          `json:"run_root"`
		Source          string          `json:"source_commit"`
		Capability      string          `json:"capability"`
		RunID           string          `json:"run_id"`
		Network         string          `json:"network_id_hex"`
		Config          string          `json:"config_hash_hex"`
		Genesis         string          `json:"genesis_hash_hex"`
		NativeGenesis   string          `json:"engine_genesis_sha256_hex"`
		Proof           string          `json:"proof_profile_id_hex"`
		GenesisArtifact string          `json:"genesis_artifact_hex"`
		ResourcePolicy  string          `json:"resource_policy_id_hex"`
		Descriptor      string          `json:"descriptor_id_hex"`
		Profile         string          `json:"local_profile_hex"`
		OwnerRoot       string          `json:"owner_root"`
		OwnerKey        string          `json:"owner_key_hex"`
		Execution       json.RawMessage `json:"execution"`
		PNDRBinding     json.RawMessage `json:"pndr_binding,omitempty"`
		Artifacts       struct {
			Engine   string `json:"engine_sha256_hex"`
			Guard    string `json:"guard_sha256_hex"`
			Observer string `json:"observer_sha256_hex"`
			Node     string `json:"node_sha256_hex"`
		} `json:"native_artifacts"`
		Nodes []livePermitNode `json:"nodes"`
	}
	if strictJSON(raw, &permit) != nil || permit.Schema != schema || permit.Root != root ||
		permit.Source != source || permit.Capability != "inactive-live-local-only" ||
		permit.RunID != b.RunID || permit.Config != b.CECConfigHash || permit.Descriptor != d.digest ||
		permit.NativeGenesis != b.GenesisSHA256 || permit.Profile != profile ||
		permit.Proof != d.Profile || permit.GenesisArtifact != d.Genesis || !nonzeroRotationID(permit.Network) ||
		!nonzeroRotationID(permit.Genesis) || !nonzeroRotationID(permit.ResourcePolicy) ||
		permit.OwnerRoot != filepath.Join(root, "owner", "account") || !nonzeroRotationID(permit.OwnerKey) {
		return nil, refused
	}
	if !optionalS02ProtectedOwnerBinding(d.Schema, raw, permit.PNDRBinding, root, permit.OwnerKey) {
		return nil, refused
	}
	selection := &a7Authorization{Root: root, Network: permit.Network, Synthetic: synthetic}
	execution, err := liveExecution(permit.Execution, synthetic)
	if err != nil {
		return nil, refused
	}
	selection.Execution = execution
	if membership {
		if !checkA8PermitNodes(permit.Nodes, root) {
			return nil, refused
		}
		if synthetic && (d.syntheticMembership == nil || permit.Nodes[4].Consensus != d.syntheticMembership.Entrant ||
			permit.Nodes[5].Consensus != d.syntheticMembership.Successor || permit.Nodes[4].CEC != d.syntheticMembership.Financial) {
			return nil, refused
		}
	} else if len(permit.Nodes) != len(d.Roster) {
		return nil, refused
	}
	config := filepath.Join(opts.Home, "config", "config.toml")
	found := false
	for i, entry := range permit.Nodes {
		if i < len(d.Roster) {
			member := d.Roster[i]
			if entry.Consensus != member.Consensus || entry.CEC != member.CEC || entry.Peer != member.Peer {
				return nil, refused
			}
		}
		if entry.Config == config {
			if found || entry.ConfigSHA != b.NativeConfigSHA256 || entry.NodeID != id.NodeID || entry.Consensus != id.PublicKey {
				return nil, refused
			}
			found = true
			switch i {
			case 4:
				selection.Member = &a8Member{Key: entry.Consensus, Action: 1, Financial: entry.CEC}
			case 5:
				selection.Member = &a8Member{Key: entry.Consensus, Action: 8, Financial: entry.CEC, Predecessor: permit.Nodes[4].Consensus}
			}
		}
	}
	if !found || !nonzeroRotationID(permit.Artifacts.Engine) || !nonzeroRotationID(permit.Artifacts.Observer) ||
		!nonzeroRotationID(permit.Artifacts.Node) || !guardImage(root, permit.Artifacts.Guard) {
		return nil, refused
	}
	if synthetic && selection.Member != nil {
		selection.Member.Operator = d.syntheticMembership.Operator
		selection.Member.Pool = d.syntheticMembership.pool(permit.Network)
	}
	return selection, nil
}

// The Guard uses only the public routing pins in the already hash-pinned
// permit. The protected runtime independently checks actual worker files.
func optionalS02ProtectedOwnerBinding(schema string, permit, binding json.RawMessage, root, ownerKey string) bool {
	if len(binding) == 0 {
		return true
	}
	if schema != s02DescriptorSchema || !nonzeroRotationID(ownerKey) {
		return false
	}
	var permitFields map[string]json.RawMessage
	if json.Unmarshal(permit, &permitFields) != nil || !bytes.Equal(permitFields["pndr_binding"], binding) {
		return false
	}
	for name := range permitFields {
		if name != "pndr_binding" && strings.EqualFold(name, "pndr_binding") {
			return false
		}
	}
	const bindingSchema = "cec-dpos-s02-protected-owner-binding-v1"
	fields, ok := syncExactObject(binding, []string{"schema_version", "restored_owner_root", "capacity_id_hex", "owners", "workers"})
	if !ok {
		return false
	}
	var selectedSchema, restoredRoot, capacity string
	if json.Unmarshal(fields["schema_version"], &selectedSchema) != nil || selectedSchema != bindingSchema ||
		json.Unmarshal(fields["restored_owner_root"], &restoredRoot) != nil || restoredRoot != filepath.Join(root, "recovered", "account") ||
		json.Unmarshal(fields["capacity_id_hex"], &capacity) != nil || capacity != dposI5Profile {
		return false
	}
	var owners []json.RawMessage
	if json.Unmarshal(fields["owners"], &owners) != nil || len(owners) != 1 {
		return false
	}
	expectedOwner := map[string]string{
		"owner": "payer", "owner_key_hex": ownerKey,
		"owner_root": filepath.Join(root, "owner", "account"), "endpoint_root": filepath.Join(root, "p"),
	}
	var owner map[string]string
	if json.Unmarshal(owners[0], &owner) != nil || len(owner) != len(expectedOwner) {
		return false
	}
	for name, value := range expectedOwner {
		if owner[name] != value {
			return false
		}
	}
	abis := map[string]string{
		"provider":          "pndr-s17-provider-request-file-v1",
		"archive":           "pndr-s17-archive-request-file-v1",
		"envelope":          "pndr-nd1-open-stdio-v1",
		"seal":              "pndr-nd1-seal-stdio-v1",
		"contact":           "pndr-contact-history-stdio-v1",
		"verifier":          "pndr-native-archive-private-root-stdio-v1",
		"current_discovery": "pndr-current-discovery-request-file-v1",
	}
	var workers map[string]map[string]string
	if json.Unmarshal(fields["workers"], &workers) != nil || len(workers) != len(abis) {
		return false
	}
	for role, abi := range abis {
		worker := workers[role]
		path := worker["path"]
		if len(worker) != 3 || worker["abi"] != abi || !nonzeroRotationID(worker["sha256_hex"]) ||
			!filepath.IsAbs(path) || path == "/" || len(path) > 4096 || filepath.Clean(path) != path {
			return false
		}
	}
	return workers["seal"]["sha256_hex"] != workers["envelope"]["sha256_hex"]
}

func checkA8PermitNodes(nodes []livePermitNode, root string) bool {
	slots := []string{"v0", "v1", "v2", "v3", "v4", "v4-successor"}
	if len(nodes) != len(slots) || nodes[4].CEC != nodes[5].CEC {
		return false
	}
	consensus, financial, nodeIDs, peers := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	endpoints := map[netip.AddrPort]bool{}
	for i, entry := range nodes {
		if !nonzeroRotationID(entry.Consensus) || consensus[entry.Consensus] ||
			!nonzeroRotationID(entry.CEC) || (i != 5 && financial[entry.CEC]) ||
			!lowerHex(entry.NodeID, 20) || nodeIDs[entry.NodeID] || entry.Peer == "" || peers[entry.Peer] ||
			!nonzeroRotationID(entry.ConfigSHA) || entry.Config != filepath.Join(root, slots[i], "engine", "config", "config.toml") {
			return false
		}
		consensus[entry.Consensus], financial[entry.CEC], nodeIDs[entry.NodeID], peers[entry.Peer] = true, true, true, true

		parts := strings.Split(entry.Transport, "/")
		if len(parts) != 5 || parts[0] != "" || parts[3] != "tcp" {
			return false
		}
		ip, err := netip.ParseAddr(parts[2])
		if err != nil || !((parts[1] == "ip4" && ip.Is4()) || (parts[1] == "ip6" && ip.Is6() && !ip.Is4In6())) {
			return false
		}
		transport := net.JoinHostPort(parts[2], parts[4])
		for _, raw := range []string{entry.API, entry.ABCI, entry.RPC, entry.P2P, transport} {
			address, err := netip.ParseAddrPort(raw)
			if err != nil || address.Port() == 0 || address.Addr().Zone() != "" || !address.Addr().IsLoopback() {
				return false
			}
			address = netip.AddrPortFrom(address.Addr().Unmap(), address.Port())
			if endpoints[address] {
				return false
			}
			endpoints[address] = true
		}
	}
	for key := range financial {
		if consensus[key] {
			return false
		}
	}
	return true
}

func a7RunningGuard(root, expected string) bool {
	return a7GuardImage(root, expected, true)
}

func a7GuardImage(root, expected string, running bool) bool {
	if !nonzeroRotationID(expected) {
		return false
	}
	path := filepath.Join(root, "bin", "guard")
	f, err := os.OpenFile(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0500 || info.Size() <= 0 || info.Size() > 256*1024*1024 {
		return false
	}
	if running {
		self, err := os.Stat("/proc/self/exe")
		if err != nil || !os.SameFile(info, self) {
			return false
		}
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) {
		return false
	}
	digest := sha256.New()
	n, err := io.Copy(digest, io.LimitReader(f, info.Size()+1))
	named, namedErr := os.Lstat(path)
	return err == nil && namedErr == nil && os.SameFile(info, named) && info.Size() == named.Size() &&
		info.ModTime() == named.ModTime() && n == info.Size() && hex.EncodeToString(digest.Sum(nil)) == expected
}

func (e a7Execution) validAtHeight(height int64) bool {
	return e.NotBefore > 0 && e.Expires > e.NotBefore && height >= 1 && height <= e.MaxHeight &&
		e.MaxHeight <= nativeMaxHeight && e.MaxFreshWork > 0 && e.MinFreeBytes > 0 && e.MinFreeInodes > 0
}

func liveExecution(raw json.RawMessage, synthetic bool) (a7Execution, error) {
	var e a7Execution
	if synthetic {
		var reserves map[string]uint64
		if strictJSON(raw, &reserves) == nil && len(reserves) == 2 {
			e = a7Execution{
				MaxHeight: nativeMaxHeight, MinFreeBytes: reserves["min_free_bytes"], MinFreeInodes: reserves["min_free_inodes"],
			}
			if e.MinFreeBytes > 0 && e.MinFreeInodes > 0 {
				return e, nil
			}
		}
	} else if strictJSON(raw, &e) == nil && e.validAtHeight(1) {
		return e, nil
	}
	return a7Execution{}, errors.New("live execution policy refused")
}

func (a *a7Authorization) check(now time.Time, height int64) error {
	e := a.Execution
	if a.Synthetic {
		if height < 1 || height > nativeMaxHeight || e.MinFreeBytes == 0 || e.MinFreeInodes == 0 {
			return errors.New("synthetic candidate native signing height or resource policy")
		}
	} else if !e.validAtHeight(height) || now.Unix() < e.NotBefore || now.Unix() >= e.Expires {
		return errors.New("A7 process lease or native height limit")
	}
	var fs syscall.Statfs_t
	if syscall.Statfs(a.Root, &fs) != nil || fs.Bsize <= 0 || fs.Bavail < (e.MinFreeBytes-1)/uint64(fs.Bsize)+1 || fs.Ffree < e.MinFreeInodes {
		if a.Synthetic {
			return errors.New("synthetic candidate native free-space or inode reserve")
		}
		return errors.New("A7 native free-space or inode reserve")
	}
	return nil
}

type a7GenesisRegistration struct {
	pool, operator, pop string
}

// The pinned NAMI2 artifact contains the original registration and its exact
// consensus PoP. Compare those bytes instead of trusting a context supplied by
// the retained request. The normal Rust genesis loader verifies the complete
// artifact, monetary partition, signatures and initial ledger state.
func a7GenesisRegistrations(artifact []byte, d *dposP3DescriptorData) (map[string]a7GenesisRegistration, error) {
	refused := errors.New("A7 native genesis registration framing")
	if !bytes.HasPrefix(artifact, []byte("NAMI2")) {
		return nil, refused
	}
	raw := artifact[5:]
	for i := 0; i < 3; i++ {
		var ok bool
		_, raw, ok = a7WireBytes(raw)
		if !ok {
			return nil, refused
		}
	}
	if len(raw) < 64 || hex.EncodeToString(raw[:32]) != d.Profile {
		return nil, refused
	}
	plan, _, ok := a7WireBytes(raw[64:])
	if !ok || !bytes.HasPrefix(plan, []byte("NAMPD1")) {
		return nil, refused
	}
	_, raw, ok = a7WireBytes(plan[6:])
	if !ok || len(raw) < 4 || binary.LittleEndian.Uint32(raw[:4]) != uint32(len(d.Roster)) {
		return nil, refused
	}
	raw = raw[4:]
	keys := make(map[string]a7GenesisRegistration, len(d.Roster))
	for range d.Roster {
		reg, tail, ok := a7WireBytes(raw)
		if !ok || len(reg) < 190 || len(reg) > 190+256 || len(tail) < 128 {
			return nil, refused
		}
		key := hex.EncodeToString(reg[64:96])
		if _, exists := keys[key]; exists {
			return nil, refused
		}
		keys[key] = a7GenesisRegistration{
			pool: hex.EncodeToString(reg[:32]), operator: hex.EncodeToString(reg[32:64]),
			pop: hex.EncodeToString(tail[64:128]),
		}
		raw = tail[128:]
	}
	for _, member := range d.Roster {
		if _, exists := keys[member.Consensus]; !exists {
			return nil, refused
		}
	}
	return keys, nil
}

func (d *dposP3DescriptorData) matchA7GenesisRoster(roster []operationalMember) bool {
	for _, member := range roster {
		original, present := d.a7Genesis[member.ConsensusHex]
		if !present || original.pool != member.PoolHex || original.operator != member.OperatorHex {
			return false
		}
	}
	return true
}

func (a *operationalAuthority) maxHeight() int64 {
	if a.a7 != nil {
		return a.a7.Execution.MaxHeight
	}
	return operationalMaxHeight
}
