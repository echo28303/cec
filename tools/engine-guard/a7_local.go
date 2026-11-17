package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const (
	a7DescriptorSchema    = "cec-network-dpos-b10-retained-frontier-live-local-v1"
	a7Profile             = "8d26f3fd8679320a0e91d7235f2c262850f97962466099051e824f848fbad03d"
	a7AuthorizationSchema = "cec-dpos-b10-a7-live-local-authorization-v1"
	a7GenesisPopSchema    = "cec-dpos-b10-a7-genesis-pop-v1"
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
}

// The launcher pins the reviewed selection independently of the on-disk
// permit. Native BIND retains that pin before entering the ordinary signer.
func readA7Authorization(opts launchOptions, id identity, d *dposP3DescriptorData, b binding) (*a7Authorization, error) {
	selection, err := readA7AuthorizationPinned(opts, id, d, b, a7RunningGuard)
	if err != nil {
		return nil, err
	}
	if err := selection.check(time.Now(), 1); err != nil {
		return nil, errors.New("A7 exact live-local selection refused")
	}
	return selection, nil
}

// The signing caller must bind the running image and consume the active lease.
// A stopped read can use these same immutable permit checks for its retained image.
func readA7AuthorizationPinned(opts launchOptions, id identity, d *dposP3DescriptorData, b binding, guardImage func(string, string) bool) (*a7Authorization, error) {
	refused := errors.New("A7 exact live-local selection refused")
	if !nonzeroRotationID(opts.A7AuthorizationSHA256) || !lowerHex(opts.A7SourceCommit, 20) ||
		opts.SuccessorHome != "" || opts.SuccessorGuardDirectory != "" {
		return nil, refused
	}
	slot := filepath.Dir(opts.Home)
	root := filepath.Dir(slot)
	namespace := filepath.Dir(root)
	switch filepath.Base(slot) {
	case "v0", "v1", "v2", "v3":
	default:
		return nil, refused
	}
	if filepath.Base(namespace) != "dpos-b10-p7-a7" || filepath.Base(filepath.Dir(namespace)) != ".local" ||
		opts.Home != filepath.Join(slot, "engine") || opts.GuardDirectory != filepath.Join(slot, "guard") ||
		privateDir(root) != nil || privateDir(slot) != nil {
		return nil, refused
	}
	raw, err := readFile(filepath.Join(root, "authorization.json"), true, maxPrivateFile)
	if err != nil || sha(raw) != opts.A7AuthorizationSHA256 {
		return nil, refused
	}
	var permit struct {
		Schema          string      `json:"schema_version"`
		Root            string      `json:"run_root"`
		Source          string      `json:"source_commit"`
		Capability      string      `json:"capability"`
		RunID           string      `json:"run_id"`
		Network         string      `json:"network_id_hex"`
		Config          string      `json:"config_hash_hex"`
		Genesis         string      `json:"genesis_hash_hex"`
		NativeGenesis   string      `json:"engine_genesis_sha256_hex"`
		Proof           string      `json:"proof_profile_id_hex"`
		GenesisArtifact string      `json:"genesis_artifact_hex"`
		ResourcePolicy  string      `json:"resource_policy_id_hex"`
		Descriptor      string      `json:"descriptor_id_hex"`
		Profile         string      `json:"local_profile_hex"`
		OwnerRoot       string      `json:"owner_root"`
		OwnerKey        string      `json:"owner_key_hex"`
		Execution       a7Execution `json:"execution"`
		Artifacts       struct {
			Engine   string `json:"engine_sha256_hex"`
			Guard    string `json:"guard_sha256_hex"`
			Observer string `json:"observer_sha256_hex"`
			Node     string `json:"node_sha256_hex"`
		} `json:"native_artifacts"`
		Nodes []struct {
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
		} `json:"nodes"`
	}
	if strictJSON(raw, &permit) != nil || permit.Schema != a7AuthorizationSchema || permit.Root != root ||
		permit.Source != opts.A7SourceCommit || permit.Capability != "inactive-live-local-only" ||
		permit.RunID != b.RunID || permit.Config != b.CECConfigHash || permit.Descriptor != d.digest ||
		permit.NativeGenesis != b.GenesisSHA256 || permit.Profile != a7Profile ||
		permit.Proof != d.Profile || permit.GenesisArtifact != d.Genesis || !nonzeroRotationID(permit.Network) ||
		!nonzeroRotationID(permit.Genesis) || !nonzeroRotationID(permit.ResourcePolicy) ||
		permit.OwnerRoot != filepath.Join(root, "owner", "account") || !nonzeroRotationID(permit.OwnerKey) ||
		len(permit.Nodes) != len(d.Roster) || b.ValidatorIndex < 0 {
		return nil, refused
	}
	config := filepath.Join(opts.Home, "config", "config.toml")
	found := false
	for i, entry := range permit.Nodes {
		member := d.Roster[i]
		if entry.Consensus != member.Consensus || entry.CEC != member.CEC || entry.Peer != member.Peer {
			return nil, refused
		}
		if entry.Config == config {
			if found || entry.ConfigSHA != b.NativeConfigSHA256 || entry.NodeID != id.NodeID || entry.Consensus != id.PublicKey {
				return nil, refused
			}
			found = true
		}
	}
	if !found || !nonzeroRotationID(permit.Artifacts.Engine) || !nonzeroRotationID(permit.Artifacts.Observer) ||
		!nonzeroRotationID(permit.Artifacts.Node) || !guardImage(root, permit.Artifacts.Guard) ||
		!permit.Execution.validAtHeight(1) {
		return nil, refused
	}
	return &a7Authorization{Root: root, Network: permit.Network, Execution: permit.Execution}, nil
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
		e.MaxHeight <= (1<<63)-8 && e.MaxFreshWork > 0 && e.MinFreeBytes > 0 && e.MinFreeInodes > 0
}

func (a *a7Authorization) check(now time.Time, height int64) error {
	e := a.Execution
	if !e.validAtHeight(height) || now.Unix() < e.NotBefore || now.Unix() >= e.Expires {
		return errors.New("A7 process lease or native height limit")
	}
	var fs syscall.Statfs_t
	if syscall.Statfs(a.Root, &fs) != nil || fs.Bsize <= 0 || fs.Bavail < (e.MinFreeBytes-1)/uint64(fs.Bsize)+1 || fs.Ffree < e.MinFreeInodes {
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
