package main

// This exact owned fixture uses the maintained Comet config and NodeKey
// producers. It starts no daemon and exports public selection metadata only.
import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	cmtcfg "github.com/cometbft/cometbft/config"
	"github.com/cometbft/cometbft/p2p"
)

const w16w20s03Root = "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s03/fixture-work/run-01"

func TestW16W20S03NativeConfigs(t *testing.T) {
	root := os.Getenv("CEC_W16_W20_S03_CONFIG_ROOT")
	if root == "" {
		t.Skip("explicit owned S03 root required")
	}
	if root != w16w20s03Root {
		t.Fatal("S03_CONFIG_EXACT_ROOT")
	}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		t.Fatal("S03_CONFIG_ROOT")
	}
	type public struct {
		NodeID     string `json:"node_id"`
		ConfigPath string `json:"config_path"`
		ConfigSHA  string `json:"config_sha256"`
	}
	rows := make([]public, 4)
	for index := range rows {
		home := filepath.Join(root, "native-configs", string(rune('0'+index)))
		if err := os.MkdirAll(filepath.Join(home, "config"), 0700); err != nil {
			t.Fatal(err)
		}
		cfg := cmtcfg.DefaultConfig().SetRoot(home)
		cfg.Moniker = "cec-s03-signed-component"
		cfg.ProxyApp = "tcp://127.0.0.1:" + w16w20s03Port(index, 1)
		cfg.RPC.ListenAddress = "tcp://127.0.0.1:" + w16w20s03Port(index, 2)
		cfg.RPC.GRPCListenAddress = ""
		cfg.RPC.PprofListenAddress = ""
		cfg.RPC.Unsafe = false
		cfg.RPC.CORSAllowedOrigins = []string{}
		cfg.P2P.ListenAddress = "tcp://127.0.0.1:" + w16w20s03Port(index, 3)
		cfg.P2P.ExternalAddress = ""
		cfg.P2P.Seeds = ""
		cfg.P2P.PersistentPeers = ""
		cfg.P2P.PexReactor = false
		cfg.P2P.AddrBookStrict = false
		cfg.P2P.AllowDuplicateIP = true
		cfg.Consensus.CreateEmptyBlocks = true
		cfg.Consensus.CreateEmptyBlocksInterval = 12 * time.Second
		cfg.Consensus.TimeoutCommit = 12 * time.Second
		cfg.Instrumentation.Prometheus = false
		if err := cfg.ValidateBasic(); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(home, "config", "config.toml")
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("S03_CONFIG_EXISTS")
		}
		cmtcfg.WriteConfigFile(path, cfg)
		if err := os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
		key, err := p2p.LoadOrGenNodeKey(filepath.Join(home, "config", "node_key.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(home, "config", "node_key.json"), 0600); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(raw)
		rows[index] = public{string(key.ID()), path, hex.EncodeToString(digest[:])}
	}
	raw, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(root, "native-configs.json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err = f.Sync(); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
}
func w16w20s03Port(index, offset int) string {
	// Match the independently selected manifest's loopback component endpoints.
	return fmt.Sprintf("%d", 39400+index*5+offset)
}
