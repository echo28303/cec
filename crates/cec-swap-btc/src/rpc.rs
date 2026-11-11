//! Local fully-validating Core process adapter. Secret RPC parameters go over stdin.
use crate::{Error, Result};
use serde_json::Value;
use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};
// Process-local transport measurements. Only numeric counts leave this
// boundary; method names, arguments and response contents are never retained.
use std::sync::atomic::{AtomicU64, Ordering};
static RPC_CALLS: AtomicU64 = AtomicU64::new(0);
static RPC_STDIN: AtomicU64 = AtomicU64::new(0);
static RPC_STDOUT: AtomicU64 = AtomicU64::new(0);
#[derive(Clone, Copy, serde::Serialize)]
pub struct MetricsSnapshot {
    pub calls: u64,
    /// Bytes actually written to bitcoin-cli stdin, excluding argv/framing HTTP.
    pub stdin_bytes: u64,
    /// Bytes captured from bitcoin-cli stdout, including unsuccessful exits.
    pub stdout_bytes: u64,
}
impl MetricsSnapshot {
    pub fn delta_since(self, before: Self) -> Self {
        Self {
            calls: self.calls.saturating_sub(before.calls),
            stdin_bytes: self.stdin_bytes.saturating_sub(before.stdin_bytes),
            stdout_bytes: self.stdout_bytes.saturating_sub(before.stdout_bytes),
        }
    }
}
pub fn metrics_snapshot() -> MetricsSnapshot {
    MetricsSnapshot {
        calls: RPC_CALLS.load(Ordering::Relaxed),
        stdin_bytes: RPC_STDIN.load(Ordering::Relaxed),
        stdout_bytes: RPC_STDOUT.load(Ordering::Relaxed),
    }
}
struct RpcInput(std::process::ChildStdin);
impl Write for RpcInput {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let count = self.0.write(bytes)?;
        RPC_STDIN.fetch_add(count as u64, Ordering::Relaxed);
        Ok(count)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreRpc {
    pub bitcoin_cli: PathBuf,
    pub datadir: PathBuf,
    pub port: u16,
}
impl CoreRpc {
    /// Read-only public transport. Financial and secret-bearing writes are engine guarded.
    pub fn call(&self, method: &str, args: &[String], wallet: Option<&str>) -> Result<Value> {
        if !matches!(
            method,
            "getblockchaininfo"
                | "getblockhash"
                | "getindexinfo"
                | "getnetworkinfo"
                | "getrpcinfo"
                | "getwalletinfo"
                | "listdescriptors"
                | "getblockcount"
                | "getbestblockhash"
                | "getblockheader"
                | "getblock"
                | "getrawtransaction"
                | "gettxout"
                | "getrawmempool"
                | "getmempoolentry"
                | "gettxspendingprevout"
                | "getmempoolinfo"
        ) {
            return Err(Error::Intent);
        }
        self.call_guarded(method, args, wallet, || Ok(()))
    }
    pub(crate) fn call_guarded(
        &self,
        method: &str,
        args: &[String],
        wallet: Option<&str>,
        mut guard: impl FnMut() -> Result<()>,
    ) -> Result<Value> {
        if !method.bytes().all(|b| b.is_ascii_alphanumeric())
            || args.iter().any(|a| a.contains('\n') || a.contains('\r'))
        {
            return Err(Error::Encoding);
        };
        let mut command = Command::new(&self.bitcoin_cli);
        command
            .args([
                "-regtest",
                "-rpcconnect=127.0.0.1",
                "-stdin",
                "-rpcclienttimeout=20",
            ])
            .arg(format!("-datadir={}", self.datadir.display()))
            .arg(format!("-rpcport={}", self.port));
        if let Some(wallet) = wallet {
            command.arg(format!("-rpcwallet={wallet}"));
        }
        let mut child = command
            .arg(method)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| Error::Funding)?;
        RPC_CALLS.fetch_add(1, Ordering::Relaxed);
        let mut write = || -> std::io::Result<()> {
            let mut input = RpcInput(
                child
                    .stdin
                    .take()
                    .ok_or_else(|| std::io::Error::other("stdin"))?,
            );
            for arg in args {
                guard().map_err(|_| std::io::Error::other("current guard"))?;
                writeln!(input, "{arg}")?;
            }
            Ok(())
        };
        if write().is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::Funding);
        };
        let output = child.wait_with_output().map_err(|_| Error::Funding)?;
        RPC_STDOUT.fetch_add(output.stdout.len() as u64, Ordering::Relaxed);
        if !output.status.success() {
            return Err(Error::Funding);
        };
        // Core CLI renders RPC null as an empty line, including spent gettxout.
        if output.stdout.iter().all(u8::is_ascii_whitespace) {
            return Ok(Value::Null);
        };
        // bitcoin-cli emits bare string results and JSON structured results.
        serde_json::from_slice(&output.stdout)
            .or_else(|_| {
                std::str::from_utf8(&output.stdout)
                    .map(|s| Value::String(s.trim().to_owned()))
                    .map_err(|_| serde_json::Error::io(std::io::Error::other("encoding")))
            })
            .map_err(|_| Error::Encoding)
    }
    pub fn verify_network(&self) -> Result<()> {
        let info = self.call("getblockchaininfo", &[], None)?;
        let genesis = self.call("getblockhash", &["0".into()], None)?;
        let indexes = self.call("getindexinfo", &[], None)?;
        if indexes["txindex"]["synced"] != true {
            return Err(Error::Funding);
        };
        if info["chain"] != "regtest"
            || genesis != "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
            || info["initialblockdownload"].as_bool() != Some(false)
        {
            return Err(Error::Funding);
        };
        Ok(())
    }
}
