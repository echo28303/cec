//! Local fully-validating Core process adapter. Secret RPC parameters go over stdin.
use crate::{Error, Result};
use serde_json::Value;
use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};
#[derive(Clone)]
pub struct CoreRpc {
    pub bitcoin_cli: PathBuf,
    pub datadir: PathBuf,
    pub port: u16,
}
impl CoreRpc {
    pub fn call(&self, method: &str, args: &[String], wallet: Option<&str>) -> Result<Value> {
        self.call_inner(method, args, wallet, None, None)
    }
    pub fn call_secret(
        &self,
        method: &str,
        args: &[String],
        wallet: Option<&str>,
        permit: &cec_swap_core::adapter::ExposurePermit<'_>,
    ) -> Result<Value> {
        self.call_inner(method, args, wallet, Some(permit), None)
    }
    pub fn call_funding(
        &self,
        method: &str,
        args: &[String],
        wallet: Option<&str>,
        permit: &cec_swap_core::adapter::FundingPermit,
    ) -> Result<Value> {
        self.call_inner(method, args, wallet, None, Some(permit))
    }
    fn call_inner(
        &self,
        method: &str,
        args: &[String],
        wallet: Option<&str>,
        permit: Option<&cec_swap_core::adapter::ExposurePermit<'_>>,
        funding: Option<&cec_swap_core::adapter::FundingPermit>,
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
        let mut write = || -> std::io::Result<()> {
            let mut input = child
                .stdin
                .take()
                .ok_or_else(|| std::io::Error::other("stdin"))?;
            for arg in args {
                if funding.is_some_and(|p| p.check_funding_time().is_err()) {
                    return Err(std::io::Error::other("funding cutoff"));
                };
                if permit.is_some_and(|p| p.check_disclosure_time().is_err()) {
                    return Err(std::io::Error::other("disclosure cutoff"));
                };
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
