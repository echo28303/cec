#!/usr/bin/env python3
"""Owned S07 Core regtest fixture; trade signing remains in the wallet owner."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import time
from decimal import Decimal

C = Path(__file__).resolve().parents[1]
ROOT = C/'.local/CEC-SWAPS/S07/r1'
TOOLS = C/'.local/CEC-SWAPS/S07/tools/bitcoin-28.1/bin'
GENESIS = '0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206'
DAEMON_SHA = 'c2e73c31a0b371bd0721bc8bb6d199736fa1f3d2bb45edb7c8056eab3cec168a'
CLI_SHA = 'cbf9e57b8aa71f337bd790e8a6a3eac8739da00e476e0c0b646961599ee3b936'
PORT = 19447
WALLET = 's07-fixture'
PREFLIGHT_SCHEMA = 'cec-swaps-s07-core-preflight-v1'

def need(ok, code):
    if not ok: raise RuntimeError(code)

def encoded(value): return json.dumps(value,sort_keys=True,separators=(',',':')).encode()
def sha(path): return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def save_new(path,value):
    path = Path(path)
    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with path.open('xb') as stream:
        stream.write(value if isinstance(value,bytes) else encoded(value))
        stream.flush(); os.fsync(stream.fileno())
    path.chmod(0o600)
def read(path): return json.loads(Path(path).read_text())
def descriptor_digest(wallet,value):
    rows = sorted((d['desc'],d['active'],d['internal']) for d in value['descriptors'])
    return hashlib.sha256(encoded([wallet,rows])).hexdigest()
def sats(value):
    need(not isinstance(value,float),'BTC_NO_FLOAT_MONEY')
    exact = Decimal(str(value))*100000000
    need(exact == exact.to_integral_value() and 0 <= exact <= 21000000*100000000,'BTC_EXACT_SATOSHIS')
    return int(exact)

class LocalCore:
    def allowed_root(self, root):
        return root == ROOT
    def __init__(self,root=ROOT):
        need(self.allowed_root(root) and not root.is_symlink(),'BTC_EXACT_ROOT')
        self.root, self.directory = root, root/'core'
        self.datadir, self.wallet = self.directory/'data', WALLET
        self.cli, self.daemon = TOOLS/'bitcoin-cli', TOOLS/'bitcoind'
        self.process = None
    def remaining(self,deadline_ns,maximum=30):
        if deadline_ns is None:return maximum
        left=(deadline_ns-time.monotonic_ns())/10**9
        need(left>0,'BTC_ORIGINAL_PARENT_EXPIRED')
        return min(maximum,left)
    def rpc(self,method,args=(),wallet=None,deadline_ns=None):
        # No RPC payload, private key or raw secret-bearing transaction enters
        # argv or diagnostics. This fixture never broadcasts a trade transaction.
        need(method.isalnum() and all('\n' not in str(a) and '\r' not in str(a) for a in args),'BTC_RPC_SHAPE')
        command = [str(self.cli),'-regtest','-rpcconnect=127.0.0.1','-stdin','-rpcclienttimeout=20',
            f'-datadir={self.datadir}',f'-rpcport={PORT}']
        if wallet: command.append('-rpcwallet='+wallet)
        result = subprocess.run(command+[method],input=(''.join(str(a)+'\n' for a in args)).encode(),
            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=self.remaining(deadline_ns))
        self.remaining(deadline_ns)
        need(result.returncode == 0,'BTC_RPC_'+method.upper())
        output = result.stdout.strip()
        if not output: return None
        try: return json.loads(output,parse_float=Decimal)
        except json.JSONDecodeError: return output.decode()
    def launch_daemon(self, argv, **options):
        return subprocess.Popen(argv, **options)
    def __enter__(self):
        need(sha(self.cli) == CLI_SHA and sha(self.daemon) == DAEMON_SHA,'BTC_EXACT_CORE_EXECUTABLES')
        self.datadir.mkdir(mode=0o700,parents=True,exist_ok=True)
        configuration = self.datadir/'bitcoin.conf'
        if not configuration.exists(): save_new(configuration,b'dustrelayfee=0.00003000\n')
        need(configuration.read_bytes() == b'dustrelayfee=0.00003000\n','BTC_EXACT_CORE_CONFIGURATION')
        log = (self.directory/'daemon.log').open('ab')
        self.process = self.launch_daemon([str(self.daemon),'-regtest','-server=1','-listen=0','-discover=0',
            '-dnsseed=0','-connect=0','-txindex=1','-fallbackfee=0.00002000','-rpcbind=127.0.0.1',
            '-rpcallowip=127.0.0.1',f'-rpcport={PORT}',f'-datadir={self.datadir}'],
            stdin=subprocess.DEVNULL,stdout=log,stderr=log,start_new_session=True)
        log.close()
        try:
            until = time.monotonic()+60
            while True:
                need(self.process.poll() is None,'BTC_CORE_START_TERMINAL')
                try:
                    need(self.rpc('getblockhash',['0']) == GENESIS,'BTC_REGTEST_GENESIS')
                    break
                except (RuntimeError,subprocess.TimeoutExpired):
                    need(time.monotonic() < until,'BTC_CORE_START_TIMEOUT'); time.sleep(.2)
            if (self.directory/'setup.json').exists():
                if self.wallet not in self.rpc('listwallets'): self.rpc('loadwallet',[self.wallet])
                self.validate()
            return self
        except BaseException:
            self.__exit__(None,None,None); raise
    def __exit__(self,*unused):
        if self.process is None: return
        try:
            if self.process.poll() is None:
                try: self.rpc('stop')
                except (RuntimeError,subprocess.TimeoutExpired): pass
                try: self.process.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    os.killpg(self.process.pid,signal.SIGTERM); self.process.wait(timeout=30)
        finally:
            need(self.process.poll() is not None,'BTC_OWNED_CORE_STOP')
    def mine(self,count=2,deadline_ns=None):
        need(type(count) is int and 0 < count <= 200,'BTC_FINITE_MINING')
        setup = read(self.directory/'setup.json')
        return self.rpc('generatetoaddress',[str(count),setup['mining_address']],deadline_ns=deadline_ns)
    def refresh(self,deadline_ns=None):
        # No mocktime: new blocks use actual wall time and mature the canonical
        # view. Stop mining while the owner's coherent-tip query is in progress.
        self.mine(6,deadline_ns=deadline_ns)
        until = time.monotonic()+15
        while True:
            header = self.rpc('getblockheader',[self.rpc('getbestblockhash',deadline_ns=deadline_ns),'true'],deadline_ns=deadline_ns)
            if header['time'] <= int(time.time())+1: return
            need(time.monotonic() < until,'BTC_WALL_CLOCK_HEAD_FRESHNESS')
            time.sleep(self.remaining(deadline_ns,.2))
    def validate(self,deadline_ns=None):
        setup = read(self.directory/'setup.json')
        need(setup['schema'] == PREFLIGHT_SCHEMA
             and setup['genesis'] == self.rpc('getblockhash',['0'],deadline_ns=deadline_ns) == GENESIS
             and self.rpc('getnetworkinfo',deadline_ns=deadline_ns)['version'] == setup['policy']['core_version']
             and self.rpc('getblockhash',[str(setup['policy']['anchor']['height'])],deadline_ns=deadline_ns) == setup['policy']['anchor']['hash']
             and descriptor_digest(self.wallet,self.rpc('listdescriptors',[],self.wallet,deadline_ns=deadline_ns))
                == bytes(setup['policy']['wallet_descriptor_sha256']).hex(),'BTC_ORIGINAL_CORE_BINDING')
        return setup
    def preflight_scope(self):
        return not (self.root/'runtime.json').exists()
    def selected_actor_keys(self):
        return None
    def preflight(self):
        need(not (self.directory/'setup.json').exists() and self.preflight_scope()
             and self.rpc('getblockcount') == 0,'BTC_FRESH_PREFLIGHT_ONCE')
        selected_keys = self.selected_actor_keys()
        self.rpc('createwallet',[self.wallet])
        mine = self.rpc('getnewaddress',['mining','bech32'],self.wallet)
        self.rpc('generatetoaddress',['101',mine])
        actors = {}
        # Independent actor keys are created before an offer exists. The owner
        # later authenticates its own pinned key and policy before approval.
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import serialization
        for name in ('carol','bob'):
            if selected_keys is None:
                key = ec.generate_private_key(ec.SECP256K1())
                raw = key.private_numbers().private_value.to_bytes(32,'big')
                public = key.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.CompressedPoint).hex()
                path = self.directory/'actors'/name/'key'
                save_new(path,raw)
            else:
                public = selected_keys[name]
            descriptor = self.rpc('getdescriptorinfo',[f'wpkh({public})'])['descriptor']
            address = self.rpc('deriveaddresses',[descriptor])[0]
            script = self.rpc('validateaddress',[address])['scriptPubKey']
            actors[name] = dict(pubkey=public,address=address,script=script)
            if selected_keys is None:
                actors[name]['signer_key'] = dict(path=str(path),sha256_hex=sha(path))
        bob,carol = actors['bob']['address'],actors['carol']['address']
        # Exact decimal literals remain decimal RPC bytes, without binary float.
        # Two Bob outputs share a script but have distinct tracked outpoints.
        setup_transactions = []
        for name,address,amount in [('bob_funding',bob,'0.01010000'),('bob_refund_fee',bob,'0.00100000'),('carol_claim_fee',carol,'0.00100000')]:
            txid = self.rpc('sendtoaddress',[address,amount],self.wallet)
            raw = self.rpc('getrawtransaction',[txid])
            decoded = self.rpc('decoderawtransaction',[raw])
            matches = [v for v in decoded['vout'] if sats(v['value']) == sats(amount) and v['scriptPubKey']['hex'] == actors['bob' if name.startswith('bob') else 'carol']['script']]
            need(len(matches) == 1,'BTC_UNIQUE_SETUP_COIN')
            vout = matches[0]['n']
            setup_transactions.append(dict(kind=name,transaction=txid,vout=vout,satoshis=sats(amount),parent_hex=raw))
        self.rpc('generatetoaddress',['2',mine])
        info = self.rpc('getnetworkinfo')
        mem = self.rpc('getmempoolinfo')
        need(info['version'] == 280100 and self.rpc('getblockcount') == 103
             and self.rpc('getrawmempool') == [],'BTC_CORE_POLICY_PREFLIGHT')
        for row in setup_transactions:
            coin = self.rpc('gettxout',[row['transaction'],str(row['vout']),'true'])
            need(coin is not None and coin['confirmations'] >= 2 and sats(coin['value']) == row['satoshis'],'BTC_CONFIRMED_SETUP_COIN')
        selected = dict(bitcoind=str(self.daemon),bitcoind_sha256=list(bytes.fromhex(DAEMON_SHA)),bitcoin_cli=str(self.cli),bitcoin_cli_sha256=list(bytes.fromhex(CLI_SHA)),core_version=info['version'],
            datadir=str(self.datadir),port=PORT,wallet=self.wallet,
            wallet_descriptor_sha256=list(bytes.fromhex(descriptor_digest(self.wallet,self.rpc('listdescriptors',[],self.wallet)))),
            anchor=dict(height=1,hash=self.rpc('getblockhash',['1'])),confirmations=2,maximum_tip_age=300,
            maximum_scan_blocks=8192,minimum_sat_vbyte=2,dust_relay_sat_kvb=3000,
            incremental_relay_sat_kvb=sats(info['incrementalfee']))
        need(sats(mem['minrelaytxfee']) <= 2000 and sats(info['incrementalfee']) <= 2000,'BTC_SUPPORTED_RELAY_POLICY')
        coin_ids = {r['kind']:r['transaction']+':'+str(r['vout']) for r in setup_transactions}
        selected.update(claim_fee_reserve=coin_ids['carol_claim_fee'],refund_fee_reserve=coin_ids['bob_refund_fee'])
        value = dict(schema=PREFLIGHT_SCHEMA,genesis=GENESIS,
            daemon=dict(path=str(self.daemon),sha256=DAEMON_SHA),policy=selected,mining_address=mine,
            actors=actors,coins={r['kind']:dict(parent=r['parent_hex'],vout=r['vout']) for r in setup_transactions},
            setup_transactions=setup_transactions,trade_transactions=0,mocktime_used=False,
            fee_satoshis=dict(Fund=1000,Claim=1000,Refund=1000),branch_fee_coin_satoshis=100000)
        save_new(self.directory/'setup.json',value)
        self.validate()
        return value

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('preflight','validate'))
    args = parser.parse_args()
    os.umask(0o077)
    with LocalCore() as core:
        value = core.preflight() if args.action == 'preflight' else core.validate()
    print(json.dumps(dict(status='PASS',root=str(ROOT),core_version=value['policy']['core_version'],scope='Core fixture only; no trade or native transaction')))

if __name__ == '__main__': main()
