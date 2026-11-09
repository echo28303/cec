#!/usr/bin/env python3
"""Disposable loopback EVM fixture. Private requests arrive through stdin only.

LocalChain owns its Anvil child and preserves the original public genesis plus
private state/history across restarts. It is setup plumbing, never NAM authority.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / 'contracts/base-usdc-swap'
PIN = '9979a41b5daa5da1572d973d7ac5a3dd2afc0221'


class LocalError(Exception):
    pass


def private_json(path, value):
    path = Path(path)
    if path.is_symlink():
        raise LocalError('PRIVATE_SYMLINK')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as out:
        os.fchmod(out.fileno(), 0o600)
        json.dump(value, out, sort_keys=True, indent=2)
        out.write('\n')
        out.flush()
        os.fsync(out.fileno())


class Rpc:
    def __init__(self, url):
        parsed = urllib.parse.urlparse(url)
        if (parsed.scheme != 'http' or parsed.hostname not in ('127.0.0.1', 'localhost', '::1')
                or parsed.username or parsed.password or parsed.path not in ('', '/')
                or parsed.query or parsed.fragment):
            raise LocalError('LOOPBACK_ONLY')
        self.url = url
        if self.call('eth_chainId') != '0x7a69':
            raise LocalError('LOCAL_CHAIN_ID_REQUIRED')

    def call(self, method, params=None):
        request = urllib.request.Request(self.url, json.dumps({
            'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params or []
        }).encode(), {'Content-Type': 'application/json'})
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                value = json.load(response)
        except (OSError, ValueError, urllib.error.URLError):
            raise LocalError('LOCAL_RPC_UNAVAILABLE') from None
        # Never propagate RPC errors: they may echo secret-bearing calldata.
        if 'error' in value or 'result' not in value:
            raise LocalError('LOCAL_RPC_REJECTED')
        return value['result']


def word(number):
    if type(number) is not int or not 0 <= number < 2**256:
        raise LocalError('INVALID_UINT256')
    return f'{number:064x}'


def fixed(value, size):
    if not isinstance(value, str):
        raise LocalError('INVALID_HEX')
    raw = value.removeprefix('0x')
    if len(raw) != size * 2 or any(c not in '0123456789abcdefABCDEF' for c in raw):
        raise LocalError('INVALID_HEX')
    return raw.lower()


def address(value):
    return fixed(value, 20).rjust(64, '0')


def keccak(value):
    # Only public bytecode/signatures/public keys reach this subprocess.
    result = subprocess.run(['cast', 'keccak', '0x' + value.hex()],
                            capture_output=True, text=True, check=True)
    return result.stdout.strip()


def data(signature, words):
    return keccak(signature.encode())[:10] + ''.join(fixed(w, 32) for w in words)


def latest(rpc):
    return rpc.call('eth_getBlockByNumber', ['latest', False])


def patched_runtime(artifact, immutable):
    """Patch by compiler AST declaration, never guess immutable group ordering."""
    deployed = artifact['deployedBytecode']
    groups = deployed.get('immutableReferences', {})
    if deployed.get('linkReferences'):
        raise LocalError('UNEXPECTED_RUNTIME_TEMPLATE')
    if isinstance(immutable, str):
        if len(groups) != 1:
            raise LocalError('EXPLICIT_IMMUTABLE_MAP_REQUIRED')
        values = {next(iter(groups)): immutable}
    else:
        declarations = {}
        def walk(node):
            if isinstance(node, dict):
                if node.get('nodeType') == 'VariableDeclaration' and node.get('mutability') == 'immutable':
                    declarations[node['name']] = str(node['id'])
                for value in node.values():
                    walk(value)
            elif isinstance(node, list):
                for value in node:
                    walk(value)
        walk(artifact['ast'])
        if set(immutable) != set(declarations):
            raise LocalError('EXACT_IMMUTABLE_DECLARATIONS_REQUIRED')
        values = {declarations[name]: value for name, value in immutable.items()}
    if set(groups) != set(values):
        raise LocalError('EXACT_IMMUTABLE_REFERENCES_REQUIRED')
    runtime = bytearray.fromhex(deployed['object'].removeprefix('0x'))
    for identity, refs in groups.items():
        for ref in refs:
            start, size = ref['start'], ref['length']
            if size != 32 or start + size > len(runtime):
                raise LocalError('INVALID_IMMUTABLE_REFERENCE')
            runtime[start:start + size] = bytes.fromhex(fixed(values[identity], 32))
    return '0x' + runtime.hex()


def send(rpc, sender, payload, to=None):
    tx = {'from': sender, 'data': payload, 'gas': hex(5_000_000)}
    if to:
        tx['to'] = to
    transaction = rpc.call('eth_sendTransaction', [tx])
    # A selected periodic block can be up to sixty seconds away.
    deadline = time.monotonic() + 75
    while time.monotonic() < deadline:
        receipt = rpc.call('eth_getTransactionReceipt', [transaction])
        if receipt:
            return {'success': receipt['status'] == '0x1', 'transaction': transaction,
                    'block_number': int(receipt['blockNumber'], 16),
                    'block_hash': receipt['blockHash'], 'gas_used': int(receipt['gasUsed'], 16),
                    'effective_gas_price': int(receipt['effectiveGasPrice'], 16),
                    'gas_paid_wei': int(receipt['gasUsed'], 16) * int(receipt['effectiveGasPrice'], 16),
                    'local_l1_fee_wei': 0, 'contract_address': receipt.get('contractAddress')}
        time.sleep(.05)
    raise LocalError('ORIGINAL_TRANSACTION_UNRESOLVED')


def execute(rpc, request):
    """Low-level fixture actions; financial writes use the current NAM adapter."""
    action = request.get('action')
    if action == 'deploy':
        subprocess.run(['forge', 'build', '--ast', '--root', str(CONTRACT), '--config-path', str(CONTRACT / 'foundry.toml'),
                        '--out', str(CONTRACT / 'out'), '--cache-path', str(CONTRACT / 'cache')],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        precision = request['expected_decimals']
        if type(precision) is not int or precision not in (6, 18):
            raise LocalError('EXPLICIT_SELECTED_PRECISION_REQUIRED')
        accounts = request.get('accounts') or rpc.call('eth_accounts')[:3]
        if len(accounts) != 3:
            raise LocalError('THREE_LOCAL_ACCOUNTS_REQUIRED')
        token_artifact = json.loads((CONTRACT / 'out/TokenFixture.sol/TokenFixture.json').read_text())
        escrow_artifact = json.loads((CONTRACT / 'out/BaseUsdcSwap.sol/BaseUsdcSwap.json').read_text())
        deployer = request.get('deployer') or accounts[0]
        token_tx = send(rpc, deployer, token_artifact['bytecode']['object'] + word(precision))
        if not token_tx['success']:
            raise LocalError('TOKEN_DEPLOY_FAILED')
        token = token_tx['contract_address']
        escrow_tx = send(rpc, deployer, escrow_artifact['bytecode']['object'] + address(token) + word(precision))
        if not escrow_tx['success']:
            raise LocalError('ESCROW_DEPLOY_FAILED')
        escrow = escrow_tx['contract_address']
        token_code = rpc.call('eth_getCode', [token, 'latest'])
        escrow_code = rpc.call('eth_getCode', [escrow, 'latest'])
        if (token_code != patched_runtime(token_artifact, word(precision))
                or escrow_code != patched_runtime(escrow_artifact, {'token': address(token), 'expectedDecimals': word(precision)})):
            raise LocalError('COMPILED_PATCHED_RUNTIME_MISMATCH')
        return {'chain_id': 31337, 'genesis_hash': rpc.call('eth_getBlockByNumber', ['earliest', False])['hash'],
                'token': token, 'escrow': escrow, 'accounts': accounts,
                'token_runtime_keccak': keccak(bytes.fromhex(token_code[2:])),
                'escrow_runtime_keccak': keccak(bytes.fromhex(escrow_code[2:])),
                'token_kind': f'direct-synthetic-{precision}-decimal-TokenFixture-mode0',
                'expected_decimals': precision, 'template_domain': 'CEC-FIXED-TOKEN-SWAP-V2',
                'template_version': 2,
                'token_implementation': None, 'circle_usdc': False,
                'compiled_patched_runtime_verified': True,
                'escrow_source_sha256': hashlib.sha256((CONTRACT / 'src/BaseUsdcSwap.sol').read_bytes()).hexdigest(),
                'token_source_sha256': hashlib.sha256((CONTRACT / 'test/TokenFixture.sol').read_bytes()).hexdigest(),
                'setup_transactions': [token_tx, escrow_tx]}
    accounts = rpc.call('eth_accounts')
    sender = request.get('sender') or (accounts[0] if accounts else None)
    if action == 'mint':
        return send(rpc, sender, data('mint(address,uint256)', [address(request['recipient']), word(request['amount'])]), request['token'])
    if action == 'approve':
        return send(rpc, sender, data('approve(address,uint256)', [address(request['escrow']), word(request['amount'])]), request['token'])
    if action == 'configure':
        return send(rpc, sender, data('configure(uint8,bool)', [word(request['mode']), word(int(request['paused']))]), request['token'])
    if action == 'deny':
        return send(rpc, sender, data('deny(address,bool)', [address(request['recipient']), word(int(request['denied']))]), request['token'])
    if action == 'balance':
        raw = rpc.call('eth_call', [{'to': request['token'], 'data': data('balanceOf(address)', [address(request['recipient'])])}, 'latest'])
        return {'units': int(raw, 16)}
    if action == 'fund':
        words = [address(request['recipient']), word(request['amount']), fixed(request['hashlock'], 32),
                 word(request['refund_at']), fixed(request['nonce'], 32), fixed(request['offer'], 32)]
        swap_id = rpc.call('eth_call', [{'to': request['escrow'], 'data': data('idFor(address,address,uint256,bytes32,uint64,bytes32,bytes32)', [address(sender)] + words)}, 'latest'])
        return {**send(rpc, sender, data('fund(address,uint256,bytes32,uint64,bytes32,bytes32)', words), request['escrow']), 'swap_id': swap_id}
    if action in ('claim', 'refund'):
        words = [fixed(request['swap_id'], 32)]
        if action == 'claim':
            words.append(fixed(request['secret'], 32))
        return send(rpc, sender, data('claim(bytes32,bytes32)' if action == 'claim' else 'refund(bytes32)', words), request['escrow'])
    if action == 'record':
        return {'record': rpc.call('eth_call', [{'to': request['escrow'], 'data': data('swaps(bytes32)', [fixed(request['swap_id'], 32)])}, 'latest'])}
    if action == 'warp':
        rpc.call('evm_setNextBlockTimestamp', [request['timestamp']])
        rpc.call('evm_mine')
        return {'timestamp': int(latest(rpc)['timestamp'], 16)}
    raise LocalError('UNSUPPORTED_FIXTURE_ACTION')


def fresh_key():
    # OpenSSL receives private bytes through pipes; no secret argument/environment.
    pem = subprocess.run(['openssl', 'ecparam', '-name', 'secp256k1', '-genkey', '-noout'], check=True, capture_output=True).stdout
    der = subprocess.run(['openssl', 'ec', '-outform', 'DER'], input=pem, check=True, capture_output=True).stdout
    public = subprocess.run(['openssl', 'ec', '-pubout', '-outform', 'DER'], input=pem, check=True, capture_output=True).stdout[-65:]
    if der[2:7] != bytes.fromhex('0201010420') or public[0] != 4:
        raise LocalError('UNEXPECTED_OPENSSL_KEY_ENCODING')
    return {'address': '0x' + keccak(public[1:])[-40:], 'private_key': der[7:39].hex()}


class LocalChain:
    """Explicit process owner; startup errors and context exit reap the child."""
    def __init__(self, directory, port=0, block_time_seconds=0):
        if type(block_time_seconds) is not int or not 0 <= block_time_seconds <= 60:
            raise LocalError('INVALID_BLOCK_TIME')
        supplied = Path(directory).absolute()
        if supplied.is_symlink():
            raise LocalError('PRIVATE_DIRECTORY_REQUIRED')
        self.directory = supplied.resolve()
        self.port = port
        self.block_time_seconds = block_time_seconds
        self.child = None
        self.log = None
        self.rpc = None

    def start(self):
        os.umask(0o077)
        if self.directory.is_symlink():
            raise LocalError('PRIVATE_DIRECTORY_REQUIRED')
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.directory.stat().st_mode & 0o077:
            raise LocalError('OWNER_ONLY_DIRECTORY_REQUIRED')
        version = subprocess.check_output(['anvil', '--version'], text=True)
        if PIN not in version or '1.3.5-stable' not in version:
            raise LocalError('PINNED_ANVIL_REQUIRED')
        config_path = self.directory / 'fixture-config.json'
        restoring = config_path.exists()
        if restoring:
            self.config = json.loads(config_path.read_text())
            if self.config.get('block_time_seconds', 0) != self.block_time_seconds:
                raise LocalError('ORIGINAL_BLOCK_TIME_REQUIRED')
            if not (self.directory / 'anvil-state.json').is_file():
                raise LocalError('ORIGINAL_CHAIN_STATE_REQUIRED')
        else:
            if any(self.directory.iterdir()):
                raise LocalError('FRESH_EMPTY_DIRECTORY_REQUIRED')
            keys = {role: fresh_key() for role in ('alice', 'bob', 'operator')}
            private_json(self.directory / 'keys.json', keys)
            self.config = {'chain_id': 31337, 'genesis_timestamp': int(time.time()),
                           'block_time_seconds': self.block_time_seconds,
                           'accounts': [keys[r]['address'] for r in ('alice', 'bob', 'operator')]}
            private_json(config_path, self.config)
        if not self.port:
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0))
                self.port = sock.getsockname()[1]
        self.endpoint = f'http://127.0.0.1:{self.port}'
        command = ['anvil', '--host', '127.0.0.1', '--port', str(self.port), '--chain-id', '31337',
                   '--accounts', '0',
                   '--timestamp', str(self.config['genesis_timestamp']), '--state', str(self.directory / 'anvil-state.json'),
                   '--state-interval', '1', '--preserve-historical-states', '--silent']
        if restoring and self.block_time_seconds:
            # Pinned Anvil restores headers/state but --timestamp initializes
            # its mining clock at genesis. Hold interval mining until checked.
            command.append('--no-mining')
        elif self.block_time_seconds:
            command.extend(['--block-time', str(self.block_time_seconds)])
        self.log = (self.directory / f'anvil-{time.time_ns()}.log').open('w')
        try:
            self.child = subprocess.Popen(command, stdout=self.log, stderr=self.log, start_new_session=True)
            for _ in range(100):
                if self.child.poll() is not None:
                    raise LocalError('ANVIL_START_FAILED')
                try:
                    self.rpc = Rpc(self.endpoint)
                    break
                except LocalError:
                    time.sleep(.05)
            else:
                raise LocalError('ANVIL_START_TIMEOUT')
            genesis_hash = self.rpc.call('eth_getBlockByNumber', ['earliest', False])['hash']
            if 'genesis_hash' in self.config and genesis_hash != self.config['genesis_hash']:
                raise LocalError('ORIGINAL_GENESIS_CHANGED')
            self.config['genesis_hash'] = genesis_hash
            private_json(config_path, self.config)
            if restoring and self.block_time_seconds:
                retained = latest(self.rpc)
                self.restored_head = retained
                pool = self.rpc.call('txpool_status')
                if any(int(pool[name], 16) for name in ('pending', 'queued')):
                    raise LocalError('EMPTY_POOL_REQUIRED_FOR_CLOCK_ALIGNMENT')
                # Only advance to actual wall time. Never clamp an intentionally
                # future head backwards or manufacture future time. Interval-zero
                # component fixtures do not enter this restore path at all.
                deadline = time.monotonic() + 2
                while int(time.time()) <= int(retained['timestamp'], 16) and time.monotonic() < deadline:
                    time.sleep(.05)
                wall = int(time.time())
                if wall <= int(retained['timestamp'], 16):
                    raise LocalError('RESTORED_HEAD_NOT_BEFORE_WALL')
                self.rpc.call('evm_setNextBlockTimestamp', [wall])
                self.rpc.call('evm_mine')
                aligned = latest(self.rpc)
                if (int(aligned['number'], 16) != int(retained['number'], 16) + 1
                        or aligned['parentHash'] != retained['hash']
                        or int(aligned['timestamp'], 16) != wall or aligned['transactions']):
                    raise LocalError('EMPTY_WALL_CLOCK_ALIGNMENT_FAILED')
                self.clock_alignment = dict(previous_number=int(retained['number'], 16),
                    previous_hash=retained['hash'], previous_timestamp=int(retained['timestamp'], 16),
                    aligned_number=int(aligned['number'], 16), aligned_hash=aligned['hash'],
                    actual_wall_timestamp=wall, block_time_seconds=self.block_time_seconds)
                private_json(self.directory / f'clock-alignment-{time.time_ns()}.json', self.clock_alignment)
                self.rpc.call('evm_setIntervalMining', [self.block_time_seconds])
            for actor in self.config['accounts']:
                if not restoring:
                    self.rpc.call('anvil_setBalance', [actor, hex(100 * 10**18)])
            self.rpc.call('anvil_impersonateAccount', [self.config['accounts'][2]])
            return self
        except Exception:
            self.stop()
            raise

    def deploy(self, expected_decimals, bob_units=10_000_000):
        path = self.directory / 'deployment.json'
        if path.exists():
            raise LocalError('DEPLOYMENT_ALREADY_EXISTS')
        manifest = execute(self.rpc, {'action': 'deploy', 'accounts': self.config['accounts'],
                                      'deployer': self.config['accounts'][2], 'expected_decimals': expected_decimals})
        manifest['roles'] = dict(zip(('alice', 'bob', 'operator'), self.config['accounts']))
        manifest['genesis_timestamp'] = self.config['genesis_timestamp']
        manifest['block_time_seconds'] = self.block_time_seconds
        mint = execute(self.rpc, {'action': 'mint', 'sender': manifest['roles']['operator'], 'token': manifest['token'],
                                  'recipient': manifest['roles']['bob'], 'amount': bob_units})
        if not mint['success']:
            raise LocalError('SETUP_MINT_FAILED')
        manifest['setup_transactions'].append(mint)
        manifest['initial_bob_token_units'] = bob_units
        manifest['initial_actor_eth_wei'] = 100 * 10**18
        # Public identities and setup accounting only. Keys remain separate.
        private_json(path, manifest)
        # Current NAM participants sign raw transactions with their private role
        # keys. Leave only the operator unlocked after setup. Historical execute
        # users of separately supervised Anvil retain their original accounts.
        for role in ('alice', 'bob'):
            self.rpc.call('anvil_stopImpersonatingAccount', [manifest['roles'][role]])
        return manifest

    def deploy_eth(self):
        """Fresh native ETH escrow; actor aliases map explicitly in the controller."""
        path = self.directory / 'deployment.json'
        if path.exists():
            raise LocalError('DEPLOYMENT_ALREADY_EXISTS')
        contract = ROOT / 'contracts/native-eth-swap'
        subprocess.run(['forge', 'build', '--root', str(contract), '--config-path', str(contract / 'foundry.toml'),
                        '--out', str(contract / 'out'), '--cache-path', str(contract / 'cache')],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        artifact = json.loads((contract / 'out/NativeEthSwap.sol/NativeEthSwap.json').read_text())
        if artifact['deployedBytecode'].get('immutableReferences') or artifact['deployedBytecode'].get('linkReferences'):
            raise LocalError('UNEXPECTED_ETH_RUNTIME_TEMPLATE')
        deployed = send(self.rpc, self.config['accounts'][2], artifact['bytecode']['object'])
        if not deployed['success']:
            raise LocalError('ETH_ESCROW_DEPLOY_FAILED')
        escrow = deployed['contract_address']
        code = self.rpc.call('eth_getCode', [escrow, 'latest'])
        if code.removeprefix('0x') != artifact['deployedBytecode']['object'].removeprefix('0x'):
            raise LocalError('ETH_COMPILED_RUNTIME_MISMATCH')
        manifest = dict(chain_id=31337, genesis_hash=self.config['genesis_hash'], escrow=escrow,
                        accounts=self.config['accounts'], roles=dict(zip(('alice', 'bob', 'operator'), self.config['accounts'])),
                        genesis_timestamp=self.config['genesis_timestamp'], block_time_seconds=self.block_time_seconds,
                        asset_kind='native-ETH', escrow_runtime_keccak=keccak(bytes.fromhex(code[2:])),
                        compiled_runtime_verified=True, escrow_source_sha256=hashlib.sha256((contract / 'src/NativeEthSwap.sol').read_bytes()).hexdigest(),
                        setup_transactions=[deployed], initial_actor_eth_wei=100 * 10**18)
        private_json(path, manifest)
        for role in ('alice', 'bob'):
            self.rpc.call('anvil_stopImpersonatingAccount', [manifest['roles'][role]])
        return manifest

    def stop(self):
        if self.child and self.child.poll() is None:
            self.child.terminate()
            try:
                self.child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.child.kill()
                self.child.wait()
                raise LocalError('ANVIL_GRACEFUL_STOP_FAILED')
        self.child = None
        if self.log:
            self.log.close()
            self.log = None

    def __enter__(self):
        return self.start()

    def __exit__(self, *_):
        self.stop()


def selftest(directory):
    # Fixed named public test preimage only; not an active native swap secret.
    with LocalChain(directory) as chain:
        rpc = chain.rpc
        m = chain.deploy(expected_decimals=6)
        a, b, c = m['accounts']
        # These are explicit component-only low-level sends. Current NAM pair
        # callers never unlock Alice/Bob and sign exact retained attempts.
        for actor in (a, b):
            rpc.call('anvil_impersonateAccount', [actor])
        execute(rpc, {'action': 'approve', 'sender': b, 'token': m['token'], 'escrow': m['escrow'], 'amount': 2_000_000})
        terms = {'escrow': m['escrow'], 'sender': b, 'recipient': a, 'amount': 1_000_000,
                 'hashlock': hashlib.sha256(bytes(32)).hexdigest(), 'refund_at': int(latest(rpc)['timestamp'], 16) + 600,
                 'nonce': word(1), 'offer': word(2)}
        f = execute(rpc, {'action': 'fund', **terms})
        claim = execute(rpc, {'action': 'claim', 'escrow': m['escrow'], 'sender': a, 'swap_id': f['swap_id'], 'secret': '00'*32})
        if not f['success'] or not claim['success'] or execute(rpc, {'action': 'balance', 'token': m['token'], 'recipient': a})['units'] != 1_000_000:
            raise LocalError('EXACT_CLAIM_FAILED')
        refund = execute(rpc, {'action': 'fund', **terms, 'nonce': word(3)})
        early = execute(rpc, {'action': 'refund', 'escrow': m['escrow'], 'sender': b, 'swap_id': refund['swap_id']})
        if early['success']:
            raise LocalError('EARLY_REFUND_ACCEPTED')
        execute(rpc, {'action': 'warp', 'timestamp': terms['refund_at']})
        terminal = execute(rpc, {'action': 'refund', 'escrow': m['escrow'], 'sender': b, 'swap_id': refund['swap_id']})
        if not terminal['success']:
            raise LocalError('MATURE_REFUND_FAILED')
        if int(rpc.call('eth_call', [{'to': m['escrow'], 'data': data('liabilities()', [])}, 'latest']), 16):
            raise LocalError('RESIDUAL_LIABILITY')
        if int(rpc.call('eth_call', [{'to': m['token'], 'data': data('allowance(address,address)', [address(b), address(m['escrow'])])}, 'latest']), 16):
            raise LocalError('RESIDUAL_ALLOWANCE')
        height = int(rpc.call('eth_blockNumber'), 16)
        before = [rpc.call('eth_getBlockByNumber', [hex(h), True]) for h in range(height + 1)]
        receipts = [rpc.call('eth_getTransactionReceipt', [t['hash']]) for block in before for t in block['transactions']]
    time.sleep(1.1)
    with LocalChain(directory) as chain:
        after = [chain.rpc.call('eth_getBlockByNumber', [hex(h), True]) for h in range(height + 1)]
        restored = [chain.rpc.call('eth_getTransactionReceipt', [t['hash']]) for block in after for t in block['transactions']]
        if after != before or restored != receipts:
            raise LocalError('ORIGINAL_HISTORY_CHANGED')
    return {'status': 'PASS', 'scope': 'local EVM component only; NAM pair NOT_RUN',
            'genesis_hash': m['genesis_hash'], 'blocks_preserved': len(before), 'receipts_preserved': len(receipts),
            'exact_claim_refund': True, 'early_refund_rejected': True, 'residual_allowance': 0, 'liabilities': 0,
            'private_run': str(Path(directory).resolve())}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--selftest', action='store_true')
    parser.add_argument('--directory', type=Path)
    parser.add_argument('--rpc-url', default='http://127.0.0.1:8545')
    args = parser.parse_args()
    os.umask(0o077)
    if args.selftest:
        directory = args.directory or ROOT / '.local/swap-base' / f'component-{time.time_ns()}'
        print(json.dumps(selftest(directory)))
        return
    request = json.load(__import__('sys').stdin)
    print(json.dumps(execute(Rpc(args.rpc_url), request)))


if __name__ == '__main__':
    try:
        main()
    except Exception:
        # No tracebacks or payload-bearing exception text on this private interface.
        print(json.dumps({'status': 'FAIL', 'error': 'LOCAL_FIXTURE_FAILED'}))
        raise SystemExit(1)
