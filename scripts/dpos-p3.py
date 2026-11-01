#!/usr/bin/env python3
"""One fresh, fixed-member native reward journey using the maintained lab."""
from __future__ import annotations

import argparse
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time
import urllib.request

CHECKOUT = Path(__file__).resolve().parents[1]
ROOT = CHECKOUT / '.local/CEC-DPoS/S05-P3/run-01'
MAX_HEIGHT = 4096
MAX_FILE = 4 * 1024 * 1024


def need(value, code):
    if not value:
        raise ValueError(code)


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)+'\n').encode()


def put(path, raw):
    with Path(path).open('xb') as stream:
        os.chmod(path, 0o600)
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def save(path, value):
    put(path, encoded(value))


def read(path):
    path = Path(path)
    need(path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_FILE, 'BOUNDED_REGULAR_INPUT')
    return json.loads(path.read_bytes(), object_pairs_hook=pairs)


def pairs(rows):
    out = {}
    for key, value in rows:
        need(key not in out, 'DUPLICATE_JSON_FIELD')
        out[key] = value
    return out


def module(name, path):
    sys.path.insert(0, str(CHECKOUT/'scripts'))
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    value = importlib.util.module_from_spec(spec)
    sys.modules[name] = value
    loader.exec_module(value)
    return value


def call(label, argv, seconds, directory, *, refusal=False):
    started = time.monotonic()
    env = {**os.environ, 'CEC_LAB_REPOSITORY': str(CHECKOUT),
           'RAYON_NUM_THREADS': '2', 'GOMAXPROCS': '2'}
    with (directory/(label+'.stdout')).open('xb') as stdout, (directory/(label+'.stderr')).open('xb') as stderr:
        process = subprocess.Popen(list(map(str, argv)), cwd=CHECKOUT, env=env,
                                   stdout=stdout, stderr=stderr, start_new_session=True)
        try:
            code = process.wait(timeout=seconds)
        except BaseException:
            # The retained unreaped Popen handle owns this isolated group.
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=10)
            raise
    save(directory/(label+'.command.json'), {'argv': list(map(str, argv)), 'exit_code': code,
        'timeout_seconds': seconds, 'elapsed_seconds': time.monotonic()-started})
    if refusal:
        need(code != 0, 'ALTERED_NONFIRST_MEMBER_MUST_REFUSE')
        return {'exit_code': code}
    need(code == 0, 'FINITE_COMMAND_FAILED_SEE_PRIVATE_CAPTURE')
    return read(directory/(label+'.stdout'))


def plan(profile, identities):
    value = read(CHECKOUT/'crates/cec-lab/examples/local-plan.json')
    value.update(validator_count=4, wallets=['alice', 'bob', 'carol', 'dave'],
                 nam_owners=identities['owners'], nam_admission_key_hex=identities['admission_key_hex'],
                 pndr_local_authorization=True,
                 dpos_p3={'initial_height': 1, 'protocol_minimum': 1_000_000,
                          'trust_seconds': 300, 'evidence_seconds': 360, 'unbonding_seconds': 420,
                          'local_profile_hex': profile['dpos_p3_local_profile_hex']})
    value['consensus_limits'].update(max_transaction_bytes=67000, max_frame_bytes=131072,
        max_checkpoint_bytes=1048576, max_checkpoint_transactions=64)
    value['local'].update(checkpoint_interval_ms=500, initializer_proof_threads=2)
    return value


def preflight(args, lab, artifacts):
    need(CHECKOUT == Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source'), 'EXACT_SOURCE_CHECKOUT')
    need(not ROOT.exists(), 'FRESH_FIXTURE_REQUIRED_NO_AUTOMATIC_RETRY')
    store = artifacts.Store(create=False)
    build_id, build = store.select(args.artifact_build)
    need(set(build['roles']) == {'engine', 'helper', 'engine_guard', 'node', 'wallet',
                                'generator', 'driver', 'artifact_helper'}, 'EXACT_RUNTIME_ROLES')
    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=CHECKOUT, text=True).strip()
    need(build['provenance']['source_revision'] == revision
         and build['provenance']['source_dirty'] is False, 'CLEAN_SOURCE_MATCHED_BUILD')
    need(not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=no'], cwd=CHECKOUT),
         'COMMITTED_SOURCE_REQUIRED')
    for role, path in [('driver', CHECKOUT/'scripts/cec-lab'), ('artifact_helper', CHECKOUT/'scripts/cec_artifacts.py')]:
        need(lab.digest(path) == build['roles'][role]['sha256'], 'RUNTIME_SOURCE_BINDING')
    _, guard = lab.reference_guard_candidate(args.engine_guard_candidate, dpos_p3=True)
    need(build['roles']['engine_guard']['sha256'] == guard['binary_sha256'], 'GUARD_BUILD_BINDING')
    generator = store.object(build['roles']['generator']['sha256'])
    profile, _, _ = lab.reference_profile_identity(generator, build['roles']['generator']['sha256'])
    # The real compiled parser is exercised prospectively before identities.
    placeholders = {'owners': {name: f'{i:064x}' for i, name in enumerate(
        ('alice', 'bob', 'carol', 'dave', 'reserve'), 1)},
        'admission_key_hex': 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'}
    import tempfile
    with tempfile.TemporaryDirectory(prefix='cec-p3-plan-') as tmp:
        path = Path(tmp)/'plan.json'
        raw = encoded(plan(profile, placeholders))
        put(path, raw)
        normalized, _ = lab.validated_local_plan(generator, build['roles']['generator']['sha256'], path, raw)
    return {'schema': 'cec-dpos-s05-p3-preflight-v1', 'status': 'PREFLIGHT_ONLY',
        'source_revision': revision, 'artifact_build': build_id, 'fixture_root': str(ROOT),
        'controller_sha256': lab.digest(Path(__file__)), 'profile': profile,
        'normalized_template_sha256': hashlib.sha256(encoded(normalized)).hexdigest(),
        'capacity': lab.capacity_report(normalized), 'native_started': False}, store, build


def health(run):
    value = run.status()
    need(all(all(n['processes'].values()) for n in value['nodes']), 'OWNED_NETWORK_PROCESS_STOPPED')
    need(all(n['health'] is not None and not n['health']['signing_halted'] for n in value['nodes']), 'NATIVE_HEALTH_REQUIRED')
    heights = [n['health']['height'] for n in value['nodes']]
    need(all(type(h) is int and 0 <= h <= MAX_HEIGHT for h in heights), 'FINITE_NATIVE_HEIGHT')
    return value, heights


def until_height(run, target):
    deadline = time.monotonic()+1800
    while time.monotonic() < deadline:
        status, heights = health(run)
        if min(heights) >= target and status['ready']:
            return status
        time.sleep(1)
    raise ValueError('BOUNDED_NATIVE_PROGRESS_EXPIRED')


def capture(run, lab, through, directory):
    """Retain exact RPC bytes; presentation identity is never normalized."""
    directory.mkdir(mode=0o700)
    checkpoints = {}
    for node in run.manifest['validators']:
        name = node['operator_id']
        dest = directory/name
        dest.mkdir(mode=0o700)
        total = 0
        for height in range(1, through+1):
            c = run.public_request(node['api_address'], {'operation': 'get_checkpoint', 'height': height}, timeout=5)
            need(c.height == height, 'EXACT_CHECKPOINT_HEIGHT')
            for kind, raw in [('block', c.block), ('commit', c.commit)]:
                total += len(raw)
                need(total <= lab.MAX_FULL_HISTORY, 'EXISTING_HISTORY_BYTE_BOUND')
                put(dest/f'{kind}-{height}.json', raw)
            block = json.loads(c.block, object_pairs_hook=pairs)
            header = block.get('result', block)['block']['header']
            if header['next_validators_hash'] != header['validators_hash']:
                request = urllib.request.Request(f"http://{node['engine_rpc']}/validators?height={height+1}&per_page=100")
                with lab.OPENER.open(request, timeout=5) as response:
                    raw = response.read(MAX_FILE+1)
                need(0 < len(raw) <= MAX_FILE, 'VALIDATOR_EXPORT_BOUND')
                put(dest/f'validators-{height+1}.json', raw)
            if height == through-1:
                checkpoints[name] = {'height': height, 'state_hash_hex': c.replay.state_hash.hex(),
                    'root_hex': c.replay.root.hex(), 'tree_size': c.replay.tree_size,
                    'native_tip_hex': c.replay.engine_block_hash.hex()}
        save(dest/'checkpoint.json', checkpoints[name])
    save(directory/'checkpoints.json', checkpoints)
    return checkpoints


def accounting(summary, initial):
    """Small independent expectations over authenticated accountant output."""
    f = summary['height']
    s = summary['staking']
    subsidy = min(f, 200_000_000)*4_000_000
    need(summary['native_supply']['eligible_rewards'] == f
         and int(summary['native_supply']['future_issued']) == subsidy
         and int(summary['issued_atomic']) == 200_000_000_000_000+subsidy
         and int(summary['native_supply']['burned']) == 0, 'EXACT_ONCE_SUBSIDY_SUPPLY')
    need(all(int(summary[k]) == 0 for k in ('collected_fees_atomic', 'outstanding_fee_holdings_atomic',
        'operation_count', 'spent_count')) and int(s['funded_fee_atoms']) == 0, 'REWARD_ONLY_NO_FINANCIAL_EFFECT')
    need(int(s['funded_subsidy_atoms']) == subsidy and int(s['funded_rewards_quanta']) == subsidy*4096,
         'ONE_GLOBAL_REWARD_SOURCE')
    need(summary['genesis_partition'] == {k: str(v) for k, v in dict(liquid=151_000_000_000_000,
        bonded=4_000_000_000_000, locked=45_000_000_000_000, issued=200_000_000_000_000,
        future_unissued=800_000_000_000_000).items()}, 'GENESIS_PARTITION_CONSERVED')
    need(len(s['pools']) == 4 and sum(int(p['cumulative_gross_atoms']) for p in s['pools']) == subsidy,
         'ALL_POOLS_SOURCE_TOTAL')
    for p in s['pools']:
        gross = int(p['cumulative_gross_atoms'])*4096
        commission, carry = divmod(gross*p['commission_rate'], 1_000_000)
        need(commission == int(p['cumulative_commission_quanta']) and carry == p['commission_rate_carry'],
             'PER_POOL_RATE_AND_CARRY')
        assets = sum(int(p[k]) for k in ('backing_quanta', 'commission_reserve_quanta',
                                       'held_reserve_quanta', 'paid_native_quanta'))
        need(assets == initial[p['pool_id_hex']]*4096+gross, 'PER_POOL_CONSERVATION')
        need(p['commission_materialized_units'] == p['commission_materialized_reserve_quanta'] == 0,
             'NO_COMMISSION_PAYOUT')
    by_height = {r['height']: r for r in s['funding_records']}
    old, new = by_height[240]['effective'], by_height[242]['effective']
    need(old == by_height[241]['effective'] and old != new and new == by_height[243]['effective'], 'ACTUAL_H_PLUS_TWO_CHANGE')
    need(by_height[240]['next'] == old and by_height[241]['next'] == new
         and by_height[242]['last_commit'] == old and by_height[243]['last_commit'] == new,
         'ACTUAL_NEXT_AND_LAST_COMMIT_TIMING')
    for r in by_height.values():
        powers = {p['pool_id_hex']: p['power'] for p in r['effective']}
        total = sum(powers.values())
        quotas = {k: divmod(r['reward_atoms']*v, total) for k, v in powers.items()}
        expected = {k: q for k, (q, _) in quotas.items()}
        rest = r['reward_atoms']-sum(expected.values())
        for key in sorted(quotas, key=lambda k: (-quotas[k][1], bytes.fromhex(k)))[:rest]:
            expected[key] += 1
        need({a['pool_id_hex']: a['allocation_atoms'] for a in r['allocations']} == expected,
             'ACTUAL_R01_ALLOCATION')
    return {'status': 'PASS', 'height': f, 'subsidy_atoms': str(subsidy), 'pool_count': 4,
            'H': 240, 'E': 242, 'first_new_last_commit': 243}


def replay_all(run, lab, directory, checkpoints, captures, label):
    summaries = []
    initial = {p['pool_id_hex']: p['initial_power'] for p in read(run.path/'generated-public.json')['native_genesis_pools']}
    for node in run.manifest['validators']:
        name = node['operator_id']
        height = checkpoints[name]['height']
        value = call(label+'-'+name, [run.binary('generator'), '__replay', run.path, directory/name, height], 1800, captures)
        need(value['status'] == 'VERIFIED_SIGNED_FULL_REPLAY', 'GENUINE_SIGNED_REPLAY')
        for key, expected in checkpoints[name].items():
            need(value[key] == expected, 'NODE_REPLAY_CHECKPOINT_AGREEMENT')
        need(value['signed_state_checkpoint']['signed_follow_on_height'] == height+1, 'SIGNED_FOLLOW_ON_REQUIRED')
        accounting(value, initial)
        summaries.append(value)
    common = {k: v for k, v in summaries[0].items() if k != 'signed_state_checkpoint'}
    anchor_fields = ('height', 'state_hash_hex', 'signed_follow_on_height', 'signed_follow_on_block_hash_hex')
    need(all({k: v for k, v in s.items() if k != 'signed_state_checkpoint'} == common
             and all(s['signed_state_checkpoint'][k] == summaries[0]['signed_state_checkpoint'][k]
                     for k in anchor_fields) for s in summaries), 'ALL_VALIDATOR_AUTHENTICATED_AGREEMENT')
    # Different valid RPC/commit presentations retain their own byte identities.
    result = dict(summaries[0])
    result['per_node_signed_state_checkpoints'] = {
        n['operator_id']: s['signed_state_checkpoint'] for n, s in zip(run.manifest['validators'], summaries)}
    return result


def execute(args, lab, before, store, build):
    gate = read(args.review)
    need(all(gate.get(k) == before[k] for k in ('source_revision', 'artifact_build', 'controller_sha256',
         'normalized_template_sha256')) and gate.get('focused_checks') == gate.get('independent_review') == 'PASS',
         'EXACT_REVIEWED_STARTUP_REQUIRED')
    ROOT.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    ROOT.mkdir(mode=0o700)
    captures = ROOT/'captures'
    captures.mkdir(mode=0o700)
    save(ROOT/'preflight.json', before)
    save(ROOT/'identity-input.json', {'schema': 'cec-dpos-s05-p3-identity-v1', 'root': str(ROOT)})
    wallet = store.object(build['roles']['wallet']['sha256'])
    run = None
    try:
        call('identities', [wallet, 'dpos-genesis', 'identity', ROOT/'identity-input.json', ROOT/'identities.json'], 300, captures)
        save(ROOT/'plan.json', plan(before['profile'], read(ROOT/'identities.json')))
        call('initialize', [sys.executable, '-B', CHECKOUT/'scripts/cec-lab', 'init', '--artifact-build', before['artifact_build'],
            '--engine-guard-candidate', args.engine_guard_candidate, '--input', ROOT/'plan.json', '--run', ROOT/'native'], 1800, captures)
        run = lab.Run(ROOT/'native')
        run.enforce_workload_envelope()
        save(ROOT/'first-start.json', run.start())
        save(ROOT/'activation-health.json', until_height(run, 244))
        checkpoints = capture(run, lab, 244, ROOT/'activation-history')
        save(ROOT/'first-stop.json', run.stop())
        original = {n['operator_id']: run.native_preflight(n) for n in run.manifest['validators']}
        save(ROOT/'original-stopped-signers.json', original)
        activation = replay_all(run, lab, ROOT/'activation-history', checkpoints, captures, 'activation-replay')
        save(ROOT/'activation-replay.json', activation)
        # The successful same-state restart begins only after H+3 was authenticated.
        save(ROOT/'restart.json', run.start())
        target = max(v['height'] for v in original.values())+4
        status = until_height(run, target)
        f = min(n['health']['height'] for n in status['nodes'])-1
        checkpoints = capture(run, lab, f+1, ROOT/'final-history')
        save(ROOT/'final-live-health.json', health(run)[0])
        save(ROOT/'final-stop.json', run.stop())
        final = {n['operator_id']: run.native_preflight(n) for n in run.manifest['validators']}
        save(ROOT/'final-stopped-signers.json', final)
        need(all(final[k]['key_sha256'] == v['key_sha256'] and final[k]['height'] > v['height']
                 and final[k]['private_journal']['bytes'] > v['private_journal']['bytes'] for k, v in original.items()),
             'ORIGINAL_SIGNER_CONTINUITY')
        result = replay_all(run, lab, ROOT/'final-history', checkpoints, captures, 'final-replay')
        # Alter a non-first native member in a disposable copy; retain originals.
        damaged = ROOT/'altered-history'
        first = run.manifest['validators'][0]['operator_id']
        shutil.copytree(ROOT/'final-history'/first, damaged)
        path = damaged/'validators-242.json'
        bad = read(path)
        body = bad.get('result', bad)
        need(len(body['validators']) == 4, 'FULL_NONFIRST_TAMPER_FIXTURE')
        body['validators'][2]['voting_power'] = str(int(body['validators'][2]['voting_power'])+1)
        path.write_bytes(encoded(bad))
        refused = call('altered-replay', [run.binary('generator'), '__replay', run.path, damaged, f],
                       1800, captures, refusal=True)
        stopped = run.status()
        need(all(not any(n['processes'].values()) for n in stopped['nodes']), 'OWNED_PROCESSES_STOPPED')
        outcome = {'schema': 'cec-dpos-s05-p3-result-v1', 'status': 'PASS', 'checkpoint': result,
            'accounting': accounting(result, {p['pool_id_hex']: p['initial_power'] for p in
                read(run.path/'generated-public.json')['native_genesis_pools']}),
            'activation_checkpoint_height': activation['height'], 'restart_target': target,
            'stopped_native_signing_heights': {k: v['height'] for k, v in final.items()},
            'altered_nonfirst_replay_exit_code': refused['exit_code'], 'stopped': stopped}
        save(ROOT/'result.json', outcome)
        return {'status': 'PASS', 'root': str(ROOT), 'authenticated_checkpoint': f}
    finally:
        if run is not None:
            cleanup = run.stop()
            save(ROOT/'cleanup.json', cleanup)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['preflight', 'run'])
    parser.add_argument('--artifact-build', required=True)
    parser.add_argument('--engine-guard-candidate', type=Path, required=True)
    parser.add_argument('--review', type=Path)
    args = parser.parse_args()
    def interrupted(signum, frame):
        raise InterruptedError('OWNED_CONTROLLER_INTERRUPTED')
    signal.signal(signal.SIGTERM, interrupted)
    os.umask(0o077)
    os.environ['CEC_LAB_REPOSITORY'] = str(CHECKOUT)
    lab = module('p3_lab', CHECKOUT/'scripts/cec-lab')
    artifacts = module('p3_artifacts', CHECKOUT/'scripts/cec_artifacts.py')
    before, store, build = preflight(args, lab, artifacts)
    if args.command == 'preflight':
        result = before
    else:
        need(args.review is not None, 'REVIEW_RECORD_REQUIRED')
        result = execute(args, lab, before, store, build)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
