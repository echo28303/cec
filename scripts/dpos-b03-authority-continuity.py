#!/usr/bin/env python3
"""One root-bound B03 member/key case. Prepare offline; one 900s live window."""
from __future__ import annotations
import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import time

CHECKOUT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location('b03_b01', CHECKOUT / 'scripts/dpos-b01-native-lifecycle.py')
b01 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(b01)
s11, s08, base = b01.s11, b01.s08, b01.base
need, read, save, put, digest, encoded = base.need, base.read, base.save, base.put, base.digest, base.encoded
SELECTOR = 'b03_native_tests::fixture_phase'
ROOT = CHECKOUT / '.local/dpos-b03/native-01'


def environment(root):
    return {**os.environ, 'CEC_B03_ROOT': str(root), 'CEC_B03_HELPER': str(root / 'bin/helper'),
            'GOMAXPROCS': '2', 'RAYON_NUM_THREADS': '2'}


def phase(owned, root, name, seconds=300):
    owned.finite(name, [root / 'bin/test', '--exact', SELECTOR, '--ignored', '--nocapture', '--test-threads=1'],
                 seconds, {'CEC_B03_PHASE': name})


def preflight(selection):
    artifacts = base.module('b03_artifacts', CHECKOUT / 'scripts/cec_artifacts.py')
    store = artifacts.Store(create=False)
    build_id, build = store.select(selection)
    need({'node', 'test', 'engine', 'guard', 'helper', 'driver'} <= set(build['roles']), 'B03_ROLES')
    need(build['roles']['driver']['sha256'] == digest(Path(__file__)), 'REVIEWED_DRIVER')
    provenance = build['provenance']
    need(provenance['boundary'] == 'B03', 'B03_SELECTION')
    need(provenance['source_revision'] == s08.git('rev-parse', 'HEAD'), 'CURRENT_SOURCE_REVISION')
    for path, expected in provenance['input_source_sha256'].items():
        need(digest(CHECKOUT / path) == expected, 'EXACT_REVIEWED_SOURCE_' + path)
    for role, filename in [('guard', 'engine-guard-b03-authority-continuity-lock.json'),
                           ('helper', 'abci-observer-b03-authority-continuity-lock.json')]:
        need(build['roles'][role]['sha256'] == read(CHECKOUT / 'artifacts' / filename)['binary_sha256'], 'PINNED_' + role)
    need(build['roles']['engine']['sha256'] == read(CHECKOUT / 'artifacts/abci-engine-lock.json')['engine']['binary_sha256'], 'PINNED_ENGINE')
    return store, build_id, build


def original(root, command, index):
    network, public = read(root / 'network.json'), read(root / 'public.json')
    return [root / 'bin/guard', command, '--home', root / f'v{index}/engine',
            '--guard-dir', root / f'v{index}/guard', '--run-id', network['run_id'],
            '--cec-config-hash', public['config_hash_hex'], '--genesis-sha256', digest(root / 'engine-genesis.json')]


def ports(count):
    held = []
    try:
        for _ in range(count):
            s = socket.socket()
            s.bind(('127.0.0.1', 0))
            held.append(s)
        return [s.getsockname()[1] for s in held]
    finally:
        for s in held:
            s.close()


def prepare(root, store, build_id, build):
    need(root == ROOT and root.is_absolute() and not root.exists(), 'ONE_FRESH_EXACT_B03_ROOT')
    root.mkdir(mode=0o700, parents=True)
    (root / 'bin').mkdir(mode=0o700)
    (root / 'history').mkdir(mode=0o700)
    binaries = {role: store.materialize(row['sha256'], root / 'bin' / role, row['bytes'])
                for role, row in build['roles'].items()}
    save(root / 'artifact-build.json', {'build_id': build_id, 'build': build})
    owned = b01.Owned(root, environment(root))
    try:
        numbers, nodes = ports(18), []
        for i in range(6):
            directory = root / f'v{i}'
            directory.mkdir(mode=0o700)
            home, guard = directory / 'engine', directory / 'guard'
            owned.finite(f'provision-{i}', [binaries['guard'], 'provision', '--home', home, '--guard-dir', guard], 60)
            identity = read(root / f'provision-{i}.stdout')
            protected = [home / 'config/priv_validator_key.json', home / 'data/priv_validator_state.json',
                         home / 'config/node_key.json', guard / 'journal.bin']
            before = [digest(p) for p in protected]
            owned.finite(f'engine-init-{i}', [binaries['engine'], 'init', '--home', home], 60)
            need(before == [digest(p) for p in protected], 'PRESERVE_FRESH_CUSTODY')
            key = read(home / 'config/genesis.json')['validators'][0]['pub_key']
            nodes.append({'index': i, 'rpc': f'http://127.0.0.1:{numbers[3*i+1]}', 'abci': f'127.0.0.1:{numbers[3*i]}',
                          'p2p': f'127.0.0.1:{numbers[3*i+2]}', 'node_id': identity['node_id'],
                          'public_key_hex': identity['public_key_hex'], 'pub_key': key})
        save(root / 'network.json', {'schema': 'cec-b03-native-loopback-v1', 'run_id': os.urandom(16).hex(), 'nodes': nodes})
        phase(owned, root, 'init', 900)
        public = read(root / 'public.json')
        need(public['profile'] == build['provenance']['profile'], 'ACTUAL_CURRENT_PROFILE')
        powers = {p['consensus_hex']: p['power'] for p in public['powers']}
        need(len(powers) == 4 and all(p > 0 for p in powers.values()), 'GENUINE_FOUR_ORIGINS')
        genesis = read(root / 'v0/engine/config/genesis.json')
        genesis.update(chain_id=public['chain_id'], initial_height='1', app_hash=public['app_hash_hex'].upper(),
                       app_state=public['app_state'], genesis_time=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()))
        genesis['validators'] = [{'address': hashlib.sha256(bytes.fromhex(n['public_key_hex'])).digest()[:20].hex().upper(),
                                  'pub_key': n['pub_key'], 'power': str(powers[n['public_key_hex']]), 'name': f"v{n['index']}"} for n in nodes[:4]]
        genesis['consensus_params']['block'].update(max_bytes='2097152', max_gas='-1')
        genesis['consensus_params']['evidence'].update(max_age_duration=str(6 * 86400 * 10**9), max_age_num_blocks='4096', max_bytes='8192')
        genesis['consensus_params'].setdefault('version', {})['app'] = '0'
        genesis['consensus_params'].setdefault('abci', {})['vote_extensions_enable_height'] = '0'
        save(root / 'engine-genesis.json', genesis)
        lab = base.module('b03_lab', CHECKOUT / 'scripts/cec-lab')
        for n in nodes:
            i = n['index']
            directory = root / f'v{i}/engine/config'
            (directory / 'genesis.json').write_bytes(encoded(genesis))
            peers = ','.join(f"{p['node_id']}@{p['p2p']}" for p in nodes if p != n)
            s08.configure(lab, directory / 'config.toml', n, peers)
            if i < 4:
                owned.finite(f'genesis-pop-{i}', [binaries['guard'], 'genesis-pop', '--home', directory.parent,
                                                '--guard-dir', root / f'v{i}/guard', '--input', root / f'genesis-pop-request-{i}.json'], 60)
                want, got = read(root / f'genesis-pop-expected-{i}.json'), read(root / f'genesis-pop-{i}.stdout')
                need(all(got[k] == want[k] for k in ('public_key_hex', 'signature_hex')), 'ORIGINAL_NATIVE_POP')
                owned.finite(f'bind-{i}', original(root, 'bind', i), 60)
            else:
                stem = 'join' if i == 4 else 'successor'
                owned.finite(stem + '-pop', [binaries['guard'], 'continuity-pop', '--home', directory.parent,
                                           '--guard-dir', root / f'v{i}/guard', '--input', root / f'{stem}-pop-request.json'], 60)
                want, got = read(root / f'{stem}-pop-expected.json'), read(root / f'{stem}-pop.stdout')
                need(all(got[k] == want[k] for k in ('public_key_hex', 'signature_hex')), 'RETAINED_NATIVE_LIVE_POP')
        phase(owned, root, 'preflight')
        save(root / 'prepared.json', {'build_id': build_id, 'profile': public['profile'], 'controller_sha256': digest(Path(__file__)),
                                      'source_revision': build['provenance']['source_revision'],
                                      'candidate_sha256': {s: digest(root / f'{s}.candidate') for s in ('original', 'register', 'enroll', 'bond', 'rotate')}})
    finally:
        save(root / 'preparation-cleanup.json', b01.cleanup(owned))


def public_tree(directory):
    result = {}
    for p in sorted(directory.rglob('*')):
        need(not p.is_symlink(), 'PUBLIC_NATIVE_TREE_NO_SYMLINK')
        if p.is_file():
            result[str(p.relative_to(directory))] = {'sha256': digest(p), 'mode': p.stat().st_mode & 0o777}
    return result


def transfer_native(root, source, target, height, archive_old=False):
    """Only stopped public native databases cross homes. Own custody is retained."""
    own = [root / f'v{target}/engine/config/priv_validator_key.json', root / f'v{target}/engine/data/priv_validator_state.json',
           root / f'v{target}/engine/config/node_key.json', root / f'v{target}/guard/journal.bin']
    custody = [digest(p) for p in own]
    rows = {}
    archive = root / f'v{target}/native-public-before-exclusion'
    if archive_old:
        archive.mkdir(mode=0o700)
    for name in ('blockstore.db', 'state.db', 'evidence.db'):
        src, dst = root / f'v{source}/engine/data' / name, root / f'v{target}/engine/data' / name
        if not src.exists():
            continue
        if archive_old and dst.exists():
            need(dst.is_dir() and not dst.is_symlink(), 'OWNED_ORIGINAL_PUBLIC_NATIVE_DATABASE')
            prior = public_tree(dst)
            dst.rename(archive / name)
            need(prior == public_tree(archive / name), 'ORIGINAL_PUBLIC_PREFIX_RETAINED')
        need(src.is_dir() and not dst.exists(), 'PRISTINE_PUBLIC_NATIVE_DESTINATION')
        before = public_tree(src)
        shutil.copytree(src, dst, symlinks=False)
        need(before == public_tree(src) == public_tree(dst), 'EXACT_STOPPED_PUBLIC_NATIVE_BYTES_MODES')
        rows[name] = before
    need('blockstore.db' in rows and 'state.db' in rows, 'COMPLETE_PUBLIC_NATIVE_CONTEXT')
    need(custody == [digest(p) for p in own], 'NO_PRIVATE_CUSTODY_TRANSFER')
    name = f'public-transfer-{target}-exclusion.json' if archive_old else f'public-transfer-{target}.json'
    save(root / name, {'source': source, 'target': target, 'height': height,
                                                 'public_databases': rows, 'private_custody_unchanged': True})


def run(root, build_id, review_path):
    prepared, review = read(root / 'prepared.json'), read(review_path)
    need(all(review.get(k) == prepared[k] for k in ('build_id', 'profile', 'controller_sha256', 'source_revision')), 'EXACT_REVIEWED_SELECTION')
    need(review.get('focused_checks') == review.get('independent_review') == 'PASS', 'OFFLINE_CHECKS_REVIEW_FIRST')
    need(build_id == prepared['build_id'] and root == ROOT, 'EXACT_ROOT_SELECTION')
    need(not (root / 'native-deadline.json').exists(), 'ONE_ROOT_ONE_LIVE_WINDOW')
    need(all(digest(root / f'{s}.candidate') == h for s, h in prepared['candidate_sha256'].items()), 'ORIGINAL_CANDIDATES_RETAINED')
    owned = b01.Owned(root, environment(root))
    nodes, public = read(root / 'network.json')['nodes'], read(root / 'public.json')
    result = {'status': 'FAIL', 'native_budget_seconds': 900, 'work_seconds': 780, 'cleanup_reserve_seconds': 120, 'cuts': []}
    started = time.monotonic()
    deadline, work_end = started + 900, started + 780
    save(root / 'native-deadline.json', {'root': str(root), 'build_id': build_id, 'started_monotonic': started,
                                       'deadline_monotonic': deadline, 'work_end_monotonic': work_end})
    apps, engines, active, generation = [], [], [], 0
    def budget(seconds):
        need(work_end - time.monotonic() >= seconds, 'REMAINING_COMPLETION_AND_CLEANUP_BUDGET')
    def command(i):
        writer = min(i, 4)
        args = [root / 'bin/node', '--dpos-authority-continuity', '--genesis', root / f'v{i}/engine/config/genesis.json',
                '--genesis-sha256', digest(root / 'engine-genesis.json'), '--config-hash', public['config_hash_hex'],
                '--native-helper', root / 'bin/helper', '--profile', root / 'profile', '--store', root / f'v{writer}/writer/db',
                '--identity', root / f'v{writer}/writer/identity', '--listen', nodes[i]['abci'], '--engine-rpc', nodes[i]['rpc'],
                '--reopen-native-history', root / 'history']
        if i >= 4:
            args += ['--financial-admission', root / 'admission.public']
        return args
    def launch(indices, bind=None):
        nonlocal apps, engines, active, generation
        budget(80)
        generation += 1
        active = list(indices)
        apps = [(f'app-{generation}-{i}', owned.spawn(f'app-{generation}-{i}', command(i))) for i in active]
        def application_ready():
            for i in active:
                host, port = nodes[i]['abci'].rsplit(':', 1)
                with socket.create_connection((host, int(port)), timeout=.2):
                    pass
                if not (root / f'v{i}/engine/config/cec-native-authority.json').exists():
                    return False
            return True
        s11.wait_until(work_end, [p for _, p in apps], application_ready, 'APPLICATION_PROJECTIONS')
        if bind is not None:
            owned.finite(f'bind-new-{bind}', original(root, 'bind', bind), min(45, work_end-time.monotonic()))
        engines = [(f'engine-create-{generation}-{i}', owned.spawn(f'engine-create-{generation}-{i}', original(root, 'start', i))) for i in active]
        def native_rpc_ready():
            return all('sync_info' in s11.bounded_rpc(nodes[i], '/status', work_end)[1] for i in active)
        s11.wait_until(work_end, [p for _,p in apps+engines], native_rpc_ready, 'ALL_NATIVE_RPC_READY')
    def tip():
        return min(int(s11.bounded_rpc(nodes[i], '/status', work_end)[1]['sync_info']['latest_block_height']) for i in active)
    def wait(height):
        s11.wait_until(work_end, [p for _, p in apps + engines], lambda: tip() >= height, f'NATIVE_HEIGHT_{height}')
    def capture(height):
        for h in range(1, height+1):
            for kind in ('block', 'commit', 'validators'):
                path = root / f'history/{kind}-{h}.json'
                if not path.exists():
                    raw, _ = s11.bounded_rpc(nodes[active[0]], f'/{kind}?height={h}&per_page=100', work_end)
                    put(path, raw)
        path = root / f'history/validators-{height+1}.json'
        if not path.exists():
            raw, _ = s11.bounded_rpc(nodes[active[0]], f'/validators?height={height+1}&per_page=100', work_end)
            put(path, raw)
    def stop(label):
        nonlocal apps, engines
        budget(70)
        height = tip()
        capture(height)
        native = s11.stop_native(engines, apps, min(work_end, time.monotonic()+45))
        projections = [read(root / f'v{i}/engine/config/cec-native-authority.json') for i in active]
        need(all(p['height'] == height for p in projections), 'EXACT_STOPPED_APPLICATION_NATIVE_FLOOR')
        app_stops = s11.stop_apps(apps, min(work_end, time.monotonic()+45))
        result['cuts'].append({'label': label, 'height': height, 'native': native, 'applications': app_stops})
        apps, engines = [], []
        return height
    def finite_phase(name, minimum=80):
        budget(minimum)
        phase(owned, root, name, min(300, work_end-time.monotonic()))
    def submit(stems):
        budget(40)
        for stem in stems:
            raw, response = s11.bounded_rpc(nodes[active[0]], '/broadcast_tx_sync?tx=0x'+(root/f'{stem}.entry').read_bytes().hex(), work_end)
            put(root / f'{stem}-submission.json', raw)
            need(int(response['code']) == 0, 'EXACT_GUARDED_ENTRY_ADMISSION_'+stem)
        pending = {stem: (root/f'{stem}.entry').read_bytes() for stem in stems}
        seen, scanned = {}, 0
        while pending:
            current = tip()
            for h in range(scanned+1,current+1):
                _, block = s11.bounded_rpc(nodes[active[0]], f'/block?height={h}', work_end)
                entries = [base64.b64decode(tx,validate=True) for tx in block['block']['data'].get('txs') or []]
                for stem, entry in list(pending.items()):
                    if entry in entries:
                        need(entries.count(entry) == 1, 'EXACTLY_ONE_'+stem)
                        seen[stem] = h
                        del pending[stem]
                scanned = h
            need(time.monotonic() < work_end, 'EXACT_ENTRY_INCLUSION_BUDGET')
            if pending:
                time.sleep(.1)
        save(root / ('inclusion-'+'-'.join(stems)+'.json'), seen)
        return seen
    def old_key_refusal(height):
        budget(60)
        refusal_started = time.monotonic()
        refusal_end = min(work_end, refusal_started+45)
        protected = [root / 'v4/engine/config/priv_validator_key.json', root / 'v4/engine/data/priv_validator_state.json',
                     root / 'v4/engine/config/node_key.json', root / 'v4/guard/journal.bin', root / 'v4/engine/config/config.toml']
        before = [digest(p) for p in protected]
        transfer_native(root, 5, 4, height, archive_old=True)
        app = owned.spawn('app-old-key-refusal', command(4))
        try:
            def ready():
                projection = root / 'v4/engine/config/cec-native-authority.json'
                if not projection.exists() or read(projection)['height'] != height:
                    return False
                host, port = nodes[4]['abci'].rsplit(':', 1)
                with socket.create_connection((host, int(port)), timeout=.2):
                    pass
                return True
            s11.wait_until(refusal_end, [app], ready, 'CURRENT_AUTHENTICATED_OLD_KEY_APPLICATION')
            rejected = owned.spawn('rejected-old-key-start', original(root, 'start', 4))
            code = rejected.wait(timeout=max(.01, refusal_end-time.monotonic()))
            need(code != 0, 'OLD_KEY_START_MUST_REFUSE')
            error = (root / 'rejected-old-key-start.stderr').read_text()
            need('B03_INELIGIBLE_IDENTITY: authenticated effective native exclusion' in error, 'EXACT_AUTHENTICATED_OLD_KEY_REFUSAL')
            need(before == [digest(p) for p in protected], 'NO_OLD_KEY_PRIVATE_PREPARE_COMMIT_OR_RESET')
            save(root / 'old-key-refusal.json', {'status': 'PASS_AUTHENTICATED_EFFECTIVE_EXCLUSION', 'height': height,
                                               'exit_code': code, 'private_bytes_unchanged': True,
                                               'elapsed_seconds': time.monotonic()-refusal_started, 'budget_seconds': 45})
        finally:
            if app.poll() is None:
                s11.stop_apps([('app-old-key-refusal', app)], refusal_end)
        need(time.monotonic() <= refusal_end, 'OLD_KEY_REFUSAL_TOTAL_45_SECONDS')
    def authenticate_contribution(height, index, parent):
        budget(15)
        _, response = s11.bounded_rpc(nodes[active[0]], f'/commit?height={height}', work_end)
        _, authority = s11.bounded_rpc(nodes[active[0]], f'/validators?height={height}&per_page=100', work_end)
        rows = authority['validators']
        need(int(authority['total']) == len(rows), 'COMPLETE_EFFECTIVE_NATIVE_SET')
        powers = {v['address'].lower(): int(v['voting_power']) for v in rows}
        address = hashlib.sha256(bytes.fromhex(nodes[index]['public_key_hex'])).digest()[:20].hex()
        signed = [v['validator_address'].lower() for v in response['signed_header']['commit']['signatures'] if int(v['block_id_flag']) == 2]
        need(address in signed and len(set(signed)) == len(signed), 'ACTUAL_ENROLLED_OR_SUCCESSOR_COMMIT_CONTRIBUTION')
        need(set(signed) <= set(powers) and 3*sum(powers[v] for v in signed) > 2*sum(powers.values()), 'EXACT_WEIGHTED_NATIVE_QUORUM')
        need(3*(sum(powers.values())-powers[address]) <= 2*sum(powers.values()), 'SELECTED_NEW_KEY_NECESSARY')
        label = dict((i, row[0]) for i,row in zip(active,engines))[index]
        records = s08.trace_records(root, label, 'CEC_OPERATIONAL_ENTRY_FIRST_SIGN')
        need(len(records) == 1 and int(records[0]['sign_height']) == height and int(records[0]['parent_height']) == parent, 'EXACT_FIRST_ELIGIBLE_SIGNATURE_FLOOR')
        save(root / f'contribution-{height}.json', {'height': height, 'public_key_hex': nodes[index]['public_key_hex'],
                                                  'power': powers[address], 'total': sum(powers.values()),
                                                  'necessary': True, 'first_sign': records[0], 'signed_addresses': signed})
    try:
        launch(range(4))
        submit(['register'])
        first_stop = stop('registered-before-funding')
        need(first_stop <= 3, 'PRE_H5_FUNDING_HEADROOM')
        finite_phase('enroll')
        launch(range(4))
        inclusion = submit(['enroll', 'bond'])
        need(max(inclusion.values()) <= 5, 'FIRST_H5_FUNDED_SELECTION')
        wait(6)
        need(stop('member-E-minus-one') == 6, 'EXACT_FIRST_JOIN_FLOOR')
        save(root / 'anchor-request-6.json', {'height': 6})
        finite_phase('anchor-6')
        finite_phase('join-transfer')
        transfer_native(root, 3, 4, 6)
        launch(range(5), 4)
        wait(8)
        authenticate_contribution(7, 4, 6)
        need(stop('rotate-under-effective-member') <= 9, 'SECOND_H10_ROTATION_HEADROOM')
        finite_phase('rotate')
        launch(range(5))
        inclusion = submit(['rotate'])
        need(inclusion['rotate'] <= 10, 'SECOND_H10_KEY_SELECTION')
        wait(11)
        need(stop('successor-E-minus-one') == 11, 'EXACT_SUCCESSOR_JOIN_FLOOR')
        save(root / 'anchor-request-11.json', {'height': 11})
        finite_phase('anchor-11')
        finite_phase('key-transfer')
        transfer_native(root, 4, 5, 11)
        launch([0, 1, 2, 3, 5], 5)
        wait(13)
        authenticate_contribution(12, 5, 11)
        stop('successor-authenticated-before-original-completion')
        finite_phase('complete')
        launch([0, 1, 2, 3, 5])
        included = submit(['original'])['original']
        wait(included+1)
        final_height = included
        stopped_height = stop('final-named-checkpoint')
        old_key_refusal(stopped_height)
        save(root / 'selection.json', {'member_E': 7, 'key_E': 12, 'final_height': final_height,
                                       'original_inclusion': included, 'signed_follow': included+1})
        result.update(status='PASS_NATIVE_ACTIONS_PENDING_STOPPED_REPLAY', final_height=final_height,
                      first_member_key=nodes[4]['public_key_hex'], successor_key=nodes[5]['public_key_hex'])
    except BaseException as error:
        result['error'] = f'{type(error).__name__}: {error}'
        raise
    finally:
        result['cleanup'] = b01.cleanup(owned, deadline)
        result['all_reaped'] = all(r['group_empty'] for r in result['cleanup'])
        result['elapsed_seconds'] = time.monotonic()-started
        result['within_900s'] = result['elapsed_seconds'] <= 900
        if not result['all_reaped'] or not result['within_900s'] or any(r['forced'] for r in result['cleanup']):
            result['status'] = 'FAIL_CLEANUP'
        result['commands'] = owned.records
        save(root / 'result.json', result)


def collect(root):
    result = read(root / 'result.json')
    need(result['all_reaped'] and result['within_900s'], 'ORIGINAL_CASE_STOPPED')
    owned = b01.Owned(root, environment(root))
    try:
        phase(owned, root, 'replay', 300)
    finally:
        save(root / 'collection-cleanup.json', b01.cleanup(owned))


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-build', required=True)
    parser.add_argument('--root', required=True, type=Path)
    parser.add_argument('--phase', choices=('prepare', 'run', 'collect'), required=True)
    parser.add_argument('--review', type=Path)
    args = parser.parse_args()
    store, build_id, build = preflight(args.artifact_build)
    need(args.root == ROOT, 'EXACT_AUTHORIZED_ROOT')
    if args.phase == 'prepare':
        prepare(args.root, store, build_id, build)
    elif args.phase == 'run':
        need(args.review is not None, 'REVIEWED_SELECTION_REQUIRED')
        run(args.root, build_id, args.review)
    else:
        collect(args.root)


if __name__ == '__main__':
    main()
