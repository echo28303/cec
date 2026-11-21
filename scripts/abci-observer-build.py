#!/usr/bin/env python3
"""Build the read-only native observer inside the exact corrected engine module.

--record-reviewed-build explicitly records a changed reviewed legacy helper.
S06 uses --isolated --s06-known-subset --candidate-lock below .local. S04 uses
--isolated --swaps-s04-fixed-four --candidate-lock there instead. S07 uses
--isolated --s07-evidence --candidate-lock and also builds its test-only fixture.
S08 removal uses --isolated --s08-emergency-removal --candidate-lock with the
same original-key subset protocol and a fresh matched lock.
S08 composition uses --isolated --s08-rotation-removal --candidate-lock with
the existing keyed rotation protocol and a fresh matched lock.
S08 operational entry uses --isolated --s08-operational-entry --candidate-lock
for the keyed live and retained replay capability. B01 uses
--isolated --b01-native-lifecycle --candidate-lock for its exact closed lifecycle capability.
These selections leave the original lock and executable untouched for review.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time
import uuid

from cec_resource_policy import _default_support, load_policy, require_fixed_budget, cpu_envelope, apply_cpu_envelope

ROOT = Path(__file__).resolve().parents[1]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument('--record-reviewed-build', action='store_true')
    parser.add_argument('--isolated', action='store_true',
                        help='create fresh checkout-local evidence and executable, without support writes')
    parser.add_argument('--test-filter', default='.',
                        help='Go test selection for the changed observer contract; recorded in command evidence')
    parser.add_argument('--evidence-root', type=Path,
                        help='place the fresh build directory below this canonical checkout .local directory')
    parser.add_argument('--shared-build-root', type=Path,
                        help="reuse this reviewed checkout root's pinned Go toolchain and compatible caches")
    parser.add_argument('--swaps-s18', action='store_true',
                        help='build the closed S18 fixed-four power-transition live and retained verifier')
    parser.add_argument('--s06-known-subset', action='store_true',
                        help='build the separately reviewed S06 known-subset execution capability')
    parser.add_argument('--swaps-s04-fixed-four', action='store_true',
                        help='build the separately reviewed S04 fixed-four execution selection')
    parser.add_argument('--s07-evidence', action='store_true',
                        help='build the DEVELOPMENT-only S07 signed evidence verifier')
    parser.add_argument('--s08-rotation', action='store_true', help='build the closed offline S08 rotation verifier')
    parser.add_argument('--s08-emergency-removal', action='store_true',
                        help='build the closed offline S08 emergency-removal subset verifier')
    parser.add_argument('--s08-rotation-removal', action='store_true',
                        help='build the closed offline S08 composed rotation/removal verifier')
    parser.add_argument('--s08-operational-entry', action='store_true',
                        help='build the closed S08-P6 keyed live and retained verifier')
    parser.add_argument('--dpos-s01-candidate', action='store_true', help='build the inactive S01 synthetic candidate observer role')
    parser.add_argument('--dpos-s02-candidate', action='store_true', help='build the inactive S02 synthetic candidate observer role')
    parser.add_argument('--b10-a8-live-membership', action='store_true', help='build the distinct A8 live-membership observer role')
    parser.add_argument('--b10-a7-live-local', action='store_true', help='build the distinct A7 live-local observer role')
    parser.add_argument('--b10-retained-frontier-admission', action='store_true', help='build the distinct inactive A6 V2 retained-frontier normal observer role')
    parser.add_argument('--b10-retained-admission', action='store_true', help='build the distinct inactive A1 retained-history normal observer role')
    parser.add_argument('--b10-lifetime-admission', action='store_true', help='build the distinct inactive B10-P7 finite lifetime normal observer role')
    parser.add_argument('--b10-integrated-admission', action='store_true', help='build the distinct inactive B10-P6 integrated normal observer role')
    parser.add_argument('--b10-swap-admission', action='store_true', help='build the distinct B10-P5 normal native Swap admission role')
    parser.add_argument('--b10-conditional-admission', action='store_true', help='build the distinct B10-P4 normal conditional fee admission role')
    parser.add_argument('--b10-supply-vesting-admission-f1', action='store_true', help='build the distinct fresh B10-P3 F1 normal supply/vesting admission role')
    parser.add_argument('--b10-supply-vesting-admission', action='store_true', help='build the distinct B10-P3 normal supply/vesting admission role')
    parser.add_argument('--b10-owner-admission', action='store_true', help='build the distinct B10-P2 normal owner admission role')
    parser.add_argument('--b10-admission', action='store_true', help='build the exact B10 normal admission and signed-history role')
    parser.add_argument('--b09-participation', action='store_true', help='build the read-only B09 canonical participation diagnostic role')
    parser.add_argument('--b03-authority-continuity', action='store_true', help='build matched B03 dynamic keyed native verifier')
    parser.add_argument('--b01-native-lifecycle', action='store_true',
                        help='build the closed B01 keyed native lifecycle live and retained verifier')
    parser.add_argument('--candidate-lock', type=Path,
                        help='write a new private candidate lock; never replace the original public lock')
    args = parser.parse_args()
    authority_continuity = args.b03_authority_continuity or args.b09_participation or args.b10_admission or args.b10_owner_admission or args.b10_supply_vesting_admission or args.b10_supply_vesting_admission_f1 or args.b10_conditional_admission or args.b10_swap_admission or args.b10_integrated_admission or args.b10_lifetime_admission or args.b10_retained_admission or args.b10_retained_frontier_admission or args.b10_a7_live_local or args.b10_a8_live_membership or args.dpos_s01_candidate or args.dpos_s02_candidate
    fixture_support = authority_continuity or args.swaps_s18
    candidate_lock = None
    capabilities = (
        args.swaps_s18, args.s06_known_subset, args.swaps_s04_fixed_four, args.s07_evidence,
        args.s08_rotation, args.s08_emergency_removal, args.s08_rotation_removal,
        args.s08_operational_entry, args.b01_native_lifecycle, args.b03_authority_continuity, args.b09_participation, args.b10_admission, args.b10_owner_admission, args.b10_supply_vesting_admission, args.b10_supply_vesting_admission_f1, args.b10_conditional_admission, args.b10_swap_admission, args.b10_integrated_admission, args.b10_lifetime_admission, args.b10_retained_admission, args.b10_retained_frontier_admission, args.b10_a7_live_local, args.b10_a8_live_membership, args.dpos_s01_candidate,
        args.dpos_s02_candidate,
    )
    if any(capabilities) or args.candidate_lock is not None:
        if (sum(capabilities) != 1
                or args.candidate_lock is None or not args.isolated or args.record_reviewed_build):
            parser.error('one selected capability requires --isolated --candidate-lock and forbids --record-reviewed-build')
        candidate_lock = args.candidate_lock.absolute()
        local = (ROOT / '.local').resolve(strict=True)
        if (candidate_lock.exists() or candidate_lock.is_symlink()
                or not candidate_lock.parent.resolve().is_relative_to(local)):
            parser.error('candidate lock must be a fresh file below checkout .local')
    selected_evidence_root = None
    if args.evidence_root is not None:
        if not args.isolated:
            parser.error('--evidence-root requires --isolated')
        selected_evidence_root = args.evidence_root.absolute()
        local = (ROOT / '.local').resolve(strict=True)
        if (selected_evidence_root.resolve() != selected_evidence_root
                or selected_evidence_root == local
                or not selected_evidence_root.is_relative_to(local)
                or selected_evidence_root.exists() and not selected_evidence_root.is_dir()):
            parser.error('evidence root must be a canonical directory strictly below checkout .local')
    if args.b10_lifetime_admission:
        primary = Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p7/lifetime-01')
        if (selected_evidence_root is None
                or not selected_evidence_root.is_relative_to(primary)
                or candidate_lock.parent.resolve() / candidate_lock.name != candidate_lock
                or not candidate_lock.is_relative_to(primary)):
            parser.error('P7 evidence and candidate lock must stay inside the exact lifetime-01 primary')
    original_lock_path = ROOT / 'artifacts/abci-observer-lock.json'
    original_lock_bytes = original_lock_path.read_bytes() if candidate_lock is not None else b''
    original_lock = json.loads(original_lock_bytes) if candidate_lock is not None else {}
    if candidate_lock is not None and (original_lock.get('schema') != 'cec-native-observer-build-v1'
            or original_lock.get('status') != 'VERIFIED_LOCAL_BUILD'
            or original_lock.get('binary_sha256') != '339586ba735a69e781ff08882cded4779832d66cd61219497a4db27cc127418d'):
        parser.error('original observer contract does not match the reviewed pin')
    policy = load_policy()
    require_fixed_budget(policy, go_package_jobs=2, go_cpu_threads=2)
    envelope = cpu_envelope(policy)
    apply_cpu_envelope(envelope, policy)
    engine_lock_path = ROOT / 'artifacts/abci-engine-lock.json'
    engine_lock = json.loads(engine_lock_path.read_text())
    support = _default_support()
    source = support / 'upstream/cometbft-v0.38.26-cec-reference'
    source_files = [ROOT / 'tools/engine-observer' / name for name in [
        'main.go', 'main_test.go', 'llwr_suffix_test.go', 'llwr_history_fixture_test.go', 'llwr_competing_prefix_test.go', 'consensus_time_test.go']]
    if (args.s07_evidence or args.s08_rotation or args.s08_emergency_removal
            or args.s08_rotation_removal or args.s08_operational_entry
            or args.b01_native_lifecycle or fixture_support):
        # The shared fixture dispatches to handlers across this Go package.
        # Build its real package closure; a hand-maintained subset silently
        # goes stale when a handler gains a reference to another test helper.
        source_files = [ROOT / 'tools/engine-observer/main.go',
                        *sorted((ROOT / 'tools/engine-observer').glob('*_test.go'))]
    source_hashes = {str(path.relative_to(ROOT)): sha(path) for path in source_files}
    # The signed 8192 fixture test explicitly skips without its exact compiled
    # fixture driver. That qualification runs separately with recorded pins.
    selected = engine_lock['engine']
    for name, field in [('go.mod', 'go_mod_sha256'), ('go.sum', 'go_sum_sha256')]:
        if sha(source / name) != selected[field]:
            raise RuntimeError('native module lock mismatch; rebuild pinned engine first')
    actual_commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=source, text=True).strip()
    if actual_commit != selected['commit']:
        raise RuntimeError('native engine source commit mismatch')
    changes = subprocess.check_output(['git', 'status', '--porcelain'], cwd=source, text=True)
    if sorted(line[3:] for line in changes.splitlines()) != ['go.mod', 'go.sum']:
        raise RuntimeError('unexpected native source changes')
    build_root = args.shared_build_root.resolve(strict=True) if args.shared_build_root else ROOT
    go = build_root / '.local/toolchains' / engine_lock['go_toolchain']['version'] / 'go/bin/go'
    if sha(go) != engine_lock['go_toolchain']['bin_go_sha256']:
        raise RuntimeError('Go executable checksum mismatch')
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S') + '-' + uuid.uuid4().hex[:8]
    evidence_root = selected_evidence_root or (ROOT / '.local/observer-builds' if args.isolated else support / 'evidence/p3-abci')
    evidence = evidence_root / ('observer-build-' + stamp)
    evidence.mkdir(parents=True)
    (evidence / "cpu-envelope.json").write_text(json.dumps(envelope, indent=2) + "\n")
    (evidence / 'resource-policy.json').write_text(json.dumps(policy, indent=2) + '\n')
    environment = os.environ.copy()
    environment.update(GOTOOLCHAIN='local', GOMAXPROCS='2',
                       GOPATH=str(build_root / '.local/go-mod'), GOCACHE=str(build_root / '.local/go-cache'))
    (evidence / "cpu-envelope.json").write_text(json.dumps(envelope, indent=2) + "\n")
    records = []

    def run(name, arguments, timeout=300):
        started = time.monotonic()
        with (evidence / (name + '.log')).open('wb') as log:
            process = subprocess.Popen(arguments, cwd=source, env=environment, stdout=log, stderr=subprocess.STDOUT)
            record = {'name': name, 'argv': arguments, 'cwd': str(source), 'pid': process.pid,
                      'state': 'RUNNING', 'GOTOOLCHAIN': 'local', 'GOMAXPROCS': 2}
            records.append(record)
            (evidence / 'commands.json').write_text(json.dumps(records, indent=2) + '\n')
            try:
                code = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                process.kill()
                code = process.wait()
                record['timed_out'] = True
        record.update(state='TERMINAL', exit_code=code, elapsed_seconds=time.monotonic() - started,
                      log_sha256=sha(evidence / (name + '.log')))
        (evidence / 'commands.json').write_text(json.dumps(records, indent=2) + '\n')
        if code:
            raise RuntimeError(f'{name} failed; inspect {evidence}')

    output = evidence / 'cec-engine-observer' if args.isolated else ROOT / '.local/bin/cec-engine-observer'
    output.parent.mkdir(parents=True, exist_ok=True)
    run('module-verify', [str(go), 'mod', 'verify'])
    run('native-tests', [str(go), 'test', '-v', '-p', '2', '-mod=readonly', '-count=1', '-timeout=60s', '-run', args.test_filter,
                         *map(str, source_files)])
    run('native-build', [str(go), 'build', '-p', '2', '-trimpath', '-mod=readonly', '-o', str(output), str(source_files[0])])
    if args.s07_evidence or args.s08_rotation or args.s08_emergency_removal or args.s08_rotation_removal or args.b01_native_lifecycle or fixture_support:
        run('fixture-build', [str(go), 'test', '-c', '-p', '2', '-trimpath', '-mod=readonly',
                              '-o', str(evidence / 's07-fixture'), *map(str, source_files)])
    if source_hashes != {str(path.relative_to(ROOT)): sha(path) for path in source_files}:
        raise RuntimeError('observer source changed during build')
    lock = {'schema': 'cec-native-observer-build-v1', 'replay_protocol': 'cec-native-observer-frames-v2',
            'status': 'VERIFIED_LOCAL_BUILD',
            'engine_lock_sha256': sha(engine_lock_path), 'engine_commit': selected['commit'],
            'engine_go_mod_sha256': selected['go_mod_sha256'], 'engine_go_sum_sha256': selected['go_sum_sha256'],
            'go_toolchain': engine_lock['go_toolchain'],
            'sources_sha256': source_hashes,
            'binary_sha256': sha(output), 'build_flags': ['-p', '2', '-trimpath', '-mod=readonly'],
            'GOTOOLCHAIN': 'local'}
    lock_path = original_lock_path
    if candidate_lock is not None:
        lock.update(original_observer_binary_sha256=original_lock['binary_sha256'],
                    capability=('cec-swaps-s18-local-v1' if args.swaps_s18 else
                                'cec-dpos-s02-candidate-v1' if args.dpos_s02_candidate else
                                'cec-dpos-s01-candidate-v1' if args.dpos_s01_candidate else
                                'cec-dpos-b10-a8-live-membership-v1' if args.b10_a8_live_membership else
                                'cec-dpos-b10-a7-live-local-v1' if args.b10_a7_live_local else
                                'cec-dpos-b10-retained-frontier-admission-v2' if args.b10_retained_frontier_admission else
                                'cec-dpos-b10-retained-admission-v1' if args.b10_retained_admission else
                                'cec-dpos-b10-lifetime-admission-v1' if args.b10_lifetime_admission else
                                'cec-dpos-b10-integrated-admission-v1' if args.b10_integrated_admission else
                                'cec-dpos-b10-swap-admission-v1' if args.b10_swap_admission else
                                'cec-dpos-b10-conditional-admission-v1' if args.b10_conditional_admission else
                                'cec-dpos-b10-supply-vesting-admission-f1-v1' if args.b10_supply_vesting_admission_f1 else
                                'cec-dpos-b10-supply-vesting-admission-v1' if args.b10_supply_vesting_admission else
                                'cec-dpos-b10-owner-admission-v1' if args.b10_owner_admission else
                                'cec-dpos-b10-admission-v1' if args.b10_admission else
                                'cec-dpos-b09-participation-v1' if args.b09_participation else
                                'cec-dpos-b03-authority-continuity-v1' if args.b03_authority_continuity else
                                'cec-dpos-b01-native-lifecycle-v1' if args.b01_native_lifecycle else
                                'cec-dpos-s08-operational-entry-v1' if args.s08_operational_entry else
                                'cec-dpos-s08-rotation-v1' if args.s08_rotation or args.s08_rotation_removal else
                                'cec-dpos-s07-evidence-v1' if args.s07_evidence or args.s08_emergency_removal else
                                'cec-swaps-s04-fixed-four-v1' if args.swaps_s04_fixed_four else
                                'cec-dpos-s06-known-subset-v1'))
        if lock_path.read_bytes() != original_lock_bytes:
            raise RuntimeError('original observer lock changed during candidate build')
        candidate_lock.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Exclusive creation leaves both an old candidate and the global lock intact.
        descriptor = os.open(candidate_lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, 'w') as stream:
            stream.write(json.dumps(lock, indent=2) + '\n')
            stream.flush()
            os.fsync(stream.fileno())
    elif args.record_reviewed_build:
        lock_path.write_text(json.dumps(lock, indent=2) + '\n')
    elif not lock_path.exists() or json.loads(lock_path.read_text()) != lock:
        raise RuntimeError('observer build differs from reviewed public lock; inspect before recording')
    (evidence / 'resolved-lock.json').write_text(json.dumps(lock, indent=2) + '\n')
    result = {'status': 'PASS', 'binary': str(output), 'binary_sha256': lock['binary_sha256'], 'evidence': str(evidence)}
    if candidate_lock is not None:
        result.update(candidate_lock=str(candidate_lock), capability=lock['capability'])
    print(json.dumps(result))


if __name__ == '__main__':
    main()
