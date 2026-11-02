#!/usr/bin/env python3
"""Fresh earlier-kit pending Reserve recovery and recovered-owner realization."""
from __future__ import annotations
import argparse
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time

CHECKOUT = Path(__file__).resolve().parents[1]
ROOT = CHECKOUT / '.local/CEC-DPoS/S05-P10/run-02'


def module(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    value = importlib.util.module_from_spec(spec)
    sys.modules[name] = value
    loader.exec_module(value)
    return value


prior = module('p10_reserve_accounting', CHECKOUT / 'scripts/dpos-p9.py')
shared, base = prior.shared, prior.base
need, read, save, put = shared.need, shared.read, shared.save, shared.put
BUDGETS = {**prior.BUDGETS, 'controller_seconds': 10800,
           'checkpoint_interval_ms': 6000, 'restore_seconds': 7200}
MAX_CAPTURES = prior.MAX_CAPTURES


def binding(profile, identities, workers):
    return dict(capacity_id_hex=profile['dpos_i5_local_profile_hex'],
                owners=[dict(owner='o', owner_key_hex=identities['owners']['operator'],
                             owner_root=str(ROOT / 'w/operator'), endpoint_root=str(ROOT / 'p'))],
                restored_owner_root=str(ROOT / 'restored/operator'),
                workers={role: {**workers[role], 'abi': abi} for role, abi in shared.ABIS.items()})


def plan(profile, identities, workers):
    value = base.plan(profile, identities)
    value['dpos_p10'] = value.pop('dpos_p3')
    value['dpos_p10'].update(local_profile_hex=profile['dpos_p10_local_profile_hex'],
                            protocol_minimum=1, trust_seconds=3000,
                            evidence_seconds=3600, unbonding_seconds=4200)
    value['local']['checkpoint_interval_ms'] = BUDGETS['checkpoint_interval_ms']
    value['dpos_p10_binding'] = binding(profile, identities, workers)
    return value


def preflight(args, lab, artifacts):
    need(CHECKOUT == Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source'), 'EXACT_P10_CHECKOUT')
    need(not ROOT.exists(), 'FRESH_FIXTURE_REQUIRED_NO_AUTOMATIC_RETRY')
    store = artifacts.Store(create=False)
    build_id, build = store.select(args.artifact_build)
    worker_id, worker_build = store.select(args.worker_build)
    need(set(build['roles']) == shared.RUNTIME_ROLES and set(worker_build['roles']) == set(shared.ABIS),
         'EXACT_PINNED_ROLE_SETS')
    shared.check_entrypoints(worker_build, shared.WORKER_ENTRYPOINTS)
    shared.check_entrypoints(build, dict(node='cec-node', wallet='cec-wallet', generator='cec-lab'))
    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=CHECKOUT, text=True).strip()
    for selected in (build, worker_build):
        need(selected['provenance']['source_revision'] == revision
             and selected['provenance']['source_dirty'] is False, 'SOURCE_BOUND_CLEAN_ROLES')
    need(not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=no'], cwd=CHECKOUT),
         'COMMITTED_SOURCE_REQUIRED')
    for role, path in [('driver', CHECKOUT / 'scripts/cec-lab'),
                       ('artifact_helper', CHECKOUT / 'scripts/cec_artifacts.py')]:
        need(lab.digest(path) == build['roles'][role]['sha256'], 'FROZEN_DRIVER_BINDING')
    _, guard = lab.reference_guard_candidate(args.engine_guard_candidate, dpos_p10=True)
    need(guard['binary_sha256'] == build['roles']['engine_guard']['sha256'], 'P10_GUARD_BUILD_BINDING')
    generator = store.object(build['roles']['generator']['sha256'])
    profile, _, _ = lab.reference_profile_identity(generator, build['roles']['generator']['sha256'])
    workers = {role: dict(path=str(store.object(row['sha256'])), sha256_hex=row['sha256'])
               for role, row in worker_build['roles'].items()}
    identities = dict(owners={name: f'{i:064x}' for i, name in enumerate(
        ('alice', 'bob', 'carol', 'dave', 'reserve', 'operator'), 1)},
        admission_key_hex='d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')
    with tempfile.TemporaryDirectory(prefix='cec-p10-plan-') as temporary:
        path = Path(temporary) / 'plan.json'
        raw = base.encoded(plan(profile, identities, workers))
        put(path, raw)
        normalized, _ = lab.validated_local_plan(generator, build['roles']['generator']['sha256'], path, raw)
    subprocess.run(['bwrap', '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc',
                    '--unshare-user', '--die-with-parent', '/usr/bin/true'],
                   check=True, capture_output=True, timeout=30)
    return dict(schema='cec-dpos-s05-p10-preflight-v1', source_revision=revision,
                artifact_build=build_id, worker_build=worker_id,
                controller_sha256=lab.digest(Path(__file__)),
                shared_journey_sha256=lab.digest(CHECKOUT / 'scripts/dpos-p7.py'),
                reserve_accounting_sha256=lab.digest(CHECKOUT / 'scripts/dpos-p9.py'),
                normalized_template_sha256=hashlib.sha256(base.encoded(normalized)).hexdigest(),
                profile=profile, budgets=BUDGETS, capacity=lab.capacity_report(normalized),
                max_capture_commands=MAX_CAPTURES, native_started=False), store, build, workers


class Journey(shared.Journey):
    root = ROOT
    budgets = BUDGETS
    profile = 'p10'
    max_operations = MAX_CAPTURES + 1

    def __init__(self, *args):
        super().__init__(*args)
        self.lost = False

    def clock(self):
        if self.clock_origin is None:
            return super().clock()
        now = int(time.time())
        prior_clock = int.from_bytes((ROOT / 'clock').read_bytes(), 'big')
        need(self.clock_origin <= prior_clock <= now < self.clock_origin + self.budgets['funded_seconds'] - 1,
             'REAL_ORIGINAL_FUNDED_CLOCK')
        # Keep one inode visible in the restore mount while advancing actual UTC.
        with (ROOT / 'clock').open('r+b', buffering=0) as stream:
            need(os.pwrite(stream.fileno(), now.to_bytes(8, 'big'), 0) == 8, 'COMPLETE_PROVIDER_CLOCK')
            os.fsync(stream.fileno())
        if self.provider is not None:
            need(self.provider.poll() is None, 'OWNED_PROVIDER_TERMINATED')

    def sandbox(self, argv, stale_request=False):
        args = ['bwrap', '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc',
                '--unshare-user', '--die-with-parent', '--tmpfs', '/tmp',
                '--perms', '0700', '--tmpfs', str(ROOT),
                '--perms', '0700', '--dir', str(ROOT / 'native'),
                '--perms', '0700', '--dir', str(ROOT / 'native/bin'),
                '--perms', '0700', '--dir', str(ROOT / 'saved-recovery')]
        for name in ('manifest.json', 'engine-genesis.json', 'pndr-local-authorization.json', 'profile'):
            path = ROOT / 'native' / name
            args += ['--ro-bind', str(path), str(path)]
        for role in ('wallet', 'helper'):
            path = Path(self.roles[role]['path'])
            need(path.parent == ROOT / 'native/bin', 'EXACT_ALLOWED_NATIVE_TOOL')
            args += ['--ro-bind', str(path), str(path)]
        for name in ('runtime.json', 'saved-recovery/operator-original-kit',
                     'saved-recovery/operator-trust.json', 'clock', 'original-owner-offline.json'):
            path = ROOT / name
            args += ['--ro-bind', str(path), str(path)]
        for name in ('p', 'restored', 'recovery', 'restore-control'):
            path = ROOT / name
            args += ['--bind', str(path), str(path)]
        if stale_request:
            path = ROOT / 'saved-stale-writer-request'
            args += ['--ro-bind', str(path), str(path)]
        return args + list(map(str, argv))

    def phase(self, stage='command', command=None, height=None):
        if not self.lost and stage != 'save-stale-writer':
            return super().phase(stage, command, height)
        if stage in ('command', 'status', 'terminal', 'reopen'):
            stage = 'restored-' + stage
        if stage in ('restore', 'restore-fence', 'restore-resume', 'restore-imported-fence', 'save-stale-writer', 'check-stale-writer'):
            need(command is None and height is None, 'NO_RECOVERY_SELECTOR')
            request = {}
        else:
            if height is None:
                height, _ = self.prefix()
            request = dict(height=height, command=command)
        self.serial += 1
        (ROOT / 'restore-control').mkdir(mode=0o700, exist_ok=True)
        source = ROOT / f'restore-control/{self.serial}-{stage}-input.json'
        target = ROOT / f'restore-control/{self.serial}-{stage}-output.json'
        save(source, request)
        argv = [self.roles['wallet']['path'], 'dpos-p10-journey', stage, source, target]
        if self.lost:
            argv = self.sandbox(argv, stale_request=stage == 'check-stale-writer')
        self.call(stage, argv, self.budgets['restore_seconds'] if stage.startswith('restore')
                  else self.budgets['phase_seconds'])
        return read(target)

    def lose_device(self, pending):
        need(pending['claims'] == [] and all(c['action'] == 11 for c in pending['candidates']),
             'NO_PRELOSS_REALIZATION_OPENING_OR_PROOF')
        for name in ('restored', 'recovery', 'restore-control'):
            (ROOT / name).mkdir(mode=0o700, exist_ok=True)
        need(not (ROOT / 'restored/operator').exists(), 'ABSENT_RESTORE_DESTINATION')
        lost = [ROOT / name for name in ('w', 'history', 'handover-history')]
        # Original owner tools are one-shot processes. No live owned worker may
        # retain an open lost-device file at the cut, including provider workers.
        handles = []
        for proc in Path('/proc').iterdir():
            if not proc.name.isdecimal():
                continue
            try:
                if proc.stat().st_uid != os.getuid():
                    continue
                for fd in (proc / 'fd').iterdir():
                    try:
                        target = os.readlink(fd)
                    except OSError:
                        continue
                    if any(target == str(path) or target.startswith(str(path) + '/') for path in lost):
                        handles.append(dict(pid=int(proc.name), fd=fd.name, target=target))
            except (OSError, PermissionError):
                continue
        need(not handles, 'RELEASE_ALL_OLD_DEVICE_HANDLES')
        def representative(directory):
            sample = next((p for p in directory.rglob('*') if p.is_file()), None)
            need(sample is not None, 'REAL_LOST_DEVICE_DATA')
            return sample
        probes = dict(database=representative(ROOT / 'w/operator/wallet/indexed-objects-v2'),
                      keyring=representative(ROOT / 'w/operator/keyring'),
                      backend=ROOT / 'w/operator/recovery-backend',
                      private_history_cache=representative(ROOT / 'history'),
                      controller_artifact=ROOT / 'original-kit-digests.json')
        need(all(p.is_file() for p in probes.values()), 'REPRESENTATIVE_PRIVATE_FILES_EXIST')
        (ROOT / 'w').chmod(0)
        save(ROOT / 'original-owner-offline.json', dict(schema='cec-dpos-s05-p10-original-offline-v1'))
        self.lost = True
        for role in ('database', 'keyring', 'backend'):
            try:
                probes[role].read_bytes()
            except PermissionError:
                continue
            raise ValueError('OLD_PRIVATE_READ_NOT_DENIED')
        script = ("import pathlib,sys\nfor p in sys.argv[1:]:\n"
                  " try: pathlib.Path(p).read_bytes()\n"
                  " except (PermissionError,FileNotFoundError): continue\n"
                  " raise AssertionError(p)\n")
        subprocess.run(self.sandbox(['/usr/bin/python3', '-c', script, *map(str, probes.values())]),
                       check=True, capture_output=True, timeout=30)
        return self.record('loss-boundary', dict(status='PASS', old_device_roots=list(map(str, lost)),
                                               representative_denied_files={k: str(v) for k, v in probes.items()},
                                               direct_owner_read_denials=['database', 'keyring', 'backend'],
                                               open_lost_handles=handles,
                                               absent_destination=True, sandbox='bubblewrap allowlisted mounts'))


def settle(journey, label, plan_id, candidate, operations):
    run = journey.run
    submitted = journey.phase(command=dict(op='submit', plan=plan_id))
    need(shared.exact_candidate(submitted, plan_id) == candidate, 'EXACT_RETAINED_CANDIDATE_RELEASE')
    def statuses():
        return [run.public_request(n['api_address'], dict(operation='get_payment_status',
                tx_id_hex=candidate['transaction']), timeout=30) for n in journey.nodes]
    journey.wait(lambda: all(r.get('status') == 'CHECKPOINTED' for r in statuses()), label + '_INCLUSION')
    heights = [r['checkpoint_height'] for r in statuses()]
    need(len(set(heights)) == 1, 'ALL_FOUR_INCLUSION')
    journey.wait(lambda: min(journey.health()[1]) >= heights[0] + 1, label + '_SIGNED_FOLLOW_ON')
    confirmed = journey.phase(command=dict(op='confirm', plan=plan_id))
    duplicate = journey.phase(command=dict(op='confirm', plan=plan_id))
    need(all(confirmed[k] == duplicate[k] for k in ('claims', 'result', 'reserve_results')),
         'IDEMPOTENT_CONFIRM_NO_CREDIT')
    terminal = journey.phase('terminal', command=dict(op='submit', plan=plan_id))
    need(terminal['result']['consumed_submit_refused'], 'CONSUMED_SUBMISSION_REFUSED')
    result = dict(candidate=candidate, submitted=submitted['result'], confirmed=confirmed['result'],
                  inclusion_heights=heights, duplicate_confirm_no_credit=True,
                  protected_selection=confirmed['protected_selection'], terminal_duplicate=terminal['result'])
    operations.append(result)
    return result, confirmed


def complete(journey, run, lab):
    journey.phase('protect', height=1)
    kit = journey.phase('save-kit', height=1)
    journey.record('original-kit-before-any-capture', kit)
    kit_hashes = {name: lab.digest(ROOT / 'saved-recovery' / name)
                  for name in ('operator-original-kit', 'operator-trust.json')}
    need(kit_hashes, 'ORIGINAL_KIT_AND_PUBLIC_CARD_REQUIRED')
    save(ROOT / 'original-kit-digests.json', kit_hashes)
    pools = read(run.path / 'generated-public.json')['native_genesis_pools']
    selected = [p for p in pools if p['commission'] == 333333]
    need(len(selected) == 1 and selected[0]['financial_owner_hex'] == read(ROOT / 'identities.json')['owners']['operator'],
         'ORIGINAL_FINANCIAL_OWNER')
    pool = selected[0]['pool_id_hex']
    save(ROOT / 'owner-ready-start.json', run.start())
    journey.native_live = True
    journey.ready()
    journey.wait(lambda: min(journey.health()[1]) >= BUDGETS['funding_warmup_height'], 'ORDINARY_FUNDED_RESERVE', 300)
    operations = []
    for attempt in range(MAX_CAPTURES):
        prepared = journey.phase(command=dict(op='capture_reserve', pool=pool))
        plan_id = prepared['result']['plan']
        proved = journey.phase(command=dict(op='prove', plan=plan_id))
        candidate = shared.exact_candidate(proved, plan_id)
        need(candidate['action'] == 11 and candidate['outputs'] == 0
             and candidate['output_commitment'] is None, 'GENUINE_NO_OUTPUT_CAPTURE')
        capture, pending = settle(journey, 'CAPTURE_' + str(attempt + 1), plan_id, candidate, operations)
        frozen = capture['confirmed']['reserve_result']
        if int(frozen['amount']) > 0:
            break
        need(frozen['outcome'] == 'EMPTY', 'ONLY_SIGNED_EMPTY_ALLOWS_ANOTHER_CAPTURE')
    need(int(frozen['amount']) > 0, 'POSITIVE_CAPTURE_GATE_UNMET')
    need(all(lab.digest(ROOT / 'saved-recovery' / name) == digest for name, digest in kit_hashes.items()),
         'ORIGINAL_KIT_UNCHANGED_BEFORE_LOSS')
    stale_request = journey.phase('save-stale-writer')
    journey.record('saved-old-publication-request', stale_request)
    loss = journey.lose_device(pending)
    interrupted = journey.phase('restore-fence')
    journey.record('guarded-post-fence-interruption', interrupted)
    restored = journey.phase('restore-resume')
    journey.record('independently-restored-pending-owner', restored)
    return finish_recovered(journey, run, lab, capture, operations, kit_hashes, loss, restored)


def finish_recovered(journey, run, lab, capture, operations, kit_hashes, loss, restored):
    # Pre-loss observations enter comparisons only after independent restore.
    frozen = capture['confirmed']['reserve_result']
    pools = read(run.path / 'generated-public.json')['native_genesis_pools']
    stale_refusal = journey.phase('check-stale-writer')
    journey.record('stale-writer-publication-refused', stale_refusal)
    recovered = journey.phase('status')
    matching = [r for r in recovered['reserve_results'] if r['identity'] == frozen['identity']]
    need(len(matching) == 1 and prior.immutable_result(matching[0]) == prior.immutable_result(frozen)
         and recovered['claims'] == [], 'INDEPENDENT_SAME_PENDING_RESULT_WITHOUT_OPENING')
    prepared = journey.phase(command=dict(op='realize_reserve', result=matching[0]['identity']))
    realization_plan = prepared['result']['plan']
    proved = journey.phase(command=dict(op='prove', plan=realization_plan))
    candidate = shared.exact_candidate(proved, realization_plan)
    need(candidate['action'] == 12 and candidate['outputs'] == 1 and candidate['source'] == frozen['identity'],
         'FIRST_POST_RESTORE_REALIZATION')
    journey.record('first-recovered-realization-proof', dict(candidate=candidate,
                   protected_selection=proved['protected_selection'], private_generation=proved['private_generation']))
    realization, confirmed = settle(journey, 'REALIZATION', realization_plan, candidate, operations)
    reopened = journey.phase('reopen')
    need(len(reopened['claims']) == 1 and reopened['claims'] == confirmed['claims'], 'RESTORED_SUCCESSOR_REOPEN')
    f, _ = journey.prefix(all_nodes=True)
    owner = journey.phase('status', height=f)
    journey.ready()
    final_financial = {n['operator_id']: journey.control(n, 'status') for n in journey.nodes}
    need(all(s['financial_ready'] and s['effective_authority_hex'] == s['financial_authority_hex']
             for s in final_financial.values()), 'ALL_ACTUAL_H01_READY')
    save(ROOT / 'final-native-stop.json', run.stop())
    journey.native_live = False
    terminal = {n['operator_id']: run.native_preflight(n) for n in run.manifest['validators']}
    save(ROOT / 'terminal-stopped-signers.json', terminal)
    replays = [journey.call('final-replay-' + n['operator_id'],
               [run.binary('generator'), '__replay', run.path, journey.working / n['operator_id'], f],
               BUDGETS['replay_seconds']) for n in journey.nodes]
    need(all(r['signed_state_checkpoint']['signed_follow_on_height'] == f + 1 for r in replays),
         'ALL_FOUR_SIGNED_F_PLUS_ONE')
    comparable = lambda row: {k: v for k, v in row.items() if k != 'signed_state_checkpoint'}
    need(all(comparable(r) == comparable(replays[0]) for r in replays), 'ALL_FOUR_SIGNED_REPLAYS_AGREE')
    need(owner['height'] == f and owner['state_hash'] == replays[0]['state_hash_hex']
         and owner['tree_root'] == replays[0]['root_hex'] and owner['tree_size'] == replays[0]['tree_size'],
         'RECOVERED_OWNER_SIGNED_STATE_AGREEMENT')
    accounting = prior.reconcile(replays[0], {p['pool_id_hex']: p['initial_power'] for p in pools}, operations, owner)
    boundaries = [journey.call('capture-boundary-' + str(h),
                  [run.binary('generator'), '__replay', run.path, journey.working / journey.nodes[0]['operator_id'], h],
                  BUDGETS['replay_seconds']) for h in (frozen['applied_height'] - 1, frozen['applied_height'])]
    capture_accounting = prior.reconcile_capture(*boundaries, capture)
    need(all(lab.digest(ROOT / 'saved-recovery' / name) == digest for name, digest in kit_hashes.items()),
         'ORIGINAL_KIT_NEVER_REFRESHED')
    result = dict(schema='cec-dpos-s05-p10-result-v1', status='PASS', F=f, F_plus_one=f + 1,
                  original_kit_digests=kit_hashes, loss=loss, restore=restored,
                  stale_writer_refusal=stale_refusal, recovered_pending=recovered,
                  accounting=accounting, capture_accounting=capture_accounting, operations=operations,
                  owner=owner, replays=replays, handovers=journey.handovers,
                  final_live_financial_authorities=final_financial,
                  stopped_signing_highwaters={k: v['height'] for k, v in terminal.items()},
                  stopped_children=journey.stop_children(), native_status=run.status())
    save(ROOT / 'result.json', result)
    return dict(status='PASS', root=str(ROOT), captured_quanta=int(frozen['amount']), F=f, F_plus_one=f + 1)


def execute(args, lab, before, store, build, workers):
    review = read(args.review)
    identity = ('source_revision', 'artifact_build', 'worker_build', 'controller_sha256',
                'shared_journey_sha256', 'reserve_accounting_sha256', 'normalized_template_sha256')
    need(all(review.get(k) == before[k] for k in identity)
         and review.get('focused_checks') == review.get('independent_review') == 'PASS', 'EXACT_REVIEWED_PREFLIGHT')
    ROOT.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    ROOT.mkdir(mode=0o700)
    (ROOT / 'captures').mkdir(mode=0o700)
    save(ROOT / 'preflight.json', before)
    deadline = time.monotonic() + BUDGETS['controller_seconds']
    save(ROOT / 'controller-origin.json', dict(monotonic_deadline=deadline,
         unix_deadline=time.time() + BUDGETS['controller_seconds'],
         boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip()))
    run = journey = None
    try:
        save(ROOT / 'identity-input.json', dict(schema='cec-dpos-s05-p10-identity-v1', root=str(ROOT)))
        base.call('identities', [store.object(build['roles']['wallet']['sha256']), 'dpos-genesis', 'identity',
                  ROOT / 'identity-input.json', ROOT / 'identities.json'], 300, ROOT / 'captures')
        save(ROOT / 'plan.json', plan(before['profile'], read(ROOT / 'identities.json'), workers))
        base.call('initialize', [sys.executable, '-B', CHECKOUT / 'scripts/cec-lab', 'init',
                  '--artifact-build', before['artifact_build'], '--engine-guard-candidate', args.engine_guard_candidate,
                  '--input', ROOT / 'plan.json', '--run', ROOT / 'native'], 1800, ROOT / 'captures')
        run = lab.Run(ROOT / 'native')
        roles = {**workers, **{role: dict(path=run.binary(role), sha256_hex=run.binary_sha256(role))
                              for role in ('wallet', 'helper')}}
        save(ROOT / 'runtime.json', dict(schema='cec-dpos-s05-p10-runtime-v1', native_directory=str(run.path), roles=roles))
        journey = Journey(lab, run, roles, deadline)
        journey.clock()
        save(ROOT / 'first-start.json', run.start())
        journey.native_live = True
        journey.wait(lambda: min(journey.health()[1]) >= 2, 'INITIAL_SIGNED_HISTORY', 300)
        journey.prefix()
        save(ROOT / 'setup-native-stop.json', run.stop())
        journey.native_live = False
        journey.phase('create', height=1)
        journey.capacity_preflight()
        journey.providers()
        return complete(journey, run, lab)
    finally:
        try:
            if run is not None:
                save(ROOT / 'cleanup-native.json', run.stop())
        finally:
            if journey is not None:
                save(ROOT / 'cleanup-children.json', journey.stop_children())


def continue_initial_protection(args, lab, artifacts):
    """Only the retained pre-kit failure: preserve every original binding/clock."""
    correction = read(args.client_correction)
    before = read(ROOT / 'preflight.json')
    origin = read(ROOT / 'controller-origin.json')
    need(correction['schema'] == 'cec-dpos-s05-p10-client-correction-v1'
         and correction['focused_checks'] == correction['independent_review'] == 'PASS',
         'REVIEWED_CLIENT_CORRECTION_REQUIRED')
    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=CHECKOUT, text=True).strip()
    need(correction['source_revision'] == revision
         and not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=no'], cwd=CHECKOUT),
         'EXACT_COMMITTED_CLIENT_CORRECTION')
    need(args.artifact_build == before['artifact_build'] == correction['original_runtime_build']
         and args.worker_build == before['worker_build'] == correction['original_worker_build']
         and before['source_revision'] == correction['original_source_revision'], 'PRESERVE_ORIGINAL_ROLE_SELECTIONS')
    need(before['budgets'] == BUDGETS and before['max_capture_commands'] == MAX_CAPTURES
         and lab.digest(CHECKOUT / 'scripts/dpos-p7.py') == before['shared_journey_sha256']
         and lab.digest(CHECKOUT / 'scripts/dpos-p9.py') == before['reserve_accounting_sha256'],
         'PRESERVE_ORIGINAL_FORECAST_AND_SHARED_CODE')
    subprocess.run(['git', 'merge-base', '--is-ancestor', before['source_revision'], revision], cwd=CHECKOUT, check=True)
    changed = set(subprocess.check_output(['git', 'diff', '--name-only', before['source_revision'], revision],
                                        cwd=CHECKOUT, text=True).splitlines())
    allowed = {'crates/cec-core/src/pndr_s28_grant.rs', 'crates/cec-abci/src/incremental.rs',
               'crates/cec-wallet/src/pndr_owner_restore.rs', 'crates/cec-wallet/src/pndr_recovery.rs',
               'crates/cec-wallet/src/indexed_store.rs', 'crates/cec-wallet/src/dpos_owner_tests.rs',
               'docs/dpos-commission-prefix.md',
               'scripts/dpos-p10.py'}
    need(changed <= allowed and sorted(changed) == correction['source_paths'], 'CLIENT_ONLY_CORRECTION_SCOPE')
    need(origin['boot_id'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip()
         and time.monotonic() < origin['monotonic_deadline'] and time.time() < origin['unix_deadline'],
         'ORIGINAL_CONTROLLER_DEADLINE_NO_RENEWAL')
    required_bindings = {'runtime.json', 'plan.json', 'provider-plan', 'provider-setup-inputs',
        'native/manifest.json', 'native/manifest.sha256', 'native/engine-genesis.json',
        'native/network-descriptor.json', 'native/pndr-local-authorization.json',
        'native/normalized-plan.json', 'controller-origin.json', 'service-origin.json',
        'funding-origin', 'service-a', 'service-b', 'p/enrollment', 'p/own-receive-enrollment',
        'p/sa/config', 'p/sb/config', 'w/operator/original', 'w/operator/setup-command',
        'w/operator/setup-secrets', 'w/operator/recovery-backend', 'w/operator/protection-context'}
    need(set(correction['retained_bindings']) == required_bindings, 'COMPLETE_ORIGINAL_BINDING_INVENTORY')
    for name, digest in correction['retained_bindings'].items():
        need(lab.digest(ROOT / name) == digest, 'ORIGINAL_CONTEXT_AND_HORIZON_UNCHANGED')
    need(not any((ROOT / name).exists() for name in
                 ('saved-recovery', 'original-kit-digests.json', 'owner-ready-start.json',
                  'original-owner-offline.json', 'result.json', 'w/operator/protection-ready')),
         'EXACT_PRE_KIT_PROTECTION_FAILURE_ONLY')
    need((ROOT / 'w/operator/identity-ready').is_file()
         and (ROOT / 'w/operator/protection-context').is_file()
         and not list((ROOT / 'p/send').glob('native-*'))
         and not list(ROOT.glob('owner-*-command-input.json')), 'NO_PUBLICATION_OR_FINANCIAL_COMMAND_RESTART')
    run = lab.Run(ROOT / 'native')
    run.enforce_workload_envelope()
    need(all(not any(n['processes'].values()) for n in run.status()['nodes']),
         'RETAINED_NATIVE_MUST_BE_STOPPED')
    runtime = read(ROOT / 'runtime.json')
    roles = runtime['roles']
    need(roles['wallet']['sha256_hex'] == correction['original_wallet_sha256'], 'EXACT_ORIGINAL_OWNER_ROLE')
    new_digest = correction['wallet_sha256']
    need(new_digest != correction['original_wallet_sha256'], 'CORRECTED_CLIENT_REQUIRED')
    new_path = ROOT / 'native/bin' / ('cec-wallet-p10-client-' + new_digest)
    need(correction['wallet_path'] == str(new_path), 'OWNED_IMMUTABLE_CLIENT_ALIAS')
    store = artifacts.Store(create=False)
    store.verify(new_digest)
    if not new_path.exists():
        store.materialize(new_digest, new_path)
    need(lab.digest(new_path) == new_digest and new_path.stat().st_mode & 0o777 == 0o500,
         'EXACT_CORRECTED_CLIENT_BYTES')
    roles = {**roles, 'wallet': dict(path=str(new_path), sha256_hex=new_digest)}
    journey = object.__new__(Journey)
    journey.lab, journey.run, journey.roles = lab, run, roles
    journey.deadline = origin['monotonic_deadline']
    names = [p.name.split('-')[0] for p in ROOT.iterdir()]
    names += [p.name.split('-')[0] for p in (ROOT / 'captures').iterdir()]
    journey.serial = max([int(n) for n in names if n.isdecimal()] + [0]) + 100
    journey.handovers = 0
    need(not list(ROOT.glob('*all-four-handover.json')), 'PRE_CAPTURE_EPOCH_ONLY')
    journey.processes, journey.provider = [], None
    journey.native_live, journey.lost = False, False
    journey.clock_origin = read(ROOT / 'service-origin.json')['unix_seconds']
    journey.last_control, journey.status_cache = 0, {}
    forecasts = list(ROOT.glob('*-prospective-pndr-capacity.json'))
    need(len(forecasts) == 1, 'ORIGINAL_FORECAST_REQUIRED')
    journey.forecast = read(forecasts[0])
    journey.history, journey.working = ROOT / 'history', ROOT / 'handover-history'
    generated = read(run.path / 'generated-public.json')
    public = {n['operator_id']: n for n in generated['validators']}
    journey.nodes = [{**n, **public[n['operator_id']]} for n in run.manifest['validators']]
    journey.tokens = {n['operator_id']: (run.path / 'validators' / n['operator_id'] / 'metrics-token').read_text().strip()
                      for n in journey.nodes}
    try:
        journey.clock()
        journey.record('same-state-client-continuation', dict(source_revision=revision,
                       original_source_revision=before['source_revision'], wallet_sha256=new_digest,
                       original_deadline=origin['unix_deadline'], original_worker_bindings_unchanged=True))
        # Existing plan, original factor files and retained prepaid provider state.
        journey.provider, _ = journey.spawn('original-providers-resume',
            [roles['provider']['path'], '--local-current', ROOT / 'provider-plan'])
        journey.wait(lambda: (ROOT / 'p/c.sock').is_socket(), 'RETAINED_PROVIDER_STARTUP', 900)
        return complete(journey, run, lab)
    finally:
        try:
            journey.record('continuation-owned-native-cleanup', run.stop())
        finally:
            journey.record('continuation-owned-children-cleanup', journey.stop_children())


def continue_restore(args, lab):
    """Resume the reviewed retained failure; never revisit the old owner."""
    imported = args.command == 'continue-imported'
    review = read(args.review)
    correction = read(args.client_correction)
    before, origin = read(ROOT / 'preflight.json'), read(ROOT / 'controller-origin.json')
    need(correction['schema'] == 'cec-dpos-s05-p10-client-correction-v1'
         and correction['focused_checks'] == correction['independent_review'] == 'PASS'
         and review['client_correction_sha256'] == lab.digest(args.client_correction),
         'EXACT_REVIEWED_IMMUTABLE_CLIENT_CORRECTION')
    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=CHECKOUT, text=True).strip()
    subprocess.run(['git', 'merge-base', '--is-ancestor', correction['source_revision'], revision],
                   cwd=CHECKOUT, check=True)
    need(review['source_revision'] == revision and review['controller_sha256'] == lab.digest(Path(__file__))
         and review['focused_checks'] == review['independent_review'] == 'PASS'
         and not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=no'], cwd=CHECKOUT),
         'EXACT_REVIEWED_RESTORE_CONTINUATION')
    need(origin['boot_id'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip()
         and time.monotonic() < origin['monotonic_deadline'] and time.time() < origin['unix_deadline'],
         'ORIGINAL_CONTROLLER_DEADLINE_NO_RENEWAL')
    need(args.artifact_build == before['artifact_build'] == correction['original_runtime_build']
         and args.worker_build == before['worker_build'] == correction['original_worker_build']
         and before['budgets'] == BUDGETS and before['max_capture_commands'] == MAX_CAPTURES
         and lab.digest(CHECKOUT / 'scripts/dpos-p7.py') == before['shared_journey_sha256']
         and lab.digest(CHECKOUT / 'scripts/dpos-p9.py') == before['reserve_accounting_sha256'],
         'ORIGINAL_ROLES_FORECAST_AND_SHARED_CODE')
    for name, digest in correction['retained_bindings'].items():
        if not name.startswith('w/'):
            need(lab.digest(ROOT / name) == digest, 'ORIGINAL_CONTEXT_AND_HORIZON_UNCHANGED')
    need((ROOT / 'w').stat().st_mode & 0o777 == 0
         and (ROOT / 'original-owner-offline.json').is_file()
         and not (ROOT / 'result.json').exists(), 'RETAINED_LOSS_BOUNDARY')
    destination = ROOT / 'restored/operator'
    expected = {'engine-genesis.json', 'original-inputs'}
    if imported:
        expected |= {'archive-work', 'observer-verifier', 'history-cache', 'public-pages',
                     'public-pages.original-sources', 'restored'}
        need(review['resume_boundary'] == 'GUARDED_IMPORTED_PRE_FENCE'
             and all(not (ROOT / 'restored' / name).exists() for name in
                     ('kit-check-imported-resume01', 'kit-check-writer-resume01'))
             and not (destination / 'public-pages-resume-01').exists(), 'FRESH_RETAINED_IMPORT_RESUME_WORKSPACES')
    else:
        need(not (ROOT / 'restored/kit-check-resume').exists(), 'FRESH_PRE_HISTORY_RESUME_WORKSPACE')
    need({p.name for p in destination.iterdir()} == expected, 'EXACT_PRE_FENCE_PARTIAL_DESTINATION')
    need(bool(review['retained_recovery_bindings']), 'RETAINED_RECOVERY_BINDINGS_REQUIRED')
    for name, digest in review['retained_recovery_bindings'].items():
        need(not name.startswith('w/') and lab.digest(ROOT / name) == digest, 'PARTIAL_RESTORE_BYTES_UNCHANGED')
    kit_hashes = read(ROOT / 'original-kit-digests.json')
    need(all(lab.digest(ROOT / 'saved-recovery' / name) == digest for name, digest in kit_hashes.items()),
         'ORIGINAL_KIT_CARD_NEVER_REFRESHED')
    run = lab.Run(ROOT / 'native')
    run.enforce_workload_envelope()
    need(all(not any(n['processes'].values()) for n in run.status()['nodes']), 'RETAINED_NATIVE_STOPPED')
    roles = read(ROOT / 'runtime.json')['roles']
    wallet = Path(correction['wallet_path'])
    need(wallet.parent == ROOT / 'native/bin' and lab.digest(wallet) == correction['wallet_sha256']
         and wallet.stat().st_mode & 0o777 == 0o500, 'SAME_REVIEWED_IMMUTABLE_CLIENT')
    roles = {**roles, 'wallet': dict(path=str(wallet), sha256_hex=correction['wallet_sha256'])}
    journey = object.__new__(Journey)
    journey.lab, journey.run, journey.roles = lab, run, roles
    journey.deadline = origin['monotonic_deadline']
    names = [p.name.split('-')[0] for directory in (ROOT, ROOT / 'captures', ROOT / 'restore-control')
             for p in directory.iterdir()]
    journey.serial = max([int(n) for n in names if n.isdecimal()] + [0]) + 100
    journey.handovers = len(list(ROOT.glob('*-all-four-handover.json')))
    journey.processes, journey.provider = [], None
    journey.native_live, journey.lost = False, True
    journey.clock_origin = read(ROOT / 'service-origin.json')['unix_seconds']
    journey.last_control, journey.status_cache = 0, {}
    forecasts = list(ROOT.glob('*-prospective-pndr-capacity.json'))
    need(len(forecasts) == 1, 'ORIGINAL_FORECAST_REQUIRED')
    journey.forecast = read(forecasts[0])
    journey.history, journey.working = ROOT / 'history', ROOT / 'handover-history'
    generated = read(run.path / 'generated-public.json')
    public = {n['operator_id']: n for n in generated['validators']}
    journey.nodes = [{**n, **public[n['operator_id']]} for n in run.manifest['validators']]
    journey.tokens = {n['operator_id']: (run.path / 'validators' / n['operator_id'] / 'metrics-token').read_text().strip()
                      for n in journey.nodes}
    try:
        journey.clock()
        journey.provider, _ = journey.spawn('original-providers-pre-fence-resume',
            [roles['provider']['path'], '--local-current', ROOT / 'provider-plan'])
        journey.wait(lambda: (ROOT / 'p/c.sock').is_socket(), 'RETAINED_PROVIDER_STARTUP', 900)
        # Same-UID Unix transport requires a nonzero peer PID. User/mount isolation
        # denies outside-process aliases as well as direct masked paths.
        left, right = socket.socketpair()
        probes = [ROOT / 'original-kit-digests.json', ROOT / 'history', ROOT / 'w/operator/recovery-backend']
        probes += [Path('/proc') / str(pid) / 'root' / str(path).lstrip('/')
                   for pid in (os.getpid(), journey.provider.pid) for path in probes[:3]]
        script = ("import os,socket,struct,sys\n"
                  "p,u,g=struct.unpack('3i',socket.socket(fileno=int(sys.argv[1])).getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))\n"
                  "assert p>0 and u==os.getuid()\n"
                  "for name in sys.argv[2:]:\n"
                  " try: fd=os.open(name,os.O_RDONLY)\n"
                  " except (PermissionError,FileNotFoundError): continue\n"
                  " os.close(fd); raise AssertionError(name)\n")
        try:
            subprocess.run(journey.sandbox(['/usr/bin/python3', '-c', script, right.fileno(), *probes]),
                           pass_fds=(right.fileno(),), check=True, capture_output=True, timeout=30)
        finally:
            left.close()
            right.close()
        journey.record('shared-pid-loss-boundary', dict(status='PASS', peer_pid_positive=True,
                       direct_and_proc_aliases_denied=list(map(str, probes)), old_owner_mode='000'))
        journey.record('retained-restore-native-start', run.start())
        journey.native_live = True
        journey.wait(lambda: min(journey.health()[1]) >= 2, 'SAME_NATIVE_RESTART', 300)
        journey.ready()
        if imported:
            fenced = journey.phase('restore-imported-fence')
            need(fenced['status'] == 'FENCE_DURABLE_GUARDED'
                 and not fenced['disk_reopened'] and not fenced['writable_owner'],
                 'ONE_FENCE_INTERRUPTED_BEFORE_WRITABLE_SUCCESS')
            journey.record('guarded-post-fence-interruption', fenced)
        restored = journey.phase('restore-resume')
        journey.record('pre-fence-interruption-same-destination-resumed', restored)
        # All observations below are controller-only; restore input above was {}.
        observed = read(ROOT / 'owner-293-command-output.json')
        duplicate = read(ROOT / 'owner-339-command-output.json')
        need(observed['claims'] == [] and observed['reserve_results'] == duplicate['reserve_results']
             and len(observed['candidates']) == 1 and observed['candidates'][0]['action'] == 11,
             'RETAINED_ONE_CAPTURE_NO_PRELOSS_REALIZATION')
        capture = dict(candidate=observed['candidates'][0], confirmed=observed['result'],
                       submitted=read(ROOT / 'owner-242-command-output.json')['result'],
                       protected_selection=observed['protected_selection'], duplicate_confirm_no_credit=True,
                       terminal_duplicate=read(ROOT / 'owner-378-terminal-output.json')['result'])
        need(capture['confirmed']['reserve_result']['amount'] > 0, 'EXACT_PENDING_POSITIVE_CAPTURE')
        return finish_recovered(journey, run, lab, capture, [capture], kit_hashes,
                                read(ROOT / '0423-loss-boundary.json'), restored)
    finally:
        try:
            journey.record('restore-continuation-owned-native-cleanup', run.stop())
        finally:
            journey.record('restore-continuation-owned-children-cleanup', journey.stop_children())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('preflight', 'run', 'continue-initial-protection', 'continue-restore', 'continue-imported'))
    parser.add_argument('--artifact-build', required=True)
    parser.add_argument('--worker-build', required=True)
    parser.add_argument('--engine-guard-candidate', type=Path, required=True)
    parser.add_argument('--review', type=Path)
    parser.add_argument('--client-correction', type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    os.environ['CEC_LAB_REPOSITORY'] = str(CHECKOUT)
    def interrupted(signum, frame):
        raise InterruptedError('OWNED_P10_CONTROLLER_INTERRUPTED')
    signal.signal(signal.SIGTERM, interrupted)
    lab = module('p10_lab', CHECKOUT / 'scripts/cec-lab')
    artifacts = module('p10_artifacts', CHECKOUT / 'scripts/cec_artifacts.py')
    if args.command in ('continue-restore', 'continue-imported'):
        need(args.review is not None and args.client_correction is not None, 'RESTORE_REVIEW_REQUIRED')
        print(json.dumps(continue_restore(args, lab), sort_keys=True))
        return
    if args.command == 'continue-initial-protection':
        need(args.client_correction is not None, 'CLIENT_CORRECTION_REQUIRED')
        print(json.dumps(continue_initial_protection(args, lab, artifacts), sort_keys=True))
        return
    before, store, build, workers = preflight(args, lab, artifacts)
    if args.command == 'preflight':
        result = before
    else:
        need(args.review is not None, 'P10_REVIEW_RECORD_REQUIRED')
        result = execute(args, lab, before, store, build, workers)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
