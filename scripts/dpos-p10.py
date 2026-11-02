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
ROOT = CHECKOUT / '.local/CEC-DPoS/S05-P10/run-03'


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
                '--perms', '0700', '--tmpfs', str(ROOT.parent),
                '--perms', '0700', '--dir', str(ROOT),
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
        # Shared PID namespace keeps the unmodified same-UID peer check valid.
        # The user/mount boundary must also deny host-process root aliases.
        aliases = [Path('/proc') / str(pid) / 'root' / str(path).lstrip('/')
                   for pid in (os.getpid(), self.provider.pid) for path in probes.values()]
        excluded = [ROOT.parent / old for old in ('run-01', 'run-02')]
        script = ("import os,socket,struct,sys\n"
                  "p,u,g=struct.unpack('3i',socket.socket(fileno=int(sys.argv[1])).getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))\n"
                  "assert p>0 and u==os.getuid()\n"
                  "for name in sys.argv[2:]:\n"
                  " try: fd=os.open(name,os.O_RDONLY)\n"
                  " except (PermissionError,FileNotFoundError): continue\n"
                  " os.close(fd); raise AssertionError(name)\n")
        left, right = socket.socketpair()
        try:
            subprocess.run(self.sandbox(['/usr/bin/python3', '-c', script, '0',
                                         *probes.values(), *aliases, *excluded]),
                           stdin=right, check=True, capture_output=True, timeout=30)
        finally:
            left.close()
            right.close()
        return self.record('loss-boundary', dict(status='PASS', old_device_roots=list(map(str, lost)),
                                               representative_denied_files={k: str(v) for k, v in probes.items()},
                                               direct_owner_read_denials=['database', 'keyring', 'backend'],
                                               open_lost_handles=handles, peer_pid_positive=True,
                                               denied_proc_aliases=list(map(str, aliases)),
                                               prior_fixtures_inaccessible=list(map(str, excluded)),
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


# Only the retained Run03 post-restore state may enter this continuation. These
# hashes are checked before any service starts; lost-device files are excluded.
RESTORED_CONTINUATION_BINDINGS = {
    'preflight.json', 'controller-origin.json', 'runtime.json', 'plan.json',
    'provider-plan', 'provider-setup-inputs', 'service-origin.json', 'funding-origin',
    'service-a', 'service-b', 'p/enrollment', 'p/own-receive-enrollment',
    'p/sa/config', 'p/sb/config', 'p/original-kit-binding',
    'native/manifest.json', 'native/manifest.sha256', 'native/artifact-build.json',
    'native/engine-genesis.json', 'native/network-descriptor.json',
    'native/pndr-local-authorization.json', 'native/normalized-plan.json',
    'saved-recovery/operator-original-kit', 'saved-recovery/operator-trust.json',
    'original-kit-digests.json', 'original-owner-offline.json', 'saved-stale-writer-request',
    'restored/operator/owner-paths.json', 'restored/operator/restore-complete',
    'restored/operator/writer-context', 'restored/operator/same-pair-fence',
    'restored/operator/restored/keyring/identity.txt',
    'restored/operator/restored/keyring/current-head',
    'restored/operator/restored/keyring/pndr-publication-v1',
}


def retained_capture_operations():
    """Controller observations only; never supplied to archive restoration."""
    groups, files = {}, set()
    for source in sorted(ROOT.glob('owner-*-*-input.json'), key=lambda p: int(p.name.split('-')[1])):
        target = source.with_name(source.name.replace('-input.json', '-output.json'))
        request = read(source)
        command = request.get('command')
        if not command:
            continue
        need(command['op'] in ('capture_reserve', 'prove', 'submit', 'confirm'),
             'NO_PRELOSS_REALIZATION_COMMAND')
        need(target.is_file(), 'COMPLETE_RETAINED_CAPTURE_OBSERVATION')
        value = read(target)
        need(value['claims'] == [] and all(c['action'] == 11 for c in value['candidates']),
             'NO_PRELOSS_REALIZATION_OPENING_OR_CANDIDATE')
        plan_id = value['result'].get('plan') if command['op'] == 'capture_reserve' else command['plan']
        need(plan_id is not None, 'RETAINED_CAPTURE_PLAN')
        group = groups.setdefault(plan_id, {})
        label = 'terminal' if '-terminal-' in source.name else command['op']
        group.setdefault(label, []).append(value)
        files.update((str(source.relative_to(ROOT)), str(target.relative_to(ROOT))))
    operations = []
    for plan_id, group in groups.items():
        need(len(group.get('capture_reserve', [])) == len(group.get('prove', []))
             == len(group.get('submit', [])) == len(group.get('terminal', [])) == 1
             and len(group.get('confirm', [])) >= 2, 'EXACT_CAPTURE_LIFECYCLE_OBSERVATIONS')
        candidate = shared.exact_candidate(group['prove'][0], plan_id)
        confirmed = group['confirm'][0]
        need(candidate['action'] == 11 and candidate['outputs'] == 0 and candidate['output_commitment'] is None,
             'RETAINED_ZERO_OUTPUT_CAPTURE')
        for value in group['submit'] + group['confirm'] + group['terminal']:
            need(shared.exact_candidate(value, plan_id) == candidate and value['current_protection_verified'] is True,
                 'EXACT_PROTECTED_RETAINED_CAPTURE_CANDIDATE')
        need(all(all(value[k] == confirmed[k] for k in ('claims', 'result', 'reserve_results'))
                 for value in group['confirm']), 'RETAINED_DUPLICATE_CONFIRMATION_AGREES')
        result = confirmed['result']
        frozen = result['reserve_result']
        need(result['action'] == 11 and result['plan'] == plan_id
             and result['transaction'] == candidate['transaction'] == frozen['transaction']
             and result['height'] == frozen['applied_height'] and frozen['realized_height'] is None,
             'RETAINED_NATIVE_PENDING_CAPTURE')
        terminal = group['terminal'][0]['result']
        need(terminal['consumed_submit_refused'] is True and terminal['private_generation_unchanged'] is True
             and terminal['transaction'] == candidate['transaction'], 'RETAINED_CONSUMED_CAPTURE_REFUSAL')
        operations.append(dict(candidate=candidate, submitted=group['submit'][0]['result'], confirmed=result,
                               duplicate_confirm_no_credit=True, protected_selection=confirmed['protected_selection'],
                               terminal_duplicate=terminal))
    operations.sort(key=lambda operation: operation['confirmed']['height'])
    positive = [operation for operation in operations if int(operation['confirmed']['reserve_result']['amount']) > 0]
    need(1 <= len(operations) <= MAX_CAPTURES and len(positive) == 1 and operations[-1] is positive[0]
         and all(operation['confirmed']['reserve_result']['outcome'] == 'EMPTY' for operation in operations[:-1]),
         'ONE_POSITIVE_CAPTURE_AFTER_ONLY_SIGNED_EMPTY')
    return operations, files


def continue_restored(args, lab, artifacts):
    """Continue once after successful Run03 restore and before first realization."""
    review, correction = read(args.review), read(args.client_correction)
    before, origin = read(ROOT / 'preflight.json'), read(ROOT / 'controller-origin.json')
    need(correction['schema'] == 'cec-dpos-s05-p10-client-correction-v1'
         and correction['focused_checks'] == correction['independent_review'] == 'PASS'
         and review['client_correction_sha256'] == lab.digest(args.client_correction),
         'EXACT_REVIEWED_POST_RESTORE_CLIENT_CORRECTION')
    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=CHECKOUT, text=True).strip()
    need(review['source_revision'] == correction['source_revision'] == revision
         and review['controller_sha256'] == lab.digest(Path(__file__))
         and review['focused_checks'] == review['independent_review'] == 'PASS'
         and not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=no'], cwd=CHECKOUT),
         'EXACT_COMMITTED_POST_RESTORE_CONTINUATION')
    subprocess.run(['git', 'merge-base', '--is-ancestor', before['source_revision'], revision], cwd=CHECKOUT, check=True)
    need(before['source_revision'] == '9cb0e0dd277481e7aa3e3ffa2d836928c2e357e8'
         and before['artifact_build'] == '60548cd456957e8659ec1d197814996695784f1def2206bab2d38f996211a638'
         and before['worker_build'] == 'f6a84a1c087900f60b39da860e4deea079d045c3625b300ae9a995bab8abb75a',
         'EXACT_RUN03_ORIGINAL_SOURCE_AND_BUILDS')
    changed = set(subprocess.check_output(['git', 'diff', '--name-only', before['source_revision'], revision],
                                         cwd=CHECKOUT, text=True).splitlines())
    need(changed <= {'crates/cec-wallet/src/pndr_owner_restore.rs',
                     'crates/cec-wallet/src/dpos_p7_journey.rs', 'scripts/dpos-p10.py'},
         'POST_RESTORE_CLIENT_ONLY_CORRECTION_SCOPE')
    need(before['source_revision'] == correction['original_source_revision']
         and args.artifact_build == before['artifact_build'] == correction['original_runtime_build']
         and args.worker_build == before['worker_build'] == correction['original_worker_build']
         and before['budgets'] == BUDGETS and before['max_capture_commands'] == MAX_CAPTURES
         and lab.digest(CHECKOUT / 'scripts/dpos-p7.py') == before['shared_journey_sha256']
         and lab.digest(CHECKOUT / 'scripts/dpos-p9.py') == before['reserve_accounting_sha256'],
         'ORIGINAL_ROLES_FORECAST_AND_SHARED_CODE')
    need(origin['boot_id'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip()
         and time.monotonic() < origin['monotonic_deadline'] and time.time() < origin['unix_deadline'],
         'ORIGINAL_CONTROLLER_DEADLINE_NO_RENEWAL')
    need((ROOT / 'w').stat().st_mode & 0o777 == 0
         and not (ROOT / 'result.json').exists()
         and not list((ROOT / 'restore-control').glob('*-restored-command-input.json')),
         'SUCCESSFUL_RESTORE_BEFORE_FIRST_REALIZATION_ONLY')
    reports, losses = list(ROOT.glob('*-independently-restored-pending-owner.json')), list(ROOT.glob('*-loss-boundary.json'))
    need(len(reports) == len(losses) == 1, 'EXACT_RETAINED_RESTORE_AND_LOSS_REPORTS')
    restored, loss = read(reports[0]), read(losses[0])
    destination = ROOT / 'restored/operator'
    need(restored == read(destination / 'owner-paths.json') and restored['status'] == 'ORIGINAL_KIT_RESTORED'
         and restored['disk_reopened'] is True and restored['writer_generation'] == 2
         and restored['history_policy'] == 'STRICT_EXACT_RETAINED_TRANSCRIPTS'
         and (destination / 'restore-complete').read_bytes() == b'CEC-S26-RESTORED-REOPENED\n'
         and (destination / 'writer-context').stat().st_size == 40
         and int.from_bytes((destination / 'writer-context').read_bytes()[:8], 'big') == 2
         and (destination / 'same-pair-fence').is_file(), 'EXACT_COMPLETED_RESTORED_SUCCESSOR')
    for name, relative in (('indexed_wallet', 'restored/data'), ('keyring', 'restored/keyring'),
                           ('original_inputs', 'original-inputs'), ('public_pages', 'public-pages'),
                           ('history_cache', 'history-cache'), ('writer_context', 'writer-context')):
        need(restored[name] == str(destination / relative) and (destination / relative).exists(),
             'EXACT_RESTORED_SUCCESSOR_PATHS')
    operations, observed_files = retained_capture_operations()
    required = RESTORED_CONTINUATION_BINDINGS | observed_files | {
        str(reports[0].relative_to(ROOT)), str(losses[0].relative_to(ROOT)),
    }
    bindings = correction['retained_bindings']
    need(required <= set(bindings), 'COMPLETE_POST_RESTORE_BINDING_INVENTORY')
    for name, digest in bindings.items():
        relative = Path(name)
        need(not relative.is_absolute() and '..' not in relative.parts and relative.parts[0] != 'w',
             'NO_LOST_DEVICE_CONTINUATION_INPUT')
        path = ROOT / relative
        need(not path.is_symlink() and path.is_file() and lab.digest(path) == digest,
             'RETAINED_POST_RESTORE_BINDING_CHANGED')
    kit_hashes = read(ROOT / 'original-kit-digests.json')
    need(set(kit_hashes) == {'operator-original-kit', 'operator-trust.json'}
         and all(lab.digest(ROOT / 'saved-recovery' / name) == digest for name, digest in kit_hashes.items()),
         'ORIGINAL_KIT_CARD_NEVER_REFRESHED')
    store = artifacts.Store(create=False)
    selected_builds = {}
    for build_id in (before['artifact_build'], before['worker_build']):
        _, selected = store.select(build_id)
        selected_builds[build_id] = selected
        need(selected['provenance']['source_revision'] == before['source_revision']
             and selected['provenance']['source_dirty'] is False, 'ORIGINAL_SOURCE_BOUND_ROLE_BUILDS')
    roles = read(ROOT / 'runtime.json')['roles']
    workers = selected_builds[before['worker_build']]
    need(set(workers['roles']) == set(shared.ABIS)
         and all(roles[role]['sha256_hex'] == row['sha256']
                 and Path(roles[role]['path']) == store.object(row['sha256'])
                 for role, row in workers['roles'].items()), 'ORIGINAL_FROZEN_WORKERS')
    run = lab.Run(ROOT / 'native')
    run.enforce_workload_envelope()
    need(all(not any(node['processes'].values()) for node in run.status()['nodes']), 'RETAINED_NATIVE_STOPPED')
    need(roles['wallet']['sha256_hex'] == correction['original_wallet_sha256'] == run.binary_sha256('wallet')
         and roles['helper']['sha256_hex'] == run.binary_sha256('helper'), 'ORIGINAL_RUNTIME_ROLES_UNCHANGED')
    wallet = ROOT / 'native/bin' / ('cec-wallet-p10-client-' + correction['wallet_sha256'])
    need(correction['wallet_path'] == str(wallet) and not wallet.is_symlink()
         and correction['wallet_sha256'] != correction['original_wallet_sha256']
         and lab.digest(wallet) == correction['wallet_sha256'] and wallet.stat().st_mode & 0o777 == 0o500,
         'EXACT_NEW_IMMUTABLE_POST_RESTORE_CLIENT')
    roles = {**roles, 'wallet': dict(path=str(wallet), sha256_hex=correction['wallet_sha256'])}
    journey = object.__new__(Journey)
    journey.lab, journey.run, journey.roles, journey.deadline = lab, run, roles, origin['monotonic_deadline']
    names = [path.name.split('-')[0] for directory in (ROOT, ROOT / 'captures', ROOT / 'restore-control')
             for path in directory.iterdir()]
    journey.serial = max([int(name) for name in names if name.isdecimal()] + [0]) + 100
    journey.handovers = len(list(ROOT.glob('*-all-four-handover.json')))
    journey.processes, journey.provider, journey.native_live, journey.lost = [], None, False, True
    journey.clock_origin, journey.last_control, journey.status_cache = read(ROOT / 'service-origin.json')['unix_seconds'], 0, {}
    forecasts = list(ROOT.glob('*-prospective-pndr-capacity.json'))
    need(len(forecasts) == 1, 'ORIGINAL_FORECAST_REQUIRED')
    journey.forecast = read(forecasts[0])
    journey.history, journey.working = ROOT / 'history', ROOT / 'handover-history'
    public = {node['operator_id']: node for node in read(run.path / 'generated-public.json')['validators']}
    journey.nodes = [{**node, **public[node['operator_id']]} for node in run.manifest['validators']]
    journey.tokens = {node['operator_id']: (run.path / 'validators' / node['operator_id'] / 'metrics-token').read_text().strip()
                      for node in journey.nodes}
    try:
        journey.clock()
        journey.record('post-restore-client-continuation', dict(source_revision=revision,
                       wallet_sha256=correction['wallet_sha256'], original_deadline=origin['unix_deadline'],
                       original_workers_unchanged=True, restore_repeated=False))
        journey.provider, _ = journey.spawn('original-providers-post-restore-resume',
            [roles['provider']['path'], '--local-current', ROOT / 'provider-plan'])
        journey.wait(lambda: (ROOT / 'p/c.sock').is_socket(), 'RETAINED_PROVIDER_STARTUP', 900)
        journey.record('post-restore-native-start', run.start())
        journey.native_live = True
        journey.wait(lambda: min(journey.health()[1]) >= restored['verified_height'] + 1, 'SAME_NATIVE_RESTART', 300)
        journey.ready()
        for operation in operations:
            statuses = [run.public_request(node['api_address'], dict(operation='get_payment_status',
                        tx_id_hex=operation['candidate']['transaction']), timeout=30) for node in journey.nodes]
            need(all(status.get('status') == 'CHECKPOINTED'
                     and status['checkpoint_height'] == operation['confirmed']['height'] for status in statuses),
                 'FOUR_NATIVE_RETAINED_CAPTURE_INCLUSIONS')
            operation['inclusion_heights'] = [status['checkpoint_height'] for status in statuses]
        capture = next(operation for operation in operations if int(operation['confirmed']['reserve_result']['amount']) > 0)
        return finish_recovered(journey, run, lab, capture, operations, kit_hashes, loss, restored)
    finally:
        try:
            journey.record('post-restore-owned-native-cleanup', run.stop())
        finally:
            journey.record('post-restore-owned-children-cleanup', journey.stop_children())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('preflight', 'run', 'continue-restored'))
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
    if args.command == 'continue-restored':
        need(args.review is not None and args.client_correction is not None, 'POST_RESTORE_REVIEW_REQUIRED')
        print(json.dumps(continue_restored(args, lab, artifacts), sort_keys=True))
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
