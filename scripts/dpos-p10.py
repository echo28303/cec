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
ROOT = CHECKOUT / '.local/CEC-DPoS/S05-P10/run-04'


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
        prior_clock = int.from_bytes((self.root / 'clock').read_bytes(), 'big')
        need(self.clock_origin <= prior_clock <= now < self.clock_origin + self.budgets['funded_seconds'] - 1,
             'REAL_ORIGINAL_FUNDED_CLOCK')
        # Keep one inode visible in the restore mount while advancing actual UTC.
        with (self.root / 'clock').open('r+b', buffering=0) as stream:
            need(os.pwrite(stream.fileno(), now.to_bytes(8, 'big'), 0) == 8, 'COMPLETE_PROVIDER_CLOCK')
            os.fsync(stream.fileno())
        if self.provider is not None:
            need(self.provider.poll() is None, 'OWNED_PROVIDER_TERMINATED')

    def sandbox(self, argv, stale_request=False):
        args = ['bwrap', '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc',
                '--unshare-user', '--die-with-parent', '--tmpfs', '/tmp',
                '--perms', '0700', '--tmpfs', str(self.isolation_root()),
                '--perms', '0700', '--dir', str(self.root.parent),
                '--perms', '0700', '--dir', str(self.root),
                '--perms', '0700', '--dir', str(self.root / 'native'),
                '--perms', '0700', '--dir', str(self.root / 'native/bin'),
                '--perms', '0700', '--dir', str(self.root / 'saved-recovery')]
        for name in ('manifest.json', 'engine-genesis.json', 'pndr-local-authorization.json', 'profile'):
            path = self.root / 'native' / name
            args += ['--ro-bind', str(path), str(path)]
        for role in ('wallet', 'helper'):
            path = Path(self.roles[role]['path'])
            need(path.parent == self.root / 'native/bin', 'EXACT_ALLOWED_NATIVE_TOOL')
            args += ['--ro-bind', str(path), str(path)]
        for name in ('runtime.json', 'saved-recovery/operator-original-kit',
                     'saved-recovery/operator-trust.json', 'clock', 'original-owner-offline.json'):
            path = self.root / name
            args += ['--ro-bind', str(path), str(path)]
        for name in ('p', 'restored', 'recovery', 'restore-control'):
            path = self.root / name
            args += ['--bind', str(path), str(path)]
        if stale_request:
            path = self.root / 'saved-stale-writer-request'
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
        (self.root / 'restore-control').mkdir(mode=0o700, exist_ok=True)
        source = self.root / f'restore-control/{self.serial}-{stage}-input.json'
        target = self.root / f'restore-control/{self.serial}-{stage}-output.json'
        save(source, request)
        argv = [self.roles['wallet']['path'], f'dpos-{self.profile}-journey', stage, source, target]
        if self.lost:
            argv = self.sandbox(argv, stale_request=stage == 'check-stale-writer')
        self.call(stage, argv, self.budgets['restore_seconds'] if stage.startswith('restore')
                  else self.budgets['phase_seconds'])
        return read(target)

    def isolation_root(self):
        return self.root.parent

    def excluded_fixtures(self):
        return [self.root.parent / old for old in ('run-01', 'run-02', 'run-03')]

    def check_pre_loss_state(self, pending):
        need(pending['claims'] == [] and all(c['action'] == 11 for c in pending['candidates']),
             'NO_PRELOSS_REALIZATION_OPENING_OR_PROOF')

    def loss_probes(self):
        return {}

    def lose_device(self, pending):
        self.check_pre_loss_state(pending)
        for name in ('restored', 'recovery', 'restore-control'):
            (self.root / name).mkdir(mode=0o700, exist_ok=True)
        need(not (self.root / 'restored/operator').exists(), 'ABSENT_RESTORE_DESTINATION')
        lost = [self.root / name for name in ('w', 'history', 'handover-history')]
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
        probes = dict(database=representative(self.root / 'w/operator/wallet/indexed-objects-v2'),
                      keyring=representative(self.root / 'w/operator/keyring'),
                      backend=self.root / 'w/operator/recovery-backend',
                      private_history_cache=representative(self.root / 'history'),
                      controller_artifact=self.root / 'original-kit-digests.json', **self.loss_probes())
        need(all(p.is_file() for p in probes.values()), 'REPRESENTATIVE_PRIVATE_FILES_EXIST')
        (self.root / 'w').chmod(0)
        save(self.root / 'original-owner-offline.json', dict(schema=f'cec-dpos-s05-{self.profile}-original-offline-v1'))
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
        excluded = self.excluded_fixtures()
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
        prepared = journey.phase(command=dict(op='capture_reserve',fee=0, pool=pool))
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
    require_unrealized_recovered_owner(recovered)
    matching = [r for r in recovered['reserve_results'] if r['identity'] == frozen['identity']]
    need(len(matching) == 1 and prior.immutable_result(matching[0]) == prior.immutable_result(frozen)
         and recovered['claims'] == [], 'INDEPENDENT_SAME_PENDING_RESULT_WITHOUT_OPENING')
    prepared = journey.phase(command=dict(op='realize_reserve',fee=0, result=matching[0]['identity']))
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


def require_unrealized_recovered_owner(state):
    need(state['current_protection_verified'] is True and state['claims'] == []
         and state['plans'] and all(p['action'] == 11 for p in state['plans'])
         and state['candidates'] and all(c['action'] == 11 for c in state['candidates'])
         and state['reserve_results'] and all(r['realized_height'] is None for r in state['reserve_results']),
         'RECOVERED_OWNER_HAS_NO_REALIZATION_INTENT_OR_CLAIM')


def retained_capture_operation():
    """Read the sole original Run04 capture as comparison DATA, never restore input."""
    grouped, files = {}, set()
    for source in ROOT.glob('owner-*-*-input.json'):
        command = read(source).get('command')
        if not command:
            continue
        target = source.with_name(source.name.replace('-input.json', '-output.json'))
        need(target.is_file(), 'COMPLETE_ORIGINAL_CAPTURE_OBSERVATION')
        value = read(target)
        need(value['claims'] == [] and all(c['action'] == 11 for c in value['candidates']),
             'ORIGINAL_CAPTURE_WITHOUT_REALIZATION')
        label = 'terminal' if '-terminal-' in source.name else command['op']
        grouped.setdefault(label, []).append((command, value))
        files.update((source, target))
    need(set(grouped) == {'capture_reserve', 'prove', 'submit', 'confirm', 'terminal'}
         and all(len(v) == (2 if k == 'confirm' else 1) for k, v in grouped.items()),
         'EXACT_SOLE_CAPTURE_LIFECYCLE')
    confirmed = grouped['confirm'][0][1]
    plan_id = confirmed['result']['plan']
    candidate = shared.exact_candidate(confirmed, plan_id)
    for kind in ('prove', 'submit', 'confirm', 'terminal'):
        for command, value in grouped[kind]:
            need(command['plan'] == plan_id and shared.exact_candidate(value, plan_id) == candidate,
                 'SAME_RETAINED_CAPTURE_PLAN_AND_CANDIDATE')
    duplicate = grouped['confirm'][1][1]
    need(all(confirmed[k] == duplicate[k] for k in ('claims', 'result', 'reserve_results'))
         and candidate['action'] == 11 and candidate['outputs'] == 0 and candidate['output_commitment'] is None,
         'RETAINED_CAPTURE_DUPLICATE_CONFIRMATION')
    frozen = confirmed['result']['reserve_result']
    terminal = grouped['terminal'][0][1]['result']
    need(int(frozen['amount']) > 0 and frozen['realized_height'] is None
         and frozen['transaction'] == candidate['transaction'] == confirmed['result']['transaction']
         and frozen['applied_height'] == confirmed['result']['height']
         and terminal['consumed_submit_refused'] is True and terminal['private_generation_unchanged'] is True,
         'SAME_PENDING_POSITIVE_NATIVE_CAPTURE')
    return dict(candidate=candidate, submitted=grouped['submit'][0][1]['result'], confirmed=confirmed['result'],
                protected_selection=confirmed['protected_selection'], duplicate_confirm_no_credit=True,
                terminal_duplicate=terminal), files


def recovered_preflight(args, lab, artifacts):
    """Read-only Run04 continuation selection; no restore or financial operation."""
    before, origin = read(ROOT / 'preflight.json'), read(ROOT / 'controller-origin.json')
    need(before['source_revision'] == 'dd129cd7d76bafcffe9a0d1b29208aa8c4ad8b03'
         and args.artifact_build == before['artifact_build'] == '0a8682fe975d9b1ccdcba738e50e37e6f40f8254714e474f8605beac4cd6382c'
         and args.worker_build == before['worker_build'] == 'b6f07af743353324c0df64673a1c20acfe6f18ae1adbc583b8a441f929e1262d'
         and before['budgets'] == BUDGETS and before['max_capture_commands'] == MAX_CAPTURES,
         'EXACT_RUN04_ORIGINAL_CONTEXT')
    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=CHECKOUT, text=True).strip()
    need(not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=no'], cwd=CHECKOUT),
         'COMMITTED_RECOVERED_CONTINUATION_REQUIRED')
    subprocess.run(['git', 'merge-base', '--is-ancestor', before['source_revision'], revision], cwd=CHECKOUT, check=True)
    changed = set(subprocess.check_output(['git', 'diff', '--name-only', before['source_revision'], revision],
                                        cwd=CHECKOUT, text=True).splitlines())
    need(changed <= {'crates/cec-wallet/src/pndr_owner_restore.rs', 'crates/cec-wallet/src/runtime_history.rs',
                     'crates/cec-wallet/src/pndr_owner_runtime.rs', 'scripts/dpos-p10.py',
                     'crates/cec-lab/tests/test_dpos_p10_plumbing.py', 'docs/dpos-commission-prefix.md'},
         'WALLET_CONTROLLER_AND_FOCUSED_TEST_CORRECTION_ONLY')
    need(origin['boot_id'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip()
         and time.monotonic() < origin['monotonic_deadline'] and time.time() < origin['unix_deadline']
         and before['shared_journey_sha256'] == lab.digest(CHECKOUT / 'scripts/dpos-p7.py')
         and before['reserve_accounting_sha256'] == lab.digest(CHECKOUT / 'scripts/dpos-p9.py'),
         'ORIGINAL_DEADLINE_AND_SHARED_CODE_UNCHANGED')
    need((ROOT / 'w').stat().st_mode & 0o777 == 0 and (ROOT / 'original-owner-offline.json').is_file()
         and not (ROOT / 'result.json').exists(), 'RETAINED_LOST_DEVICE_BOUNDARY')
    def one(pattern):
        paths = list(ROOT.glob(pattern))
        need(len(paths) == 1, 'EXACT_RETAINED_CONTINUATION_EVIDENCE')
        return paths[0]
    restored_path, loss_path = one('*-independently-restored-pending-owner.json'), one('*-loss-boundary.json')
    restored = read(restored_path)
    destination = ROOT / 'restored/operator'
    need(restored == read(destination / 'owner-paths.json') and restored['disk_reopened'] is True
         and restored['writer_generation'] == 2 and restored['history_policy'] == 'STRICT_EXACT_RETAINED_TRANSCRIPTS'
         and (destination / 'restore-complete').read_bytes() == b'CEC-S26-RESTORED-REOPENED\n'
         and (destination / 'writer-context').stat().st_size == 40
         and int.from_bytes((destination / 'writer-context').read_bytes()[:8], 'big') == 2,
         'COMPLETED_ORIGINAL_KIT_SUCCESSOR')
    capture, observed = retained_capture_operation()
    failed = one('restore-control/*-restored-command-input.json')
    command = read(failed)['command']
    need(command == dict(op='realize_reserve',fee=0, result=capture['confirmed']['reserve_result']['identity'])
         and not failed.with_name(failed.name.replace('-input.json', '-output.json')).exists(),
         'SOLE_FAILED_FIRST_REALIZATION_WITHOUT_RESULT')
    failure = one('captures/*-restored-command')
    need(read(failure / 'result.json')['exit_code'] == 1
         and (failure / 'stdout').read_bytes() == b''
         and (failure / 'stderr').read_bytes() == b'DPOS_P10_ORIGINAL_SERVICE_HISTORY_SUFFIX\nINVALID_REMOTE_EVIDENCE\n'
         and str(failed) in read(failure / 'process.json')['argv'], 'OBSERVED_FAILURE_BEFORE_COMMAND_DISPATCH')
    prior_status = one('restore-control/*-restored-status-output.json')
    require_unrealized_recovered_owner(read(prior_status))
    files = {ROOT / name for name in (
        'preflight.json', 'controller-origin.json', 'runtime.json', 'plan.json', 'provider-plan', 'provider-setup-inputs',
        'service-origin.json', 'funding-origin', 'service-a', 'service-b', 'p/enrollment', 'p/own-receive-enrollment',
        'p/sa/config', 'p/sb/config', 'p/original-kit-binding', 'native/manifest.json', 'native/manifest.sha256',
        'native/artifact-build.json', 'native/engine-genesis.json', 'native/network-descriptor.json',
        'native/pndr-local-authorization.json', 'native/normalized-plan.json', 'original-kit-digests.json',
        'original-owner-offline.json', 'saved-stale-writer-request', 'saved-recovery/operator-original-kit',
        'saved-recovery/operator-trust.json', 'restored/operator/owner-paths.json', 'restored/operator/restore-complete',
        'restored/operator/writer-context', 'restored/operator/same-pair-fence',
        'restored/operator/restored/keyring/identity.txt', 'restored/operator/restored/keyring/current-head',
        'restored/operator/restored/keyring/pndr-publication-v1')}
    files |= observed | {restored_path, loss_path, failed, prior_status} | set(failure.iterdir())
    facts = {str(path.relative_to(ROOT)): lab.digest(path) for path in sorted(files)}
    kit_hashes = read(ROOT / 'original-kit-digests.json')
    need(set(kit_hashes) == {'operator-original-kit', 'operator-trust.json'}
         and all(lab.digest(ROOT / 'saved-recovery' / name) == digest for name, digest in kit_hashes.items()),
         'ORIGINAL_KIT_CARD_NEVER_REFRESHED')
    store = artifacts.Store(create=False)
    original_builds = [store.select(key)[1] for key in (before['artifact_build'], before['worker_build'])]
    need(all(b['provenance']['source_revision'] == before['source_revision']
             and b['provenance']['source_dirty'] is False for b in original_builds), 'ORIGINAL_SOURCE_BOUND_ROLE_BUILDS')
    roles = read(ROOT / 'runtime.json')['roles']
    need(set(original_builds[1]['roles']) == set(shared.ABIS)
         and all(roles[role]['sha256_hex'] == row['sha256'] and lab.digest(Path(roles[role]['path'])) == row['sha256']
                 for role, row in original_builds[1]['roles'].items()), 'ORIGINAL_IMMUTABLE_WORKERS')
    client_id, client = store.select(args.client_build)
    need(set(client['roles']) == {'wallet'} and client['provenance']['source_revision'] == revision
         and client['provenance']['source_dirty'] is False
         and client['provenance']['cargo_lock_sha256'] == lab.digest(CHECKOUT / 'Cargo.lock')
         and client['provenance']['entrypoints']['wallet'] == 'cec-wallet', 'SOURCE_BOUND_WALLET_ONLY_CORRECTION')
    row = client['roles']['wallet']
    store.verify(row['sha256'], row['bytes'])
    wallet = ROOT / 'native/bin' / ('cec-wallet-p10-client-' + row['sha256'])
    need(not wallet.is_symlink() and wallet.stat().st_mode & 0o777 == 0o500
         and wallet.stat().st_size == row['bytes'] and lab.digest(wallet) == row['sha256'], 'IMMUTABLE_NEW_CLIENT_ALIAS')
    run = lab.Run(ROOT / 'native')
    run.enforce_workload_envelope()
    need(all(not any(node['processes'].values()) for node in run.status()['nodes'])
         and roles['wallet']['sha256_hex'] == run.binary_sha256('wallet')
         and roles['helper']['sha256_hex'] == run.binary_sha256('helper')
         and row['sha256'] != roles['wallet']['sha256_hex'], 'ORIGINAL_STOPPED_NATIVE_AND_RUNTIME_UNCHANGED')
    roles = {**roles, 'wallet': dict(path=str(wallet), sha256_hex=row['sha256'])}
    receipt = dict(schema='cec-dpos-s05-p10-recovered-continuation-v1', source_revision=revision,
                   controller_sha256=lab.digest(Path(__file__)), client_build=client_id, wallet_sha256=row['sha256'],
                   original_runtime_build=before['artifact_build'], original_worker_build=before['worker_build'],
                   original_deadline=origin['unix_deadline'], retained_bindings=facts)
    return receipt, run, roles, origin, capture, kit_hashes, read(loss_path), restored


def continue_recovered(args, lab, artifacts):
    receipt, run, roles, origin, capture, kit_hashes, loss, restored = recovered_preflight(args, lab, artifacts)
    review = read(args.review)
    need(all(review.get(k) == v for k, v in receipt.items())
         and review.get('focused_checks') == review.get('independent_review') == 'PASS', 'EXACT_REVIEWED_RECOVERED_CONTINUATION')
    journey = object.__new__(Journey)
    journey.lab, journey.run, journey.roles, journey.deadline = lab, run, roles, origin['monotonic_deadline']
    names = [p.name.split('-')[0] for directory in (ROOT, ROOT / 'captures', ROOT / 'restore-control') for p in directory.iterdir()]
    journey.serial = max([int(n) for n in names if n.isdecimal()] + [0]) + 100
    journey.handovers = len(list(ROOT.glob('*-all-four-handover.json')))
    journey.processes, journey.provider, journey.native_live, journey.lost = [], None, False, True
    journey.clock_origin, journey.last_control, journey.status_cache = read(ROOT / 'service-origin.json')['unix_seconds'], 0, {}
    forecasts = list(ROOT.glob('*-prospective-pndr-capacity.json'))
    need(len(forecasts) == 1, 'ORIGINAL_CAPACITY_FORECAST')
    journey.forecast = read(forecasts[0])
    journey.history, journey.working = ROOT / 'history', ROOT / 'handover-history'
    public = {node['operator_id']: node for node in read(run.path / 'generated-public.json')['validators']}
    journey.nodes = [{**node, **public[node['operator_id']]} for node in run.manifest['validators']]
    journey.tokens = {node['operator_id']: (run.path / 'validators' / node['operator_id'] / 'metrics-token').read_text().strip()
                      for node in journey.nodes}
    try:
        journey.clock()
        journey.record('recovered-client-continuation', receipt)
        journey.provider, _ = journey.spawn('original-providers-recovered-resume',
            [roles['provider']['path'], '--local-current', ROOT / 'provider-plan'])
        journey.wait(lambda: (ROOT / 'p/c.sock').is_socket(), 'RETAINED_PROVIDER_STARTUP', 900)
        journey.record('recovered-continuation-native-start', run.start())
        journey.native_live = True
        journey.wait(lambda: min(journey.health()[1]) >= restored['verified_height'] + 1, 'SAME_NATIVE_RESTART', 300)
        journey.ready()
        statuses = [run.public_request(node['api_address'], dict(operation='get_payment_status',
                    tx_id_hex=capture['candidate']['transaction']), timeout=30) for node in journey.nodes]
        need(all(s.get('status') == 'CHECKPOINTED' and s['checkpoint_height'] == capture['confirmed']['height'] for s in statuses),
             'FOUR_NATIVE_ORIGINAL_CAPTURE_INCLUSIONS')
        capture['inclusion_heights'] = [s['checkpoint_height'] for s in statuses]
        # finish_recovered independently opens the restored owner and checks that
        # no realization plan/candidate/claim exists before preparing its first one.
        return finish_recovered(journey, run, lab, capture, [capture], kit_hashes, loss, restored)
    finally:
        try:
            journey.record('recovered-continuation-native-cleanup', run.stop())
        finally:
            journey.record('recovered-continuation-children-cleanup', journey.stop_children())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('preflight', 'run', 'preflight-recovered', 'continue-recovered'))
    parser.add_argument('--artifact-build', required=True)
    parser.add_argument('--worker-build', required=True)
    parser.add_argument('--engine-guard-candidate', type=Path, required=True)
    parser.add_argument('--review', type=Path)
    parser.add_argument('--client-build')
    args = parser.parse_args()
    os.umask(0o077)
    os.environ['CEC_LAB_REPOSITORY'] = str(CHECKOUT)
    def interrupted(signum, frame):
        raise InterruptedError('OWNED_P10_CONTROLLER_INTERRUPTED')
    signal.signal(signal.SIGTERM, interrupted)
    lab = module('p10_lab', CHECKOUT / 'scripts/cec-lab')
    artifacts = module('p10_artifacts', CHECKOUT / 'scripts/cec_artifacts.py')
    if args.command in ('preflight-recovered', 'continue-recovered'):
        need(args.client_build is not None, 'WALLET_ONLY_CLIENT_BUILD_REQUIRED')
        if args.command == 'preflight-recovered':
            result = recovered_preflight(args, lab, artifacts)[0]
        else:
            need(args.review is not None, 'RECOVERED_CONTINUATION_REVIEW_REQUIRED')
            result = continue_recovered(args, lab, artifacts)
        print(json.dumps(result, sort_keys=True))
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
