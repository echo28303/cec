#!/usr/bin/env python3
"""Recover an existing protected SHARE opening, then claim one disjoint prefix."""
from __future__ import annotations
import argparse
from fractions import Fraction
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import time

CHECKOUT = Path(__file__).resolve().parents[1]
ROOT = CHECKOUT / '.local/CEC-DPoS/S05-P11/run-01'


def module(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    value = importlib.util.module_from_spec(spec)
    sys.modules[name] = value
    loader.exec_module(value)
    return value


recovery = module('p11_original_pair_transport', CHECKOUT / 'scripts/dpos-p10.py')
shared, base = recovery.shared, recovery.base
need, read, save, put = shared.need, shared.read, shared.save, shared.put
BUDGETS = {**shared.BUDGETS, 'controller_seconds': 10800,
           'checkpoint_interval_ms': 6000, 'restore_seconds': 7200}
# Prospective operational room, checked against measured preparation evidence in
# the reviewed preflight. These bounds change no signed grant or protocol quota.
STAGE_SECONDS = dict(setup=600, c1=1200, recovery=2700, c2=1200,
                     final_reopen_replays=1200, correction_margin=1800)
PREPARATION_GATES = ('frozen_namespace_abi', 'same_pair_fence_cold_successor',
                     'original_kit_history', 'exact_retained_history', 'genuine_share_archive')
NATIVE_AUDIT_CASES = (
    ('dpos_owner_tests::genuine_p11_restored_native_view_refuses_private_opening_and_cursor_substitution',
     'CEC_DPOS_P11_NATIVE_OWNER_CONFIG'),
    ('pndr_owner_runtime::archive_codec_settings_tests::p11_published_loader_refuses_open_worker_as_sealer',
     'CEC_PNDR_P11_PUBLISHED_CONFIG'),
)


def binding(profile, identities, workers):
    return dict(capacity_id_hex=profile['dpos_i5_local_profile_hex'],
                owners=[dict(owner='o', owner_key_hex=identities['owners']['operator'],
                             owner_root=str(ROOT / 'w/operator'), endpoint_root=str(ROOT / 'p'))],
                restored_owner_root=str(ROOT / 'restored/operator'),
                workers={role: {**workers[role], 'abi': abi} for role, abi in shared.ABIS.items()})


def plan(profile, identities, workers):
    value = base.plan(profile, identities)
    value['dpos_p11'] = value.pop('dpos_p3')
    value['dpos_p11'].update(local_profile_hex=profile['dpos_p11_local_profile_hex'],
                            trust_seconds=3000, evidence_seconds=3600, unbonding_seconds=4200)
    value['local']['checkpoint_interval_ms'] = BUDGETS['checkpoint_interval_ms']
    value['dpos_p11_binding'] = binding(profile, identities, workers)
    return value


def preflight(args, lab, artifacts):
    need(CHECKOUT == Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source'), 'EXACT_P11_CHECKOUT')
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
    _, guard = lab.reference_guard_candidate(args.engine_guard_candidate, dpos_p11=True)
    need(guard['binary_sha256'] == build['roles']['engine_guard']['sha256'], 'P11_GUARD_BUILD_BINDING')
    generator = store.object(build['roles']['generator']['sha256'])
    profile, _, _ = lab.reference_profile_identity(generator, build['roles']['generator']['sha256'])
    workers = {role: dict(path=str(store.object(row['sha256'])), sha256_hex=row['sha256'])
               for role, row in worker_build['roles'].items()}
    identities = dict(owners={name: f'{i:064x}' for i, name in enumerate(
        ('alice', 'bob', 'carol', 'dave', 'reserve', 'operator'), 1)},
        admission_key_hex='d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')
    with tempfile.TemporaryDirectory(prefix='cec-p11-plan-') as temporary:
        path = Path(temporary) / 'plan.json'
        raw = base.encoded(plan(profile, identities, workers))
        put(path, raw)
        normalized, _ = lab.validated_local_plan(generator, build['roles']['generator']['sha256'], path, raw)
    subprocess.run(['bwrap', '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc',
                    '--unshare-user', '--die-with-parent', '/usr/bin/true'],
                   check=True, capture_output=True, timeout=30)
    need(sum(STAGE_SECONDS.values()) < BUDGETS['controller_seconds']
         < BUDGETS['funded_seconds'] - BUDGETS['monetary_margin_seconds'], 'FINITE_FORECAST_AND_SIGNED_HORIZON')
    return dict(schema='cec-dpos-s05-p11-preflight-v1', source_revision=revision,
                artifact_build=build_id, worker_build=worker_id,
                controller_sha256=lab.digest(Path(__file__)),
                shared_journey_sha256=lab.digest(CHECKOUT / 'scripts/dpos-p7.py'),
                recovery_transport_sha256=lab.digest(CHECKOUT / 'scripts/dpos-p10.py'),
                normalized_template_sha256=hashlib.sha256(base.encoded(normalized)).hexdigest(),
                profile=profile, budgets=BUDGETS, stage_forecast_seconds=STAGE_SECONDS,
                capacity=lab.capacity_report(normalized), max_operations=2, native_started=False), store, build, workers


def verify_native_audit_test(value, lab):
    need(isinstance(value, dict) and set(value) == {'path', 'sha256'}, 'EXACT_NATIVE_AUDIT_EXECUTABLE_PIN')
    path = Path(value['path'])
    need(path.is_absolute() and path.resolve() == path and not path.is_symlink()
         and path.is_file() and stat.S_IMODE(path.stat().st_mode) == 0o500
         and isinstance(value['sha256'], str) and len(value['sha256']) == 64
         and lab.digest(path) == value['sha256'], 'IMMUTABLE_NATIVE_AUDIT_EXECUTABLE_IDENTITY')
    return dict(path=str(path), sha256=value['sha256'])


def restored_reopen_config(root, reopened):
    outputs = list((root / 'restore-control').glob('*-restored-reopen-output.json'))
    need(outputs and all(path.name.split('-')[0].isdecimal() for path in outputs),
         'EXACT_POST_C2_REOPEN_OBSERVATION')
    output = max(outputs, key=lambda path: int(path.name.split('-')[0]))
    need(read(output) == reopened, 'EXACT_POST_C2_REOPEN_OBSERVATION')
    request = read(output.with_name(output.name.replace('-output.json', '-input.json')))
    need(type(request.get('height')) is int and request['height'] > 0 and request.get('command') is None,
         'EXACT_POST_C2_REOPEN_REQUEST')
    restored = root / 'restored/operator'
    configs = list(restored.glob(f"owner-open-{request['height']}-*.json"))
    need(len(configs) == 1 and configs[0].resolve() == configs[0] and not configs[0].is_symlink(),
         'EXACT_POST_C2_REOPEN_CONFIG')
    config = read(configs[0])
    need(config['owner_root'] == str(restored) and config['open_mode'] == 'published'
         and config['history_target'] == request['height'], 'EXACT_POST_C2_REOPEN_CONFIG')
    return configs[0]


def materialized_audit(state, count):
    """Validate diagnostic shape only; the wallet's native/private audit owns truth."""
    audit = state.get('share_recovery_audit')
    need(state.get('current_protection_verified') is True and isinstance(audit, dict)
         and len(state['claims']) == len(state['plans']) == len(state['candidates']) == count
         and len(audit['claims']) == count and not state['reserve_results']
         and all(row['action'] == 1 for row in state['plans'] + state['candidates'])
         and all(row['unspent'] is True and row['units'] > 0 for row in audit['claims'])
         and {row['claim'] for row in state['claims']} == {row['claim'] for row in audit['claims']},
         'EXACT_CONFIRMED_MATERIALIZED_SHARE_OWNER')
    return audit


def consumed_pools(audit):
    return [{key: row[key] for key in ('pool', 'cursor', 'claimed_units')}
            for row in audit['pools']]


def require_recovered_c1(state, oracle):
    audit = materialized_audit(state, 1)
    need(audit['claims'] == oracle['claims'] and consumed_pools(audit) == oracle['consumed_pools'],
         'EXACT_RECOVERED_C1_OPENING_AND_CURSOR')
    return audit


def claim_accounting(final, cutoffs, operations, pool):
    """Exact units and current asset values from authenticated replay summaries."""
    def selected(summary):
        rows = [row for row in summary['staking']['pools'] if row['pool_id_hex'] == pool]
        need(len(rows) == 1, 'EXACT_ACCOUNTED_POOL')
        return rows[0]
    current = selected(final)
    minted = [int(selected(summary)['commission_units']) for summary in cutoffs]
    c1, c2 = (operations[label]['candidate'] for label in ('C1', 'C2'))
    need([summary['height'] for summary in cutoffs]
         == [c1['selection']['through_height'], c2['selection']['through_height']]
         and c1['units'] == minted[0] and c2['units'] == minted[1] - minted[0],
         'EXACT_M_H2_MINUS_M_H1_NO_REISSUE')
    claimed = c1['units'] + c2['units']
    outstanding = int(current['commission_units']) - minted[1]
    need(claimed == minted[1] == int(current['commission_materialized_units'])
         and outstanding >= 0 and claimed + outstanding == int(current['commission_units']),
         'CLAIMED_AND_OUTSTANDING_EXACT_CUTOFF_ACCOUNTING')
    backing, supply = int(current['backing_quanta']), int(current['supply_units'])
    need(backing >= 0 and supply > 0, 'AUTHENTICATED_CURRENT_POOL_VALUE_DOMAIN')
    claims = {}
    for label, candidate in (('C1', c1), ('C2', c2)):
        value = Fraction(candidate['units'] * backing, supply * 4096)
        claims[label] = dict(commitment=candidate['output_commitment'], units=candidate['units'],
                             current_asset_value_atoms=dict(numerator=str(value.numerator),
                                                            denominator=str(value.denominator)))
    return dict(pool=pool, F=final['height'], authenticated_state_hash=final['state_hash_hex'],
                backing_quanta=str(backing), supply_units=str(supply), quanta_per_atom=4096,
                cutoff_minted_units=[dict(height=summary['height'], state_hash=summary['state_hash_hex'],
                                         minted_units=units) for summary, units in zip(cutoffs, minted)],
                claimed_units=claimed, outstanding_units=outstanding,
                minted_at_F=int(current['commission_units']), claims=claims,
                bonded_nonspendable=True)


class Journey(recovery.Journey):
    root = ROOT
    budgets = BUDGETS
    profile = 'p11'
    max_operations = 2

    def isolation_root(self):
        # Hide every earlier DPoS run and controller oracle, then allow only the
        # original public/kit/services and this absent/restored namespace.
        return self.root.parent.parent

    def excluded_fixtures(self):
        return [self.isolation_root() / 'S05-P10', self.root.parent / 'run-02',
                self.root.parent / 'run-03']

    def check_pre_loss_state(self, state):
        audit = materialized_audit(state, 1)
        need(audit['claims'][0]['predecessor'] == 0, 'ONE_ORIGINAL_C1_BEFORE_LOSS')

    def loss_probes(self):
        return dict(evidence_oracle=self.root / 'evidence-only-c1.json')

    def native_audit(self, reopened):
        # Both ignored cases use the actual just-reopened successor. The native
        # negative case edits only detached encrypted copies and proves the
        # selected original generation/selection did not change.
        selected = verify_native_audit_test(self.native_audit_test, self.lab)
        config = restored_reopen_config(self.root, reopened)
        config_sha256 = self.lab.digest(config)
        results = []
        for case, variable in NATIVE_AUDIT_CASES:
            argv = self.sandbox(['--setenv', variable, config, selected['path'], case,
                                 '--ignored', '--exact', '--nocapture', '--test-threads=1'])
            started = time.monotonic()
            process, folder = self.spawn('native-audit-' + variable.lower(), argv)
            end = started + self.left(self.budgets['phase_seconds'])
            try:
                while process.poll() is None:
                    need(time.monotonic() < end, 'FINITE_NATIVE_AUDIT_EXPIRED')
                    self.clock()
                    if self.native_live and time.monotonic() - self.last_control >= 2:
                        self.ready()
                    time.sleep(.25)
            except BaseException:
                self.stop_process(process)
                raise
            elapsed = time.monotonic() - started
            save(folder / 'result.json', dict(exit_code=process.returncode, elapsed_seconds=elapsed))
            stdout = folder / 'stdout'
            need(process.returncode == 0 and stdout.stat().st_size <= 1024*1024,
                 'GENUINE_NATIVE_AUDIT_LIBTEST_FAILED')
            # A zero-test filter exits successfully too. Require actual exact
            # execution without treating libtest's human stdout as JSON.
            raw = stdout.read_bytes()
            need(b'running 1 test\n' in raw and f'test {case} ... ok'.encode() in raw,
                 'GENUINE_NATIVE_AUDIT_EXACT_CASE_NOT_EXECUTED')
            results.append(dict(case=case, exit_code=process.returncode, elapsed_seconds=elapsed,
                                capture=str(folder), executable=selected, config=str(config),
                                config_sha256=config_sha256, executed_exactly_one=True))
        return self.record('genuine-restored-native-private-audit', dict(status='PASS', cases=results))

    def lose_device(self, state):
        loss = super().lose_device(state)
        # Original history remains preserved. New controller-only observations
        # never become restore inputs and never overwrite the lost cache.
        self.history = self.root / 'observer-history'
        self.working = self.root / 'observer-handover-history'
        self.history.mkdir(mode=0o700)
        self.working.mkdir(mode=0o700)
        return loss


def complete(journey, run, lab):
    journey.phase('protect', height=1)
    kit = journey.phase('save-kit', height=1)
    journey.record('original-kit-before-C1', kit)
    kit_hashes = {name: lab.digest(ROOT / 'saved-recovery' / name)
                  for name in ('operator-original-kit', 'operator-trust.json')}
    save(ROOT / 'original-kit-digests.json', kit_hashes)
    initial_owner = journey.phase('status', height=1)
    ordinary = {key: initial_owner[key] for key in ('tree_root', 'tree_size')}
    need(initial_owner['claims'] == initial_owner['plans'] == initial_owner['candidates'] == [],
         'ORIGINAL_KIT_PREDATES_ANY_CLAIM_PLAN')
    pools = read(run.path / 'generated-public.json')['native_genesis_pools']
    selected = [p for p in pools if p['commission'] == 250000]
    need(len(selected) == 1 and selected[0]['financial_owner_hex'] == read(ROOT / 'identities.json')['owners']['operator'],
         'ORIGINAL_FINANCIAL_OWNER')
    pool = selected[0]['pool_id_hex']
    save(ROOT / 'owner-ready-start.json', run.start())
    journey.native_live = True
    journey.ready()
    h1, _ = journey.prefix()
    prepared = journey.phase(command=dict(op='commission',fee=0, pool=pool, through_height=h1), height=h1)
    plan1 = prepared['result']['plan']
    proved = journey.phase(command=dict(op='prove', plan=plan1))
    candidate1 = shared.exact_candidate(proved, plan1)
    need(candidate1['action'] == 1 and candidate1['outputs'] == 1 and candidate1['units'] > 0
         and candidate1['selection'] == dict(predecessor=0, through_height=h1), 'FIRST_POSITIVE_SHARE_PREFIX')
    operations_list = []
    c1, confirmed = recovery.settle(journey, 'C1', plan1, candidate1, operations_list)
    protected = journey.phase('reopen')
    audit = materialized_audit(protected, 1)
    need(protected['claims'] == confirmed['claims'], 'C1_POST_CONFIRM_PUBLISHED_REOPEN')
    oracle = dict(claims=audit['claims'], consumed_pools=consumed_pools(audit))
    save(ROOT / 'evidence-only-c1.json', oracle)
    journey.record('C1-protected-before-loss', dict(h1=h1, inclusion=c1['confirmed']['height'],
                   candidate=candidate1, protected_selection=protected['protected_selection'],
                   oracle_sha256=lab.digest(ROOT / 'evidence-only-c1.json')))
    need(all(lab.digest(ROOT / 'saved-recovery' / name) == digest for name, digest in kit_hashes.items()),
         'ORIGINAL_KIT_UNCHANGED_BEFORE_LOSS')
    journey.wait(lambda: min(journey.health()[1]) > protected['height'] + 1, 'ORDINARY_POST_CONFIRM_REWARDS', 300)
    journey.record('saved-old-publication-request', journey.phase('save-stale-writer'))
    loss = journey.lose_device(protected)
    # One ordinary restore performs the same-pair FENCE. No artificial second
    # interruption or duplicate FENCE is needed for this unchanged persistence path.
    restored = journey.phase('restore')
    journey.record('independently-restored-materialized-owner', restored)
    stale_refusal = journey.phase('check-stale-writer')
    recovered = journey.phase('status')
    require_recovered_c1(recovered, oracle)
    journey.record('recovered-exact-C1-before-any-C2', recovered)
    h2, _ = journey.prefix()
    need(h2 > h1, 'LATER_AUTHENTICATED_C2_CUTOFF')
    prepared2 = journey.phase(command=dict(op='commission',fee=0, pool=pool, through_height=h2), height=h2)
    plan2 = prepared2['result']['plan']
    proved2 = journey.phase(command=dict(op='prove', plan=plan2))
    candidate2 = shared.exact_candidate(proved2, plan2)
    need(candidate2['action'] == 1 and candidate2['outputs'] == 1 and candidate2['units'] > 0
         and candidate2['selection'] == dict(predecessor=h1, through_height=h2)
         and candidate2['source'] != candidate1['source'], 'C2_ONLY_DISJOINT_RECOVERED_PREFIX')
    c2, confirmed2 = recovery.settle(journey, 'C2', plan2, candidate2, operations_list)
    reopened = journey.phase('reopen')
    materialized_audit(reopened, 2)
    need(reopened['claims'] == confirmed2['claims']
         and [row for row in reopened['share_recovery_audit']['claims'] if row['claim'] == candidate1['output_commitment']]
         == oracle['claims'], 'RESTORED_SUCCESSOR_RETAINS_EXACT_C1_AND_C2')
    native_audit_tests = journey.native_audit(reopened)
    f, _ = journey.prefix(all_nodes=True)
    owner = journey.phase('status', height=f)
    materialized_audit(owner, 2)
    need(all(owner[key] == value for key, value in ordinary.items()), 'UNCHANGED_ORDINARY_NOTE_TREE')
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
    operations = dict(C1=c1, C2=c2)
    accounting = shared.reconcile(replays[0], {p['pool_id_hex']: p['initial_power'] for p in pools}, operations, owner)
    cutoffs = [journey.call('cutoff-replay-' + str(h), [run.binary('generator'), '__replay', run.path,
               journey.working / journey.nodes[0]['operator_id'], h], BUDGETS['replay_seconds']) for h in (h1, h2)]
    private_claim_accounting = claim_accounting(replays[0], cutoffs, operations, pool)
    need(all(lab.digest(ROOT / 'saved-recovery' / name) == digest for name, digest in kit_hashes.items()),
         'ORIGINAL_KIT_NEVER_REFRESHED')
    stopped = journey.stop_children()
    native_status = run.status()
    need(all(not any(n['processes'].values()) for n in native_status['nodes']), 'ALL_OWNED_NATIVE_STOPPED')
    result = dict(schema='cec-dpos-s05-p11-result-v1', status='PASS', h1=h1, h2=h2, F=f, F_plus_one=f + 1,
                  original_kit_digests=kit_hashes, loss=loss, restore=restored, evidence_only_oracle=oracle,
                  recovered_C1=recovered, stale_writer_refusal=stale_refusal, accounting=accounting,
                  operations=operations, cutoff_replays=cutoffs, private_claim_accounting=private_claim_accounting,
                  owner=owner, replays=replays, native_audit_tests=native_audit_tests,
                  handovers=journey.handovers, final_live_financial_authorities=final_financial,
                  stopped_signing_highwaters={k: v['height'] for k, v in terminal.items()},
                  stopped_children=stopped, native_status=native_status)
    save(ROOT / 'result.json', result)
    return dict(status='PASS', root=str(ROOT), h1=h1, h2=h2, F=f, F_plus_one=f + 1)


def verify_review(before, review):
    # Timings may reuse compatible P7 SHARE and P10 restore preparation evidence.
    # They forecast work before this fixture; they do not claim an earlier P11
    # native run. The review records the commands, identities and reuse scope.
    identity = ('source_revision', 'artifact_build', 'worker_build', 'controller_sha256',
                'shared_journey_sha256', 'recovery_transport_sha256', 'normalized_template_sha256')
    need(all(review.get(k) == before[k] for k in identity)
         and review.get('focused_checks') == review.get('independent_review') == 'PASS', 'EXACT_REVIEWED_PREFLIGHT')
    checks = review.get('preparation_checks', {})
    need(all(checks.get(gate) == 'PASS' for gate in PREPARATION_GATES), 'FROZEN_CHANGED_BOUNDARIES_PREFLIGHTED')
    measurements = checks.get('observed_seconds', {})
    need(set(measurements) == set(STAGE_SECONDS) - {'correction_margin'}
         and all(type(value) in (int, float) and 0 < value <= STAGE_SECONDS[key]
                 for key, value in measurements.items()), 'MEASURED_PREPARATION_FITS_PROSPECTIVE_FORECAST')


def execute(args, lab, before, store, build, workers):
    review = read(args.review)
    verify_review(before, review)
    native_audit_test = verify_native_audit_test(review['preparation_checks'].get('native_audit_test'), lab)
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
        save(ROOT / 'identity-input.json', dict(schema='cec-dpos-s05-p11-identity-v1', root=str(ROOT)))
        base.call('identities', [store.object(build['roles']['wallet']['sha256']), 'dpos-genesis', 'identity',
                  ROOT / 'identity-input.json', ROOT / 'identities.json'], 300, ROOT / 'captures')
        save(ROOT / 'plan.json', plan(before['profile'], read(ROOT / 'identities.json'), workers))
        base.call('initialize', [sys.executable, '-B', CHECKOUT / 'scripts/cec-lab', 'init',
                  '--artifact-build', before['artifact_build'], '--engine-guard-candidate', args.engine_guard_candidate,
                  '--input', ROOT / 'plan.json', '--run', ROOT / 'native'], 1800, ROOT / 'captures')
        run = lab.Run(ROOT / 'native')
        roles = {**workers, **{role: dict(path=run.binary(role), sha256_hex=run.binary_sha256(role))
                              for role in ('wallet', 'helper')}}
        save(ROOT / 'runtime.json', dict(schema='cec-dpos-s05-p11-runtime-v1', native_directory=str(run.path), roles=roles))
        journey = Journey(lab, run, roles, deadline)
        journey.native_audit_test = native_audit_test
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('preflight', 'run'))
    parser.add_argument('--artifact-build', required=True)
    parser.add_argument('--worker-build', required=True)
    parser.add_argument('--engine-guard-candidate', type=Path, required=True)
    parser.add_argument('--review', type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    os.environ['CEC_LAB_REPOSITORY'] = str(CHECKOUT)
    def interrupted(signum, frame):
        raise InterruptedError('OWNED_P11_CONTROLLER_INTERRUPTED')
    signal.signal(signal.SIGTERM, interrupted)
    lab = module('p11_lab', CHECKOUT / 'scripts/cec-lab')
    artifacts = module('p11_artifacts', CHECKOUT / 'scripts/cec_artifacts.py')
    before, store, build, workers = preflight(args, lab, artifacts)
    if args.command == 'preflight':
        result = before
    else:
        need(args.review is not None, 'P11_REVIEW_RECORD_REQUIRED')
        result = execute(args, lab, before, store, build, workers)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
