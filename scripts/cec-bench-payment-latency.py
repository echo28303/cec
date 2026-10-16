#!/usr/bin/env python3
"""One fresh, paced native n4 dependent chain; a local development baseline only.

The first three transfers are the bounded smoke/warmup. Any failure stops the
chain: there are no payment retries, replacement samples or network restarts.
Private state stays under .local/payment-latency; export requires the existing
all-wallet privacy scanner. No qualification or PNDR files are touched.
"""
from __future__ import annotations
import argparse
import csv
import importlib.util
import json
import os
from pathlib import Path
import random
import signal
import statistics
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    sys.modules[name] = result
    spec.loader.exec_module(result)
    return result


B = module('latency_payment100', ROOT / 'scripts/cec-bench-payment100.py')
SCENARIO = module('latency_scenario', ROOT / 'scripts/cec-scenarios.py')
NS, SECOND = time.monotonic_ns, 1_000_000_000
TOTAL, WARMUP, PACE = 33, 3, 5
STAGES = ('sender_preparation_ns', 'native_proof_ns', 'submission_to_receipt_ns',
          'submission_to_spendability_ns', 'operation_to_receipt_ns', 'operation_to_spendability_ns')
BOUNDARIES = {
    'sender_preparation_ns': 'Parent monotonic clock immediately before spawning send -> wallet_prepare_complete (durable preparation, before submit).',
    'native_proof_ns': 'native_proof_started -> native_proof_complete, existing upstream native proof-builder hooks.',
    'submission_to_receipt_ns': 'submit_request_started -> first successful recipient_verification_complete in an independent receiving CLI.',
    'submission_to_spendability_ns': 'submit_request_started -> completion observation of first successful receive reporting received_spendable=true.',
    'operation_to_receipt_ns': 'Parent send spawn clock -> first successful recipient_verification_complete.',
    'operation_to_spendability_ns': 'Parent send spawn clock -> independently verified spendability command completion observation.',
    'validator_cold_verification_ns': 'Per validator COLD_VERIFICATION STARTED -> SUCCESS/ERROR: strict authorization plus native proof, with small bookkeeping/event-sink overhead; excludes parse and permit wait.',
    'validator_verification_ns': 'Per validator VERIFICATION STARTED -> SUCCESS/ERROR: broader parse/cache/root-check path; not pure cryptography.',
}


class Stop(Exception):
    pass


def require(condition, code):
    if not condition:
        raise Stop(code)


def stats(values, expected=None):
    values = list(values)
    known = [v for v in values if isinstance(v, int) and v >= 0]
    return dict(n=len(known), missing=(len(values) if expected is None else expected)-len(known),
                min_ns=min(known) if known else None, median_ns=statistics.median(known) if known else None,
                mean_ns=statistics.mean(known) if known else None, max_ns=max(known) if known else None)


def duration(start, end):
    return end-start if isinstance(start, int) and isinstance(end, int) and end >= start else None


def wallet_code(record):
    # Only fixed, secret-safe CLI error classes may leave the private directory.
    raw = Path(record['directory'], 'stderr').read_bytes()
    if raw in (b'DEPENDENT_INPUT_NOT_CONSUMED\n', b'DEPENDENT_LINK\n'):
        return raw.decode().strip()
    return SCENARIO.wallet_error_code(raw)


def source():
    def git(*args):
        return subprocess.check_output(['git', *args], cwd=ROOT)
    paths = git('ls-files', '-co', '--exclude-standard', 'crates', 'scripts', 'artifacts',
                '.cargo', 'Cargo.toml', 'Cargo.lock').decode().splitlines()
    return dict(revision=git('rev-parse', 'HEAD').decode().strip(),
                local_modifications=git('status', '--porcelain').decode().splitlines(),
                files_sha256={p: B.sha(ROOT/p) for p in sorted(set(paths)) if (ROOT/p).is_file()},
                cargo_lock_sha256=B.sha(ROOT/'Cargo.lock'))


def worker(base):
    B.namespace_setup()
    lab = B.load_driver()
    commands = B.Commands(base)
    plan = B.read(ROOT/'crates/cec-lab/examples/local-plan.json')
    # Only one wallet is funded, with one note. No unrelated notes can be selected.
    fee = int(plan['fixed_fee_atomic'])
    initial = fee*(TOTAL+100)
    names = ['chain0', 'chain1', 'chain2']
    plan['wallets'] = [dict(name=n, allocations_atomic=[str(initial)] if i == 0 else [])
                       for i, n in enumerate(names)]
    require(plan['validator_count'] == 4 and plan['local']['checkpoint_interval_ms'] == 15000,
            'MAINTAINED_PLAN_CHANGED')
    B.validate_network_budget(plan)
    B.dump(base/'plan.json', plan)
    event_dir = base/'node-events'
    event_dir.mkdir(mode=0o700)
    rows, configs, addresses = [], [], []
    run = None
    outcome = dict(status='BLOCKED', blocker=None, smoke='NOT_RUN', fee_accounting='NOT_RUN')
    B.dump(base/'private-ledger.json', rows)

    class MeasuredRun(lab.Run):
        def public_request(self, address, body, timeout=5):
            return B.bounded_public_read(lab, address, body, timeout)

        def spawn(self, operator, kind, processes):
            old = os.environ.get('CEC_BENCH_NODE_EVENTS')
            try:
                if kind == 'node':
                    os.environ['CEC_BENCH_NODE_EVENTS'] = str(event_dir/(operator['operator_id']+'.jsonl'))
                else:
                    os.environ.pop('CEC_BENCH_NODE_EVENTS', None)
                return super().spawn(operator, kind, processes)
            finally:
                if old is None:
                    os.environ.pop('CEC_BENCH_NODE_EVENTS', None)
                else:
                    os.environ['CEC_BENCH_NODE_EVENTS'] = old

    def wallet(label, index, command, sample=1, options=(), events=False):
        role = 'sender' if command == 'send' else 'receiver'
        return commands.run(label, [run.binary('wallet'), command, '--config', str(configs[index]),
                                    *map(str, options)], 120, role, sample, events)

    def checked(record, stage):
        require(not record['timed_out'], stage+'_TIMEOUT')
        require(record['exit_code'] == 0, stage+'_'+wallet_code(record))
        require(isinstance(record['value'], dict), stage+'_NO_JSON')
        return record['value']

    def metrics():
        result = []
        for node in run.manifest['validators']:
            start = NS()
            try:
                token = (run.path/'validators'/node['operator_id']/'metrics-token').read_text().strip()
                value = lab.request(node['api_address'], {'operation':'get_metrics'}, token=token)
                result.append(dict(validator=node['operator_id'], start_ns=start, end_ns=NS(),
                                   verification=value['verification']))
            except Exception:
                result.append(dict(validator=node['operator_id'], start_ns=start, end_ns=NS(),
                                   unavailable=True))
        return result

    def wait_status(row, recipient, accepted, label):
        deadline = time.monotonic()+90
        polls = []
        row[label] = polls
        while time.monotonic() < deadline:
            start = NS()
            try:
                value = lab.request(run.manifest['validators'][recipient]['api_address'],
                                    dict(operation='get_payment_status', tx_id_hex=row['tx']))
                status = value.get('status')
                polls.append(dict(start_ns=start, end_ns=NS(), status=status))
                if status in accepted:
                    return value
            except Exception:
                polls.append(dict(start_ns=start, end_ns=NS(), status='READ_ERROR'))
            time.sleep(.25)
        raise Stop(label.upper()+'_TIMEOUT')

    try:
        args = argparse.Namespace(input=str(base/'plan.json'), run_dir=str(base/'network'),
            engine=str(ROOT/'.local/bin/cometbft-v0.38.26-cec-p0-deps'),
            helper=str(ROOT/'.local/bin/cec-engine-observer'), engine_guard_candidate=None,
            native_peer_proxies=False, node=str(ROOT/'target/release/cec-node'),
            wallet=str(ROOT/'target/release/cec-wallet'), generator=str(ROOT/'target/release/cec-lab'))
        lab.initialize(args)
        run = MeasuredRun(base/'network')
        run.start()
        for i, name in enumerate(names):
            config = B.read(run.path/'wallet-configs'/(name+'.json'))
            config.update(api_address=run.manifest['validators'][i]['api_address'], proof_threads=2)
            path = base/'configs'/(name+'.json')
            B.dump(path, config)
            configs.append(path)
            addresses.append(checked(wallet(f'init-address-{i}', i, 'address'), 'INITIAL_ADDRESS')['address'])
            value = checked(wallet(f'init-sync-{i}', i, 'status'), 'INITIAL_SYNC')
            require(int(value['balances_atomic']['SPENDABLE']) == (initial if i == 0 else 0)
                    and not value['pending_tx_ids'], 'INITIAL_FUNDING_MISMATCH')
        require(len(set(addresses)) == 3, 'WALLET_IDENTITY_COLLISION')
        B.dump(base/'addresses.json', addresses)
        # Preallocate random public sample labels; export never carries order/edges.
        labels = list(range(1, TOTAL+1))
        random.SystemRandom().shuffle(labels)
        for i in range(TOTAL):
            if i:
                started = NS()
                time.sleep(PACE)
                rows[-1]['pacing_ns'] = NS()-started
            sender, recipient = i % 3, (i+1) % 3
            request = base/'requests'/f'{i+1:03}.json'
            B.dump(request, dict(address=addresses[recipient], amount=initial-(i+1)*fee))
            row = dict(ordinal=i+1, sample=f's{labels[i]:03}', phase='warmup' if i<WARMUP else 'measured',
                       sender=sender, recipient=recipient, request=str(request), outcome='RUNNING', receives=[])
            rows.append(row)
            B.dump(base/'private-ledger.json', rows)
            row['metrics_before'] = metrics()
            sent = wallet(f'send-{i+1:03}', sender, 'send', i+1, ('--request', request), True)
            row['send'] = sent
            prepared_value = B.sender_value(sent)
            if prepared_value.get('tx_id_hex'):
                row['tx'] = prepared_value['tx_id_hex']
            B.dump(base/'private-ledger.json', rows)
            value = checked(sent, 'SEND')
            row['tx'] = value['tx_id_hex']
            events = B.jsonl(Path(sent['directory'])/'wallet.jsonl')
            prepared = next((e for e in events if e.get('stage') == 'transaction_prepared'), {})
            require(prepared.get('input_count') == 1 and prepared.get('real_output_count') == 1
                    and prepared.get('change_created') is False, 'UNEXPECTED_NOTE_SHAPE')
            require(value.get('admission_reported') is True, 'SUBMISSION_UNRESOLVED')
            wait_status(row, recipient, {'FINAL_NOT_YET_SPENDABLE', 'CHECKPOINTED'}, 'receipt_polls')
            for attempt in range(1, 3):
                received = wallet(f'receive-{i+1:03}-{attempt}', recipient, 'receive', i+1,
                                 ('--request', request, '--tx-id', row['tx']), True)
                row['receives'].append(received)
                B.dump(base/'private-ledger.json', rows)
                value = checked(received, 'RECEIVE')
                require(value.get('receipt_independently_verified') is True, 'RECEIPT_NOT_VERIFIED')
                if value.get('received_spendable') is True:
                    row['spendable_observed_ns'] = received['end_ns']
                    break
                wait_status(row, recipient, {'CHECKPOINTED'}, 'checkpoint_polls')
            require('spendable_observed_ns' in row, 'SPENDABILITY_NOT_VERIFIED')
            row['metrics_after'] = metrics()
            if i:
                scan = checked(wallet(f'link-scan-{i+1:03}', sender, 'scan'), 'LINK_SCAN')
                job = base/'link-jobs'/f'{i+1:03}.json'
                B.dump(job, dict(run_directory=str(run.path), config=str(configs[sender]),
                    height=scan['height'], prior_request=rows[-2]['request'],
                    prior_tx=rows[-2]['tx'], outgoing_tx=row['tx']))
                link = commands.run(f'link-{i+1:03}', [str(base/'bin/link-check'), str(job)], 120)
                row['link'] = link
                require(checked(link, 'LINK').get('dependent_input_consumed') is True, 'DEPENDENCY_NOT_VERIFIED')
            row['outcome'] = 'PASS'
            if i == WARMUP-1:
                outcome['smoke'] = 'PASS'
                print(json.dumps(dict(smoke='PASS', warmup_completed=WARMUP)), flush=True)
            elif i >= WARMUP:
                print(json.dumps(dict(measured_completed=i+1-WARMUP)), flush=True)
            B.dump(base/'private-ledger.json', rows)
        outcome['status'] = 'PASS'
    except BaseException as error:
        outcome['blocker'] = str(error) if isinstance(error, (Stop, lab.LabError)) else type(error).__name__
        if rows and rows[-1]['outcome'] == 'RUNNING':
            rows[-1].update(outcome='FAIL', failure=outcome['blocker'])
        if outcome['smoke'] == 'NOT_RUN' and rows:
            outcome['smoke'] = 'FAIL'
    finally:
        B.dump(base/'private-ledger.json', rows)
        if run is not None:
            # Same network, read-only financial verification; never submit or restart.
            try:
                verification = run.verify()
                B.dump(base/'network-verification.json', verification)
                complete = sum(r['outcome'] == 'PASS' for r in rows)
                verified = verification['verified']
                require(int(verified['issued_atomic']) == initial
                        and int(verified['burned_atomic']) == complete*fee, 'FEE_ACCOUNTING_MISMATCH')
                outcome['fee_accounting'] = 'PASS'
            except Exception as error:
                outcome['fee_accounting'] = 'BLOCKED'
                outcome['verification_error'] = str(error) if isinstance(error, (Stop, lab.LabError)) else type(error).__name__
                if outcome['status'] == 'PASS':
                    outcome.update(status='BLOCKED', blocker='FINAL_REPLAY_OR_ACCOUNTING_FAILED')
            try:
                stopped = run.stop()
                active = sum(run.check_process(r) for r in run.processes())
                B.dump(base/'cleanup.json', dict(result=stopped, active_owned_processes=active))
            except Exception:
                outcome.update(status='BLOCKED', blocker='OWNED_CLEANUP_FAILED')
        B.dump(base/'commands.json', commands.records)
        B.dump(base/'outcome.json', outcome)
    return 0 if outcome['status'] == 'PASS' else 1


def paired_spans(events, stage):
    """Refuse ambiguous overlapping repeated checks instead of inventing pairs."""
    selected = sorted((e for e in events if e.get('stage') == stage), key=lambda e:e['monotonic_ns'])
    opened, spans, missing, ambiguous = [], [], 0, False
    for e in selected:
        if e['outcome'] == 'STARTED':
            opened.append(e)
            ambiguous |= len(opened) > 1
        elif e['outcome'] in ('SUCCESS', 'ERROR'):
            if len(opened) == 1 and not ambiguous:
                spans.append(dict(duration_ns=duration(opened[0]['monotonic_ns'], e['monotonic_ns']), outcome=e['outcome']))
                opened.clear()
            else:
                missing += 1
                if opened:
                    opened.pop(0)
            if not opened:
                ambiguous = False
    return spans, missing+len(opened)


def export(base):
    rows, outcome = B.read(base/'private-ledger.json'), B.read(base/'outcome.json')
    candidate = base/'export-staging'
    candidate.mkdir(mode=0o700)
    samples, validators = [], []
    for row in rows:
        sent = row.get('send')
        events = B.jsonl(Path(sent['directory'])/'wallet.jsonl') if sent else []
        received = [e for c in row['receives'] if c['exit_code'] == 0
                    for e in B.jsonl(Path(c['directory'])/'wallet.jsonl')]
        at = lambda name: B.event_time(events, name)
        start = sent['start_ns'] if sent else None
        receipt = B.event_time(received, 'recipient_verification_complete')
        spendable = row.get('spendable_observed_ns')
        sample = dict(sample=row['sample'], phase=row['phase'], outcome=row['outcome'],
            failure=row.get('failure'), sender_exit_code=sent['exit_code'] if sent else None,
            sender_timed_out=sent['timed_out'] if sent else None,
            receive_attempts=len(row['receives']), receive_failures=sum(c['exit_code'] != 0 for c in row['receives']),
            receive_timeouts=sum(c['timed_out'] for c in row['receives']),
            poll_count=sum(len(row.get(k, [])) for k in ('receipt_polls', 'checkpoint_polls')),
            poll_errors=sum(p['status'] == 'READ_ERROR' for k in ('receipt_polls', 'checkpoint_polls') for p in row.get(k, [])),
            sender_preparation_ns=duration(start, at('wallet_prepare_complete')),
            native_proof_ns=duration(at('native_proof_started'), at('native_proof_complete')),
            submission_to_receipt_ns=duration(at('submit_request_started'), receipt),
            submission_to_spendability_ns=duration(at('submit_request_started'), spendable),
            operation_to_receipt_ns=duration(start, receipt), operation_to_spendability_ns=duration(start, spendable))
        samples.append(sample)
        for path in (base/'node-events').glob('*.jsonl'):
            events = [e for e in B.jsonl(path) if row.get('tx') and e.get('tx_id_hex') == row['tx']]
            for stage in ('COLD_VERIFICATION', 'VERIFICATION'):
                spans, missing = paired_spans(events, stage)
                validators.append(dict(sample=row['sample'], phase=row['phase'], validator=path.stem,
                                       stage=stage, checks=spans, unpaired_events=missing))
    samples.sort(key=lambda s:s['sample'])
    validators.sort(key=lambda s:(s['sample'], s['validator'], s['stage']))
    counters = []
    fields = ('requests', 'proof_checks', 'authorization_checks', 'proof_ns', 'authorization_ns',
              'hits', 'misses', 'joins', 'state_rechecks', 'queue_waits', 'queue_wait_ns')
    for row in rows:
        for before, after in zip(row.get('metrics_before', []), row.get('metrics_after', [])):
            valid = 'verification' in before and 'verification' in after
            deltas = {k: after['verification'][k]-before['verification'][k] if valid else None for k in fields}
            require(all(v is None or v >= 0 for v in deltas.values()), 'METRIC_COUNTER_REWIND')
            counters.append(dict(sample=row['sample'], phase=row['phase'], validator=before['validator'], **deltas))
    summaries = {}
    for phase, expected in [('warmup', WARMUP), ('measured', TOTAL-WARMUP)]:
        population = [s for s in samples if s['phase'] == phase]
        summaries[phase] = {k:stats((s[k] for s in population), expected) for k in STAGES}
        for validator in sorted({v['validator'] for v in validators}):
            for stage in ('COLD_VERIFICATION', 'VERIFICATION'):
                selected = [v for v in validators if v['phase'] == phase and v['validator'] == validator and v['stage'] == stage]
                summaries[phase][validator+'_'+stage] = dict(
                    **stats(c['duration_ns'] for v in selected for c in v['checks']),
                    failed_checks=sum(c['outcome'] != 'SUCCESS' for v in selected for c in v['checks']),
                    unpaired_events=sum(v['unpaired_events'] for v in selected),
                    payments_without_observed_check=expected-sum(bool(v['checks']) for v in selected))
    manifest = B.read(base/'network/manifest.json') if (base/'network/manifest.json').exists() else {}
    src, prep = B.read(base/'source.json'), B.read(base/'preparation.json')
    result = dict(schema='cec-local-payment-latency-v1', description='Local low-load development baseline',
        **outcome, planned=dict(warmup=3, measured=30),
        counts={phase:dict(attempted=sum(s['phase'] == phase for s in samples),
                          passed=sum(s['phase'] == phase and s['outcome'] == 'PASS' for s in samples),
                          failed=sum(s['phase'] == phase and s['outcome'] != 'PASS' for s in samples),
                          not_run=expected-sum(s['phase'] == phase for s in samples))
                for phase, expected in [('warmup', 3), ('measured', 30)]},
        source=src, build=prep, artifact_build=B.read(base/'network/artifact-build.json') if manifest else None,
        wallet_mode='legacy CLI per operation; maintained vertical scenario has no runtime adapter',
        validator_count=4, settings=B.read(base/'plan.json')['local'], timing_boundaries=BOUNDARIES,
        overhead='Send includes CLI startup, unlock, bootstrap, refresh, selection, proof, local verification and journal persistence. Receive includes startup/unlock/history replay and polling; spendability is an observation at process completion including up to roughly 20 ms parent wait polling. Event logging overhead unquantified. Repeated receives and verification checks retained. No wall-time/CPU equivalence.',
        exclusions='Build, genesis, startup, initial synchronization and the additional five-second pacing are outside payment intervals. Link checks and final replay are also outside intervals. No samples replaced.',
        unavailable='Exact native finality creation time; per-transaction separate pure proof/auth durations (only interval aggregate counters available).',
        privacy='Unordered opaque sample labels, phase, validator and timings only; private requests, amounts, wallets and transaction mappings withheld. Full candidate must pass existing all-wallet scanner before export.',
        repeat_command='python3 -B scripts/cec-bench-payment-latency.py',
        summaries=summaries, samples=samples, validator_checks=validators, validator_interval_counters=counters,
        cleanup={'active_owned_processes':B.read(base/'cleanup.json')['active_owned_processes']}
                if (base/'cleanup.json').exists() else None,
        resolved_workers=manifest.get('resources'),
        cpu_envelope=B.read(base/'network/cpu-envelope.json') if manifest else None)
    # Do not export private run paths from the otherwise public artifact pin.
    if result['artifact_build']:
        result['artifact_build'] = {k:v for k,v in result['artifact_build'].items() if k in ('schema', 'build_id', 'roles')}
    B.dump(candidate/'results.json', result)
    with (candidate/'samples.csv').open('x') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(samples[0]) if samples else ['sample','phase','outcome'])
        writer.writeheader()
        writer.writerows(samples)
    lines = ['# Local CEC payment-latency baseline', '',
        f"Status: **{outcome['status']}**. Blocker: `{outcome['blocker']}`. Smoke: {outcome['smoke']}.", '',
        f"Source `{src['revision']}`; optimized release profile with debug info. Four native validators, unchanged 15-second checkpoint interval, one payment in progress. Legacy wallet CLI.", '',
        'Warm-up and measured populations remain separate. Counts: `'+json.dumps(result['counts'])+'`.', '',
        '| Population / stage | n | missing | min s | median s | mean s | max s |',
        '|---|---:|---:|---:|---:|---:|---:|']
    for phase, groups in summaries.items():
        for name, summary in groups.items():
            if name not in STAGES:
                continue
            values = ['null' if summary[k] is None else f'{summary[k]/SECOND:.6f}' for k in ('min_ns','median_ns','mean_ns','max_ns')]
            lines.append(f"| {phase} / {name} | {summary['n']} | {summary['missing']} | "+' | '.join(values)+' |')
    lines += ['', result['overhead'], '', result['exclusions'], '',
        'Validator distributions in JSON are per check, per validator, and include paired ERROR spans with failed_checks reported separately; parallel validators are never summed into latency. payments_without_observed_check and unpaired_events report coverage separately from missing durations. Explicit interval cache counters distinguish hits and joins; missing cold events alone do not establish cache hits.', '',
        'Timing definitions:']
    lines += [f'- `{key}`: {value}' for key, value in BOUNDARIES.items()]
    lines += ['', 'Hardware, workers, exact source-file hashes, failures, missing values and artifact pins are in results.json. Fee/supply checks are private; exported status: '+outcome['fee_accounting']+'.', '',
        'Run from the repository root: `'+result['repeat_command']+'`.', '',
        'This is a local low-load development baseline. It makes no production, WAN, throughput, security qualification or PNDR acceptance claim. Private state is retained; no network restart or submission retry occurs.', '']
    (candidate/'SUMMARY.md').write_text('\n'.join(lines))
    return candidate


def privacy_export(base, candidate):
    require(B.read(base/'cleanup.json')['active_owned_processes'] == 0, 'OWNED_PROCESSES_REMAIN')
    verification = B.read(base/'network-verification.json')
    manifest = B.read(base/'network/manifest.json')
    rows = B.read(base/'private-ledger.json')
    run = base/'network'
    values = B.read(base/'addresses.json') if (base/'addresses.json').exists() else []
    values += [r['tx'] for r in rows if 'tx' in r]
    B.dump(run/'latency-private-values.json', dict(values=values))
    plan = dict(schema='cec-nsr-privacy-plan-v1', run_directory=str(run),
        history_directory=str(run/verification['evidence']/manifest['validators'][0]['operator_id']),
        history_height=verification['height'], candidate_directory=str(candidate),
        output_file=str(run/'latency-privacy-result.json'), private_values_file=str(run/'latency-private-values.json'),
        expected_wallet_count=3, smoke=False,
        wallets=[dict(wallet_dir=str(run/'wallets'/name), keyring_dir=str(run/'keyrings'/name))
                 for name in ('chain0','chain1','chain2')])
    B.dump(run/'latency-privacy-plan.json', plan)
    from cec_payment100_stats import scan_private_bytes
    forbidden = [v.encode() for v in values]
    forbidden += [p.read_bytes() for p in (run/'validators').glob('*/metrics-token')]
    forbidden += [p.read_bytes() for p in (run/'keyrings').glob('*/identity.txt')]
    for path in candidate.iterdir():
        require(scan_private_bytes(path.read_bytes(), forbidden)['passed'], 'PRIVATE_EXPORT_PATTERN')
    command = B.Commands(base).run('privacy-export', [str(base/'bin/privacy-scan'), str(run/'latency-privacy-plan.json')], 600)
    require(command['exit_code'] == 0, 'ALL_WALLET_PRIVACY_SCAN_FAILED')
    # Move precisely the scanned bytes; no post-scan rewriting.
    candidate.rename(base/'public')
    B.dump(base/'export-readback.json', {p.name:B.sha(p) for p in (base/'public').iterdir()})
    return base/'public'


def cleanup_commands(base):
    """Only exact retained process identities; never kill by name or a stale PID."""
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    for path in sorted((base/'commands').glob('*/active.json'), key=lambda p:p.parent.name != 'network-worker'):
        if (path.parent/'command.json').exists():
            continue
        record = B.read(path)
        process = Path('/proc')/str(record['pid'])
        try:
            fields = (process/'stat').read_text().rsplit(')', 1)[1].split()
            if record['boot_id'] != boot or fields[0] == 'Z' or fields[19] != record['start_ticks']:
                continue
            argv = [a.decode() for a in (process/'cmdline').read_bytes().split(b'\0') if a]
            executable = str((process/'exe').resolve())
            if not command_identity_matches(record, argv, executable, base):
                continue
            os.killpg(record['pid'], signal.SIGKILL)
            try:
                os.waitpid(record['pid'], 0)
            except ChildProcessError:
                pass
        except (FileNotFoundError, ProcessLookupError):
            pass


def command_identity_matches(record, argv, executable, base):
    if argv == record['argv'] and executable == record['executable']:
        return True
    # unshare execs its Python worker in the SAME retained PID/start-tick identity.
    expected = [sys.executable, '-B', str(Path(__file__).resolve()), '--worker', str(base)]
    launcher = ['unshare', '--user', '--map-current-user', '--keep-caps', '--net', *expected]
    return (record['argv'] == launcher and argv == expected
            and executable == str(Path(sys.executable).resolve()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--worker', type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    os.umask(0o077)
    if args.worker:
        return worker(args.worker.resolve())
    host = B.host_preflight()
    host['resource_policy'] = 'Sequential payment; two CLI proof threads; unchanged maintained n4 node settings; eight Cargo jobs.'
    host['cpu_model'] = next((line.split(':',1)[1].strip() for line in Path('/proc/cpuinfo').read_text().splitlines() if line.startswith('model name')), 'UNKNOWN')
    host['kernel'] = os.uname().release
    base = ROOT/'.local/payment-latency'/(time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())+'-'+uuid.uuid4().hex[:8])
    base.mkdir(parents=True, mode=0o700)
    commands = B.Commands(base)
    prep = dict(host=host, profile='release optimized + debuginfo=1', cargo_jobs=8,
                rustc=subprocess.check_output(['rustc','--version'], text=True).strip())
    print(json.dumps(dict(private_run=str(base), stage='build')), flush=True)
    B.dump(base/'source.json', source())
    for label, argv in [
        ('build', ['cargo','build','--locked','--offline','--release','--jobs','8','-p','cec-wallet','-p','cec-node','-p','cec-lab','--bins']),
        ('build-helpers', ['cargo','build','--locked','--offline','--release','--jobs','8','-p','cec-wallet','--example','latency_link_check','--example','payment100_privacy'])]:
        result = commands.run(label, argv, 900)
        require(result['exit_code'] == 0, 'BUILD_FAILED')
        prep[label] = dict(command=argv, elapsed_ns=result['end_ns']-result['start_ns'], exit_code=result['exit_code'])
    require(source() == B.read(base/'source.json'), 'SOURCE_CHANGED_DURING_BUILD')
    artifacts = module('latency_artifacts', ROOT/'scripts/cec_artifacts.py')
    store = artifacts.Store()
    (base/'bin').mkdir(mode=0o700)
    helper_pins = {}
    for role, name in [('link-check','latency_link_check'), ('privacy-scan','payment100_privacy')]:
        digest = store.import_file(ROOT/'target/release/examples'/name)
        size = store.verify(digest).stat().st_size
        store.materialize(digest, base/'bin'/role, size)
        helper_pins[role] = dict(sha256=digest, bytes=size)
    prep['helper_pins'] = helper_pins
    B.dump(base/'preparation.json', prep)
    print(json.dumps(dict(private_run=str(base), planned_warmup=3, planned_measured=30)), flush=True)
    def interrupted(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, interrupted)
    B.host_preflight()
    try:
        result = commands.run('network-worker', ['unshare','--user','--map-current-user','--keep-caps','--net',
            sys.executable, '-B', str(Path(__file__).resolve()), '--worker', str(base)], 5400)
    except KeyboardInterrupt:
        result = dict(exit_code=130)
    finally:
        cleanup_commands(base)
        if not (base/'cleanup.json').exists() and (base/'network/manifest.json').exists():
            run = B.load_driver().Run(base/'network')
            stopped = run.stop()
            B.dump(base/'cleanup.json', dict(result=stopped, active_owned_processes=sum(run.check_process(r) for r in run.processes())))
    require((base/'outcome.json').exists(), 'WORKER_ENDED_WITHOUT_OUTCOME')
    candidate = export(base)
    public = privacy_export(base, candidate)
    print(json.dumps(dict(status=B.read(base/'outcome.json')['status'], results=str(public))), flush=True)
    return result['exit_code']


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Stop as error:
        print(json.dumps(dict(status='BLOCKED', code=str(error))), flush=True)
        raise SystemExit(1)
