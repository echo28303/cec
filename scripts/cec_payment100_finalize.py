#!/usr/bin/env python3
"""Finalize retained payment100 measurements; no network or payment execution."""
from __future__ import annotations
import argparse
import csv
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import time
from collections import Counter
from cec_payment100_analysis import analyze, render_report
from cec_payment100_stats import scan_private_bytes, summarize_ns

ROOT = Path(__file__).resolve().parents[1]
SUPPORT = Path('/media/echo/WD4TB1/privacy_coin/cec-support')
SECOND = 1_000_000_000

def read(path):
    return json.loads(Path(path).read_bytes())

def write(path, value):
    with Path(path).open('x') as f:
        json.dump(value, f, separators=(',', ':'), allow_nan=False)
        f.write('\n')
    Path(path).chmod(0o600)

def digest(path):
    with Path(path).open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()

def network_detail(base, analysis):
    batch=read(base/'batch.json');groups={}
    for e in read(base/'export-staging/http-counters.json'):
        if e.get('stage')!='http_rpc' or not isinstance(e.get('start_ns'),int) or not batch['offered_ns']<=e['start_ns']<=batch['end_ns']:continue
        role=e.get('role');operation=e.get('operation')
        if role not in ('sender','receiver','validator_rpc'):continue
        if operation not in ('get_network','submit_payment','get_artifact','get_payment_status','stream_checkpoints','get_health','get_metrics','other_rpc'):operation='other_rpc'
        groups.setdefault((role,operation),[]).append(e)
    def spans(rows,left,right):
        values=[]
        for e in rows:
            a,z=e.get(left),e.get(right)
            values.append(z-a if isinstance(a,int) and isinstance(z,int) and z>=a else None)
        return summarize_ns(values)
    def bytes_summary(rows,key):
        values=[e.get(key) for e in rows]
        return dict(known_bytes=sum(v for v in values if isinstance(v,int)),missing_count=sum(not isinstance(v,int) for v in values))
    rows=[]
    for (role,operation),events in sorted(groups.items()):
        rows.append(dict(role=role,operation=operation,requests=len(events),response_body_completed=sum(e.get('succeeded') is True for e in events),
            request_payload=bytes_summary(events,'request_bytes'),response_payload=bytes_summary(events,'response_bytes'),
            tcp_connect_ns=spans(events,'start_ns','connected_ns'),http_client_setup_ns=spans(events,'connected_ns','handshake_ns'),
            combined_rpc_ns=spans(events,'start_ns','end_ns')))
    co=read(base/'coordinator-events.json');polls=[e for e in co if e.get('stage')=='receiver_poll_finished']
    pid_roles={}
    for command in analysis['commands']:
        # Correlation stays private; only role totals leave this function.
        for path in (base/'commands').glob(f'{command["role"]}-{command["sample"]:03}-*/active.json'):
            r=read(path);pid_roles[(r['pid'],int(r['start_ticks']))]=command['role']
    resource=read(base/'resources.json');peaks={'sender':None,'receiver':None}
    for sample in resource['samples'][batch['before']['sample_index']:batch['after']['sample_index']+1]:
        totals={'sender':0,'receiver':0}
        for process in sample['processes']:
            ident=process['identity'];role=pid_roles.get((ident['pid'],ident['start_ticks']))
            if role in totals:totals[role]+=process['rss_bytes']
        for role in totals:
            if totals[role]:peaks[role]=max(peaks[role] or 0,totals[role])
    sidecar_path=base/'analysis-staging/bench-sink-metrics-during.json'
    sidecar=dict(request_count=None,request_payload_bytes=None,response_payload_bytes=None,
        reason='No measured-interval metrics sidecar evidence retained')
    if sidecar_path.exists():
        snapshot=read(sidecar_path)
        start,end=snapshot.get('start_ns'),snapshot.get('end_ns')
        if isinstance(start,int) and isinstance(end,int) and batch['offered_ns']<=start<=end<=batch['end_ns']:
            sidecar.update(request_count=len(snapshot['nodes']),
                reason='Only sanitized sink result retained; raw metrics response sizes unavailable')
    return dict(schema='cec-payment100-network-detail-v1',http_groups=rows,
        coordinator_polling=dict(completed_observations=len(polls),receipt_found=sum(e.get('succeeded') is True for e in polls),
            request_payload=bytes_summary(polls,'request_bytes'),response_payload=bytes_summary(polls,'response_bytes')),
        metrics_sidecar=sidecar,
        role_sampled_simultaneous_wallet_rss_peaks_bytes=peaks,
        receipt_origin_to_receiver_api_observation_ns=summarize_ns(s['receipt_poll_observation_delay_ns'] for s in analysis['samples']),
        scope='Measured interval only. Serialized HTTP body bytes exclude headers/framing and uninstrumented CEC/native P2P. Each completed RPC body counted once, not its duplicate serialization event. TCP connect includes scheduling; HTTP setup is local HTTP/1 client construction after TCP, not TLS. RPC includes transport/server/scheduler work, not pure transit. Receipt observation delay combines cross-validator delivery/readiness/polling; maximum polling backoff alone does not bound it. RSS peaks sum contemporaneous sender/receiver wallet roots only, excluding helper processes; shared pages may duplicate.')

def split_resources(resource, directory, limit=24*1024**2):
    """Retain every numeric sample, in bounded plain JSONL chunks."""
    columns=sorted({key for sample in resource['samples'] for process in sample['processes'] for key in process})
    chunks = []
    out = None
    size = count = 0
    try:
        for sample in resource['samples']:
            # Repeated /proc field names dominate long-run JSON. Keep each
            # complete process record as ordered column values, without losing
            # integer counters, nested dictionaries or null observations.
            encoded=dict(sample,processes=[{k:p[k] for k in p if k not in columns} | {'values':[p.get(k) for k in columns]}
                                            for p in sample['processes']])
            line = (json.dumps(encoded, separators=(',', ':'), allow_nan=False)+'\n').encode()
            if len(line)>limit:
                raise ValueError('RESOURCE_SAMPLE_TOO_LARGE')
            if out is None or size+len(line)>limit:
                if out is not None:
                    out.close()
                    chunks[-1].update(samples=count, bytes=size)
                name = f'resource-samples-{len(chunks)+1:03}.jsonl'
                out = (directory/name).open('xb')
                (directory/name).chmod(0o600)
                chunks.append(dict(file=name, first_monotonic_ns=sample['monotonic_ns']))
                size=count=0
            out.write(line)
            size+=len(line);count+=1
            chunks[-1]['last_monotonic_ns']=sample['monotonic_ns']
    finally:
        if out is not None:
            out.close()
            chunks[-1].update(samples=count,bytes=size)
    write(directory/'resource-counters.json',dict(resource, samples=None, sample_chunks=chunks,
        process_columns=columns,
        sample_encoding='plain JSONL; process.values aligns with process_columns; original sample/list order, all integer counters and nested values retained; no downsampling'))

def driver():
    spec=importlib.util.spec_from_file_location('payment100_finalizer_driver',ROOT/'scripts/cec-bench-payment100.py')
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def require_stopped(base):
    d=driver();run=d.load_driver().Run(base/'network')
    if any(run.check_process(r) for r in run.processes()):
        raise ValueError('CURRENT_OWNED_PROCESSES_MUST_BE_STOPPED')
    for path in (base/'commands').glob('*/active.json'):
        record=read(path)
        if record['pid']==os.getpid() or (path.parent/'command.json').exists():continue
        try:
            fields=(Path('/proc')/str(record['pid'])/'stat').read_text().rsplit(')',1)[1].split()
            if fields[0]!='Z' and fields[19]==record['start_ticks']:
                raise ValueError('CURRENT_OWNED_COMMAND_MUST_BE_STOPPED')
        except (FileNotFoundError,ProcessLookupError):pass
    return d

def finish(base, smoke=False):
    base=Path(base).resolve(strict=True)
    if not base.is_relative_to((ROOT/'.local/payment100').resolve()) or read(base/'cleanup.json')['active_owned_processes']:
        raise ValueError('RETAINED_STOPPED_PAYMENT100_RUN_REQUIRED')
    d=require_stopped(base)
    verification=read(base/'network-verification.json')
    if verification.get('status')!='PASS' or verification.get('validators')!=4:
        raise ValueError('INDEPENDENT_FOUR_VALIDATOR_REPLAY_REQUIRED')
    started=time.monotonic_ns()
    original=base/'export-staging'
    analysis=analyze(base)
    ledger=read(base/'private-ledger.json')
    summary=read(original/'summary.json')
    samples=read(original/'outcomes.json')
    stages={s['sample']:s for s in analysis['samples']}
    for row in samples:
        row['whole_receiver_processing_ns']=stages[row['sample']]['first_spendable_command_ns']
        row['first_new_matching_decryption_duration_ns']=stages[row['sample']]['first_new_match_duration_ns_receipt_verified_population']
    summary['timing_summary']['whole_receiver_processing_ns']=summarize_ns(s['whole_receiver_processing_ns'] for s in samples)
    summary['timing_summary']['first_new_matching_decryption_duration_ns']=summarize_ns(s['first_new_matching_decryption_duration_ns'] for s in samples)
    sidecars=analysis['measured_cpu_accounting']['sidecar_commands']
    for c in sidecars:
        if c['fully_within_measured_batch']:
            role=summary['cpu']['roles']['benchmark_tooling']
            role['user_cpu_ns']+=c['inclusive_user_cpu_ns'];role['system_cpu_ns']+=c['inclusive_system_cpu_ns']
            role['total_cpu_seconds']=(role['user_cpu_ns']+role['system_cpu_ns'])/SECOND
            role['average_occupied_cores']=role['total_cpu_seconds']/summary['batch_seconds']
    total=analysis['measured_cpu_accounting']['total_cpu_ns']
    summary['cpu']['total_cpu_seconds']=total/SECOND if total is not None else None
    summary['cpu']['cpu_seconds_per_intended']=total/SECOND/len(samples) if total is not None else None
    completed=summary['counts']['independently_verified_spendable']
    summary['cpu']['cpu_seconds_per_completed']=total/SECOND/completed if total is not None and completed else None
    summary['cpu']['average_occupied_cores']=total/SECOND/summary['batch_seconds'] if total is not None else None
    summary['cpu']['accounting']=analysis['measured_cpu_accounting']
    failure_codes=Counter()
    for p in ledger:
        c=p.get('sender_command')
        if c and c['exit_code']:
            code=(Path(c['directory'])/'stderr').read_text().strip()
            failure_codes[code if code in ('BUSY','NOT_READY','MALFORMED','UNAVAILABLE') else 'OTHER_FIXED_FAILURE']+=1
    summary['admission_failure_classes']=dict(failure_codes)
    summary['payment_failure_interpretation']='Failed admission attempts and unresolved logical payments overlap; no replacement payments or submission retries; unresolved is not monetary rejection.'
    # Kernel storage counters for disjoint validator/native roots and each CLI.
    roots=[p for p in analysis['measured_resources']['processes'] if p['registered_long_lived_root'] and p['role'] in ('validator','native')]
    disk={}
    for key in ('read_bytes','write_bytes','rchar','wchar','cancelled_write_bytes'):
        values=[p['proc_io_delta'][key] for p in roots]+[c['final_proc_io'][key] for c in analysis['commands']]
        disk[key]=sum(values) if all(v is not None for v in values) else None
    disk['scope']='Validator/native parent deltas plus each wallet parent last observed counters before final event/stdout flush; lower-bound coverage, omitted exit/flush IO unavailable. Children not added; benchmark parent IO excluded because waited-wallet IO can overlap. Kernel counters differ from device traffic.'
    summary['disk_accounting']=disk
    predecessors=[]
    prep=read(base/'preparation.json')
    if prep.get('retained_predecessor'):
        old=base.parent/prep['retained_predecessor']
        oldprep=read(old/'preparation.json');oldcleanup=read(old/'cleanup.json')
        predecessors.append(dict(run_name=old.name,wallets_created=200,payments_offered=0,
            preparation_and_cleanup_ns=oldcleanup['end_ns']-oldprep['preparation_start_ns'],outcome='BLOCKED_BEFORE_BARRIER'))
    for old in base.parent.glob('*-smoke-*'):
        if (old/'cleanup.json').exists() and (old/'preparation.json').exists():
            a=read(old/'preparation.json');z=read(old/'cleanup.json')
            predecessors.append(dict(run_name=old.name,wallets_created=4,payments_offered=0,
                preparation_and_cleanup_ns=z['end_ns']-a['preparation_start_ns'],outcome='BLOCKED_BEFORE_BARRIER'))
    summary['separate_setup_attempts']=predecessors
    summary['known_run_preparation_and_retained_setup_seconds']=summary['preparation_seconds']+sum(r['preparation_and_cleanup_ns'] for r in predecessors)/SECOND
    index=1
    while (base/f'export-staging-final{index:02}').exists():index+=1
    staging=base/f'export-staging-final{index:02}'
    staging.mkdir(mode=0o700)
    keep=('manifest.json','preparation.json','generation-timings.json','commands.json','network-counters.json','timing-events.jsonl','http-counters.json')
    for name in keep:
        if name.endswith('.json'):
            write(staging/name,read(original/name))
        else:
            shutil.copyfile(original/name,staging/name);(staging/name).chmod(0o600)
    manifest=read(staging/'manifest.json')
    manifest['postrun_analysis_source_sha256']={str(p.relative_to(ROOT)):digest(p) for p in
        (Path(__file__),ROOT/'scripts/cec_payment100_analysis.py',ROOT/'scripts/cec_payment100_stats.py',ROOT/'scripts/cec-bench-payment100.py')}
    scanner_source=ROOT/'crates/cec-wallet/examples/payment100_privacy.rs'
    if digest(scanner_source)!=read(base/'source.json')['files_sha256'].get(str(scanner_source.relative_to(ROOT))):
        raise ValueError('SCANNER_SOURCE_CHANGED_SINCE_BUILD')
    tools=base/f'analysis-tools-final{index:02}';tools.mkdir(mode=0o700)
    scanner=tools/'payment100_privacy'
    # Stable scanner bytes are independent of the mutable compiler output.
    spec=importlib.util.spec_from_file_location('cec_artifacts',ROOT/'scripts/cec_artifacts.py')
    artifacts=importlib.util.module_from_spec(spec);spec.loader.exec_module(artifacts)
    store=artifacts.Store()
    scanner_build=store.publish_build({'privacy_scanner':ROOT/'target/release/examples/payment100_privacy'},
        {'source_sha256':digest(scanner_source),'cargo_lock_sha256':digest(ROOT/'Cargo.lock')})
    _,scanner_bundle=store.select(scanner_build)
    store.materialize(scanner_bundle['roles']['privacy_scanner']['sha256'],scanner)
    manifest['privacy_scanner_binding']=dict(binary_sha256=digest(scanner),source_sha256=digest(scanner_source),
        cargo_lock_sha256=digest(ROOT/'Cargo.lock'),artifact_store=str(store.root),build_id=scanner_build,
        scope='Exact retained scanner executable; source matches measured build snapshot')
    # Recreate the manifest before hashing/scanning; original remains retained.
    (staging/'manifest.json').unlink();write(staging/'manifest.json',manifest)
    write(staging/'summary.json',summary);write(staging/'outcomes.json',samples)
    write(staging/'analysis.json',analysis)
    write(staging/'network-analysis.json',network_detail(base,analysis))
    (staging/'ANALYSIS.md').write_text(render_report(analysis));(staging/'ANALYSIS.md').chmod(0o600)
    split_resources(read(base/'resources.json'),staging)
    with (staging/'payments.csv').open('x') as f:
        w=csv.DictWriter(f,fieldnames=list(samples[0]));w.writeheader();w.writerows(samples)
    (staging/'payments.csv').chmod(0o600)
    for name in ('validator-diagnostics.json','bench-sink-metrics-during.json'):
        p=base/'analysis-staging'/name
        if p.exists():write(staging/name,read(p))
    for name in ('postrun-recovery.json','postrun-recovery-cleanup.json','offline-postrun-result.json','postrun-public-read-retries.json','BLOCKED.json'):
        p=base/name
        if p.exists():write(staging/name,read(p))
    report=render_primary(summary,analysis)
    report+='\n| Preparation phase | seconds |\n|---|---:|\n'
    prep=read(base/'preparation.json');gen=read(base/'preparation/generation-timings.json')
    for name in ('build','genesis_and_identity_setup','network_startup','initial_synchronization_and_address_issuance'):
        phase=prep.get(name,{})
        seconds=(phase['end_ns']-phase['start_ns'])/SECOND if 'end_ns' in phase else None
        report+='| '+name+' | '+('null' if seconds is None else f'{seconds:.6f}')+' |\n'
    for name in ('wallet_creation','genesis_funding','genesis_scan'):
        report+=f'| {name} (inside genesis/identity setup) | {gen[name]["elapsed_ns"]/SECOND:.6f} |\n'
    verified=verification['verified']
    report+=f'\nCross-validator signed replay through height {verification["height"]}: issued {verified["issued_atomic"]}, burned fees {verified["burned_atomic"]}. Sender change checks passed {summary["counts"]["successful_change_checks"]}/{completed} completed payments; individual status failures are retained separately.\n'
    report+='\nPreparation phases and generation timings are separate JSON records. Postrun recovery, when present, uses the same retained state; its restarted native processes and sender status work are outside the measured batch. The original failed history export remains in BLOCKED.json.\n'
    report+='\nPrivacy coverage: all 200 independent seeds, spending/viewing/wrapping keys and private addresses/maps are tested. Committed note rseeds and complete reconstructed witnesses are scanned. Pending uncommitted output rseeds are not reconstructed by this checker. Only numeric whitelisted benchmark data enters this candidate.\n'
    (staging/'REPORT.md').write_text(report);(staging/'REPORT.md').chmod(0o600)
    forbidden=[p[k].encode() for p in ledger for k in ('sender_address','receiver_address')]
    forbidden += [p['tx_id_hex'].encode() for p in ledger if p.get('tx_id_hex')]
    forbidden += [p.read_bytes() for p in (base/'network/keyrings').glob('*/identity.txt')]
    forbidden += [p.read_bytes() for p in (base/'network/validators').glob('*/metrics-token')]
    for p in staging.iterdir():
        if not scan_private_bytes(p.read_bytes(),forbidden)['passed']:raise ValueError('PRIVATE_EXPORT_PATTERN')
    v=read(base/'network-verification.json');network_manifest=read(base/'network/manifest.json')
    output=base/'network'/f'privacy-result-final{index:02}.json'
    plan=dict(schema='cec-payment100-privacy-plan-v1',run_directory=str(base/'network'),
        history_directory=str(base/'network'/v['evidence']/network_manifest['validators'][0]['operator_id']),history_height=v['height'],
        candidate_directory=str(staging),output_file=str(output),private_values_file=str(base/'network/privacy-values.json'),
        expected_wallet_count=len(ledger)*2,smoke=smoke,wallets=[dict(wallet_dir=str(base/'network/wallets'/p[role]),
        keyring_dir=str(base/'network/keyrings'/p[role])) for p in ledger for role in ('sender','receiver')])
    values=dict(values=[p[k] for p in ledger for k in ('sender_address','receiver_address')]+[p['tx_id_hex'] for p in ledger if p.get('tx_id_hex')])
    values_path=base/'network'/f'privacy-values-final{index:02}.json';write(values_path,values);plan['private_values_file']=str(values_path)
    plan_path=base/'network'/f'privacy-plan-final{index:02}.json';write(plan_path,plan)
    require_stopped(base)
    if any(p.stat().st_size>64*1024**2 for p in staging.iterdir()) or sum(p.stat().st_size for p in staging.iterdir())>128*1024**2:
        raise ValueError('BOUNDED_PRIVACY_CANDIDATE_SIZE_EXCEEDED')
    command=d.Commands(base).run(f'privacy-scan-final{index:02}',[str(scanner),str(plan_path)],600)
    if command['exit_code']!=0:raise ValueError('ALL_WALLET_EXPORT_PRIVACY_CHECK_FAILED')
    shutil.copyfile(output,staging/'privacy-scan.json')
    write(staging/'export-phase.json',dict(start_ns=started,end_ns=time.monotonic_ns(),
        privacy_helper_command=d.public_command(command),scope='Post-run analysis/privacy/export; excluded from ordinary payment and batch cost. Outer finalizer own CPU unavailable.'))
    hashes={p.name:digest(p) for p in staging.iterdir()}
    write(staging/'SHA256SUMS.json',hashes)
    # Scan the final byte set including generated metadata. Keep this second
    # proof outside its own candidate, avoiding a self-referential hash/result.
    complete_plan=dict(plan,output_file=str(base/'network'/f'privacy-complete-final{index:02}.json'))
    complete_plan_path=base/'network'/f'privacy-complete-plan-final{index:02}.json';write(complete_plan_path,complete_plan)
    complete=d.Commands(base).run(f'privacy-complete-final{index:02}',[str(scanner),str(complete_plan_path)],600)
    if complete['exit_code']!=0:raise ValueError('COMPLETE_EXPORT_PRIVACY_CHECK_FAILED')
    destination=SUPPORT/'evidence/cec-payment100-local'/f'{base.name}-final{index:02}'
    destination.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    if destination.exists():raise ValueError('APPEND_ONLY_EXPORT_EXISTS')
    require_stopped(base)
    shutil.copytree(staging,destination)
    write(base/f'EXPORT-final{index:02}.json',dict(destination=str(destination),hashes=hashes))
    print(json.dumps(dict(status='EXPORTED',counts=summary['counts'],evidence=str(destination))))
    return destination

def render_primary(s,a):
    c=s['counts'];sec=lambda x:'null' if x is None else f'{x/SECOND:.6f}'
    number=lambda x:'null' if x is None else f'{x:.3f}'
    lines=[f'# CEC payment100 local benchmark: {s["run_name"]}','',
        f'{c["wallets_created"]} fresh independent wallets; {c["payments_offered"]} intents offered before proof work; {c["payments_submitted"]} submitted; {c["admitted"]} admitted; {c["verified_receipts"]} independently verified receipts; {c["independently_verified_spendable"]} independently verified spendable payments; {c["unresolved"]} unresolved.',
        '',f'Failed admission responses: {s["admission_failure_classes"]}. These overlap unresolved outcomes. No replacement payments or submission retries. No re-spend executed.',
        '',f'Preparation: {s["preparation_seconds"]:.3f}s. Measured batch including declared drain: {s["batch_seconds"]:.3f}s. Known preparation plus retained failed setup attempts: {s["known_run_preparation_and_retained_setup_seconds"]:.3f}s; implementation/diagnosis time is additional, not timed as preparation. Prior candidates offered no payments.',
        '', 'This is one finite local development experiment, with four actual native validators and durable databases in one isolated loopback namespace. It is not A4/A5 qualification or maximum TPS/WAN measurement.',
        '', '| Per-payment timing, seconds | n | missing | median | mean | p90 | p95 | p99 | max |','|---|---:|---:|---:|---:|---:|---:|---:|---:|']
    wanted=('intent_to_worker_start_ns','proof_duration_ns','first_new_matching_decryption_duration_ns','whole_receiver_processing_ns','intent_to_proof_ready_ns','intent_to_submission_ns','intent_to_admission_response_ns','intent_to_receipt_network_ns','intent_to_receiver_decrypt_ns','intent_to_receiver_receipt_verified_ns','intent_to_receiver_spendable_ns','submission_to_receipt_network_ns','submission_to_receiver_spendable_ns','note_decryption_total_ns')
    for key in wanted:
        v=s['timing_summary'][key];lines.append('| '+key+' | '+str(v['n'])+' | '+str(v['missing'])+' | '+' | '.join(sec(v[k]) for k in ('median_ns','mean_ns','p90_ns','p95_ns','p99_ns','max_ns'))+' |')
    lines+=['','Pure matching decryption is one actual first new matching action per verified payment. Total decryption sums all misses, matches and duplicates across attempts. Whole receiver processing is the first command actually establishing spendability; all attempts remain in analysis.json. Admission timing covers responses, including failed responses; admission is not receipt or finality.','',s['quantiles']+'.','', '| Milestone from common barrier, seconds | count | first | 50th | 95th | 100th | last observed |','|---|---:|---:|---:|---:|---:|---:|']
    for key,v in a['milestones'].items():
        vals=[sec(v['milestones_ns'][str(n)]) for n in (1,50,95,100)]
        lines.append('| '+key+' | '+str(v['completed'])+' | '+' | '.join(vals)+' | '+sec(v['latency_ns']['max_ns'])+' |')
    lines+=['','| Finite stage rate | completed numerator | barrier-to-last-observed window seconds | completions/s | full-batch window seconds | completions/s |','|---|---:|---:|---:|---:|---:|']
    for key,v in a['milestones'].items():
        rate=v['completed_through_last_event_per_second']
        lines.append(f'| {key} | {v["completed"]} | {sec(v["latency_ns"]["max_ns"])} | {rate if rate is not None else "null"} | {s["batch_seconds"]:.6f} | {v["finite_batch_completed_per_second"]:.6f} |')
    lines+=['',f'Total measured CPU {number(s["cpu"]["total_cpu_seconds"])} CPU-s; per intended payment {number(s["cpu"]["cpu_seconds_per_intended"])}; per completed payment {number(s["cpu"]["cpu_seconds_per_completed"])}. Average occupied cores {number(s["cpu"]["average_occupied_cores"])} = CPU-seconds / full batch wall seconds.','', '| Role | user CPU-s | system CPU-s | total CPU-s | average occupied cores |','|---|---:|---:|---:|---:|']
    for name,v in s['cpu']['roles'].items():lines.append(f'| {name} | {v["user_cpu_ns"]/SECOND:.3f} | {v["system_cpu_ns"]/SECOND:.3f} | {v["total_cpu_seconds"]:.3f} | {v["average_occupied_cores"]:.3f} |')
    lines+=['',f'Sampled simultaneous RSS sum peak {s["measured_peak_simultaneous_sum_rss_bytes"]} bytes; shared pages may be repeated. Kernel storage read/write accounting {s["disk_accounting"]["read_bytes"]}/{s["disk_accounting"]["write_bytes"]} bytes; logical and physical-device boundaries differ. Durable-state growth: {s["state_growth_bytes"]}.','',f'Complete-route loopback TX {s["network"]["lo_tx_bytes"]} bytes; RX cross-check {s["network"]["lo_rx_bytes"]}, never added to TX. Includes payment/collector/native consensus, history/RPC and polling/background traffic; per-route transport breakdown unavailable. Application bytes and connect/HTTP handshake/RPC spans retained separately; RPC includes server/scheduler time.','', 'Each payment uses one 101-unit input, a 90-unit receiver output, 10-unit change and fee 1; two real outputs and two actions. Transactions are 9,257 bytes, proofs 7,264 bytes and complete receipts 9,737 bytes. Funding uses 50 genuine proof-checked genesis bundles and initial synchronization precede the common intent barrier. Receiver connects to a different validator from its sender. Coordinator supplies transaction ID and expected address/amount; no private messaging/discovery claim.', '', 'Correctness: genuine receipt verification, exact intended amount/output checks, independently signed native history and deterministic ledger replay, committed witness/ownership/nullifier checks and spendable note eligibility. Per-payment change checks and cross-validator replay are retained. No private note/witness/trusted replay is handed to receivers. Unknown outcomes stay unknown; private input locks/signing history are retained.', '', 'Measured bottlenecks are client queueing, repeated wallet/profile/genesis initialization and public-history replay, bounded receiver processing, and checkpoint cadence. Collector quorum work is separately timed. The cause of NOT_READY beyond its measured failing stage remains unattributed. See ANALYSIS.md for complete stage populations, resources, collector first/quorum/all-response coverage and signed-header intervals.', '', '| Measurement coverage | Classification | Boundary |','|---|---|---|','| Sender proof/auth/unlock/history/witness/persistence and queues | Direct/combined | actual opt-in monotonic events; unsigned builder includes encryption; bootstrap includes genesis validation |','| Pure note decryption | Direct | actual native action attempts; missed/new/duplicate populations separate |','| Receipt retention / independent receipt / spendability | Direct / observed | durable network event / real receiver checks / successful command completion |','| Native finality creation timestamp | Unavailable | signed inclusion verified, but no monotonic consensus-creation hook |','| CPU roles, validators, helpers | Direct/derived | disjoint wait4/getrusage and10ms process ticks; per-stage CPU unavailable; outer launcher/control-process CPU excluded |','| RSS, threads/processes, faults, context switches | Sampled | .15s /proc snapshots; shared RSS duplication; leader context counts miss other threads |','| Disk | Direct kernel accounting | not physical device bytes; short-process IO missing fields remain null |','| Transport aggregate / application bytes | Direct | one isolated loopback TX count / HTTP numeric payload records |','| Pure transit, per-route bytes, hardware counters, energy/GPU | Unavailable | no inference from CPU/wall; perf permissions disallow counters |', '', 'Instrument overhead is unquantified. Nested/overlapping stage spans must not be summed. Receiver polling/backoff/queueing and failed attempts remain in raw events. Configured 15-second checkpoint/native commit timers are unchanged; signed header intervals are wall-clock cadence only. Process-completion observation delays and poll gaps are retained; exact native finality observation delay is unavailable.', '', f'Owned processes after cleanup: {s["cleanup"]["active_owned_processes"]}. Private identities, databases, signing history and failures remain in the append-only .local run. Source/frozen binary hashes and measured configuration are in manifest.json; supplementary analysis source bindings are distinct.', '', 'Exact new experiment command: `python3 scripts/cec-bench-payment100.py`.', 'Retained-run finalization: `python3 scripts/cec_payment100_finalize.py .local/payment100/'+s['run_name']+'`.', '']
    return '\n'.join(lines)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('base',type=Path);p.add_argument('--smoke',action='store_true');args=p.parse_args()
    os.umask(0o077)
    finish(args.base,args.smoke)
