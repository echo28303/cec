#!/usr/bin/env python3
"""Trusted exact-S05 hook: fixed observer commands through the file-only sandbox."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import stat
import sys
import time

C = Path(__file__).resolve().parents[1]
ROOTS = tuple(C/'.local/w03-s05'/attempt for attempt in ('r1','r2'))
STAGES = ('package-ready','incoming1','incoming1-restart','incoming2','controls','later-spend','final-restart')
PROFILE = ('initialization-trust.json','nam-parameters.bin','nam-verifier.bin','Cargo.lock')
HOOK_DEADLINE_NS = None
spec = importlib.util.spec_from_file_location('w03_s05_file_sandbox',C/'scripts/wallet-w03-observer-sandbox.py')
sandbox = importlib.util.module_from_spec(spec); spec.loader.exec_module(sandbox)


def need(ok, why):
    if not ok: raise RuntimeError(why)


def load(path):
    return sandbox.load_manifest(path)


def sha(path):
    digest = hashlib.sha256()
    with open(path,'rb') as source:
        while chunk := source.read(1024*1024): digest.update(chunk)
    return digest.hexdigest()


def save(path, value, exclusive=False):
    raw = (json.dumps(value,sort_keys=True,separators=(',',':'))+'\n').encode()
    path = Path(path)
    need(path.parent.is_dir() and stat.S_IMODE(path.parent.stat().st_mode) == 0o700,'S05_PRIVATE_OUTPUT_PARENT')
    if exclusive and os.path.lexists(path):
        need(path.read_bytes() == raw,'S05_RETAINED_INPUT_CHANGED'); return
    temporary = path.parent/('.'+path.name+'.'+secrets.token_hex(8))
    fd = os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,'wb') as destination:
            destination.write(raw); destination.flush(); os.fsync(destination.fileno())
        if exclusive:
            os.link(temporary,path); temporary.unlink()
        else: os.replace(temporary,path)
        directory = os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(directory)
        finally: os.close(directory)
    finally:
        if temporary.exists(): temporary.unlink()


def validate_config(path):
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path,'S05_TRUSTED_CONFIG_PATH')
    value = load(path)
    need(set(value) == {'version','root','files','program','helpers','recipient_identity','cache_key','viewer_directory','bwrap_sha256'}
         and value['version'] == 1,'S05_HOOK_CONFIG')
    root = Path(value['root'])
    need(C == Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w03/cec') and root in ROOTS,'S05_EXACT_HOOK_ROOT')
    for field in ('recipient_identity','cache_key','viewer_directory'):
        selected = Path(value[field])
        need(selected.is_absolute() and selected.resolve(strict=True) == selected
             and not selected.is_relative_to(C/'.local'),'S05_INDEPENDENT_OBSERVER_MATERIAL')
    need(set(value['helpers']) == {'crypto','scopes','reader','native'},'S05_FOUR_PINNED_HELPERS')
    need(all(row['role'] in {'observer','helper','runtime','probe'} for row in value['files']),'S05_STATIC_EXECUTABLE_FILES_ONLY')
    for pin in value['helpers'].values():
        need(set(pin) == {'path','sha256'} and any(row['destination'] == pin['path'] and row['sha256'] == pin['sha256']
            and row['role'] == 'helper' for row in value['files']),'S05_HELPER_INSTALLATION_PIN')
    return value


def budget(root):
    parent = load(root.parent/'live-deadline.json')
    need(parent['schema'] == 'cec-wallet-w03-s05-original-deadline-v1'
         and parent['boot_id'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip()
         and parent['deadline_monotonic_ns']-parent['started_monotonic_ns'] == 7200*10**9
         and int(os.environ['S05_DEADLINE_NS']) == parent['deadline_monotonic_ns'],'S05_ORIGINAL_OBSERVER_PARENT')
    end = parent['deadline_monotonic_ns']
    if HOOK_DEADLINE_NS is not None: end = min(end,HOOK_DEADLINE_NS)
    remaining = (end-time.monotonic_ns())/10**9
    need(remaining > 1,'S05_OBSERVER_PARENT_EXPIRED')
    return min(remaining,600)


def file_pin(source, destination, role):
    source = Path(source)
    need(source.is_absolute() and source.resolve(strict=True) == source,'S05_CANONICAL_PUBLIC_FILE')
    return dict(source=str(source),destination=str(destination),sha256=sha(source),role=role)


def build_manifest(config, anchor, control_rows=()):
    root, viewer = Path(config['root']), Path(config['viewer_directory'])
    approved = load(root/'observer-input/approved.json')
    native = root/'native'; native_manifest = load(native/'manifest.json')
    files = list(config['files'])
    files += [file_pin(root/'observer-input/account.cecav','/inputs/package/account.cecav','package'),
              file_pin(config['recipient_identity'],'/inputs/recipient/key','recipient'),
              file_pin(config['cache_key'],'/inputs/cache/key','cache_key')]
    for relative in ['engine-genesis.json','pndr-local-authorization.json',*[f'profile/{name}' for name in PROFILE]]:
        source = native/relative
        need(sha(source) == native_manifest['immutable_files_sha256'][relative],'S05_PUBLIC_INITIALIZATION_PIN')
        files.append(file_pin(source,source,'public'))
    # A bounded signed prefix only. Never expose the history directory itself.
    for height in range(1,anchor+1):
        for stem in ('block','commit'):
            source = root/'history'/f'{stem}-{height}.json'
            files.append(file_pin(source,source,'history'))
        vector = root/'history'/f'validators-{height+1}.json'
        if vector.exists(): files.append(file_pin(vector,vector,'history'))
    for index,row in enumerate(control_rows):
        files.append(file_pin(row['attachment_path'],f'/inputs/control/{index}.cecc','public'))
    endpoints, sockets = [], []
    scopes = approved['scopes']
    need(len(scopes) == 4 and [(s['role'],s['domain']) for s in scopes] == [(1,0),(1,1),(2,0),(2,1)],'S05_ORIGINAL_SCOPES')
    for index,scope in enumerate(scopes):
        peer = ('ra','rb','sa','sb')[index]
        source = root/'q'/peer/'m.sock'; info = source.stat()
        need(stat.S_ISSOCK(info.st_mode),'S05_PROVIDER_SOCKET')
        alias = f'/sockets/scope{index}'
        sockets.append(dict(source=str(source),destination=alias,device=info.st_dev,inode=info.st_ino,uid=info.st_uid,
            role=str(scope['role']),domain=str(scope['domain']),service=scope['service'],public_key=scope['public_key']))
        endpoints.append(dict(role=scope['role'],domain=scope['domain'],service=scope['service'],public_key=scope['public_key'],path=alias))
    denied = dict(root=[str(root/'fixture-input')],owner=[str(root/'w/q/setup-secrets'),str(root/'w/p/setup-secrets')],
                  catalog=[str(root/'account-catalog')],recovery=[str(root/'w/q/recovery-backend'),str(root/'w/q/original-kit')])
    manifest = dict(version=1,bwrap_sha256=config['bwrap_sha256'],program=config['program'],files=files,
                    cache=dict(source=str(viewer),destination='/viewer'),sockets=sockets,denied=denied,timeout_seconds=600,
                    environment={'RAYON_NUM_THREADS':'4'})
    cli = dict(deadline_unix_ms=int(time.time()*1000+budget(root)*1000)-50,
        owner=approved['owner'],context={k:approved[k] for k in ('network','configuration','profile','genesis')},
        package_digest=approved['content_digest'],package_path='/inputs/package/account.cecav',
        recipient_identity_path='/inputs/recipient/key',cache_key_path='/inputs/cache/key',cache_path='/viewer/cache',
        helpers=config['helpers'],history=dict(profile=str(native/'profile'),genesis=str(native/'engine-genesis.json'),
        genesis_sha256=native_manifest['engine_genesis_sha256'],configuration_hash=native_manifest['config_hash_hex'],
        blocks=str(root/'history'),local_authorization=str(native/'pndr-local-authorization.json')),anchor=anchor,endpoints=endpoints,
        reader_limits=dict(milliseconds=120000,max_events=512,max_objects=128,max_bytes=4194304),controls=[],replacement=None)
    for index,row in enumerate(control_rows):
        cli['controls'].append({**row,'attachment_path':f'/inputs/control/{index}.cecc'})
    return manifest,cli


def call(config, command, anchor, stage, controls=(), scenario=None):
    root, viewer = Path(config['root']), Path(config['viewer_directory'])
    manifest,cli = build_manifest(config,anchor,controls)
    need(scenario in (None,'unapproved-replacement','same-package-replacement','unavailable-scope'),
         'S05_CLOSED_OBSERVER_CHECK')
    if scenario in ('unapproved-replacement','same-package-replacement'):
        need(command == 'replace' and not controls,'S05_REPLACEMENT_CHECK_SCOPE')
        approved = cli['package_digest']
        if scenario == 'unapproved-replacement':
            approved = ('0' if approved[0] != '0' else '1') + approved[1:]
        cli['replacement'] = dict(package_path=cli['package_path'],approved_digest=approved)
    elif scenario == 'unavailable-scope':
        need(command == 'poll' and not controls,'S05_UNAVAILABLE_CHECK_SCOPE')
        cli['endpoints'][0]['path'] = '/sockets/unavailable'
    save(viewer/'request.json',cli)
    save(root/'results'/f'observer-{stage}-{command}-manifest.json',manifest)
    result = sandbox.run(manifest,[command,'/viewer/request.json'],timeout_seconds=budget(root))
    # Captures remain private and errors never include private child output.
    save(root/'results'/f'observer-{stage}-{command}-process.json',dict(returncode=result.returncode,
        manifest_sha256=sha(root/'results'/f'observer-{stage}-{command}-manifest.json'),stderr=result.stderr.decode('utf-8','replace')[:8192]))
    if scenario == 'unapproved-replacement':
        need(result.returncode == 1 and result.stdout == b'' and result.stderr.strip() == b'ACCOUNT_OBSERVER_REPLACE',
             'S05_EXACT_UNAPPROVED_REPLACEMENT_REFUSAL')
        return None
    need(result.returncode == 0,'S05_SANDBOX_OBSERVER_'+command.upper()+'_FAILED')
    report = json.loads(result.stdout)
    need(report['schema'] == 'cec-account-observer-report-v1' and report['status'] == 'VERIFIED'
         and report['package_digest'] == cli['package_digest'],'S05_VERIFIED_OBSERVER_REPORT')
    save(root/'results'/f'observer-{stage}-{command}.json',report)
    return report


def incoming(report, amounts):
    notes = [n for n in report['notes'] if n['role'] == 1]
    need(sorted((n['asset'],int(n['amount'])) for n in notes) == sorted((asset,amount) for amount in amounts for asset in ('00'*32,'01'*32)),
         'S05_EXACT_FOUR_MIXED_OUTPUTS')
    need(all(n['spent']['status'] == 'UNKNOWN' for n in notes),'S05_RECEIPT_SPENT_UNKNOWN')
    return notes


def control_rows(root):
    source = load(root/'requests/controls.json')['records']; rows = []
    for index,record in enumerate(source):
        approved = load(root/'observer-input'/f'control-{index}-approved.json')
        result = load(root/'results'/f'w03-s05-control-{index}.json')
        need(all(approved[k] == record[k] for k in ('transaction','output_index','challenge','commitment'))
             and approved['cut'] == result['original_cut'] and approved['mode'] == 'nullifier','S05_ORIGINAL_CONTROL_APPROVAL')
        rows.append(dict(transaction=record['transaction'],output_index=record['output_index'],challenge=record['challenge'],
            anchor=approved['cut']['anchor_height'],attachment_path=str(root/'observer-input'/f'control-{index}.cecc')))
    return rows


def enrolled_receive_inventory(report):
    # Catalog event counts include enrollment; storage capacity counts objects.
    receive = [row for row in report['poll_scopes'] if row['scope'] in (0,1)]
    need(len(receive) == 2 and all(row['outcome'] == 'Complete' for row in receive)
         and all(sum(obj['scope'] == scope for obj in report['objects']) == 1 for scope in (0,1))
         and not report['notes'],'S05_INITIAL_ENROLLED_RECEIVE_INVENTORY')


def main():
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument('--config',type=Path,required=True)
    args = parser.parse_args(); config = validate_config(args.config); root = Path(config['root'])
    global HOOK_DEADLINE_NS
    HOOK_DEADLINE_NS = time.monotonic_ns()+int(budget(root)*10**9)
    stage = os.environ.get('S05_STAGE'); need(stage in STAGES,'S05_CLOSED_HOOK_STAGE')
    anchor = int(os.environ['S05_ANCHOR']); need(2 <= anchor <= 4096 and int(os.environ['S05_CUT'])+1 == anchor,'S05_EXACT_PUBLIC_CUT')
    need(Path(os.environ['S05_PUBLIC_HISTORY']) == root/'history','S05_PUBLIC_HISTORY_SELECTION')
    package_binding = dict(package_sha256=sha(root/'observer-input/account.cecav'),
        approved_sha256=sha(root/'observer-input/approved.json'),hook_config_sha256=sha(args.config))
    binding_path = root/'results/observer-package-binding.json'
    if stage == 'package-ready' and not binding_path.exists(): save(binding_path,package_binding,exclusive=True)
    else: need(load(binding_path) == package_binding,'S05_ONE_UNCHANGED_APPROVED_PACKAGE')
    if stage == 'package-ready':
        retained = (Path(config['viewer_directory'])/'cache').exists()
        capture_stage = stage+'-retained' if retained else stage
        manifest,_ = build_manifest(config,anchor)
        proof = sandbox.preflight(manifest)
        isolation_name = 'observer-actual-isolation-reopen.json' if retained else 'observer-actual-isolation.json'
        save(root/'results'/isolation_name,{**proof,'manifest_sha256':hashlib.sha256(json.dumps(manifest,sort_keys=True,separators=(',',':')).encode()).hexdigest()},exclusive=True)
        call(config,'reopen' if retained else 'create',anchor,capture_stage)
        report = call(config,'poll',anchor,capture_stage)
        enrolled_receive_inventory(report)
    elif stage in ('incoming1','incoming2'):
        report = call(config,'poll',anchor,stage)
        notes = incoming(report,[5] if stage == 'incoming1' else [5,7])
        if stage == 'incoming2':
            records = []
            for amount in (5,7):
                chosen = [n for n in notes if n['asset'] == '00'*32 and int(n['amount']) == amount]
                need(len(chosen) == 1,'S05_EXACT_CEC_SELECTOR')
                note = chosen[0]
                records.append(dict(transaction=note['transaction'],output_index=note['output_index'],amount=amount,
                                    commitment=note['commitment'],challenge=secrets.token_hex(32)))
            path = root/'requests/controls.json'
            if path.exists():
                old = load(path)
                need(old['schema'] == 'cec-wallet-w03-s05-controls-v1' and all(
                    {k:v for k,v in a.items() if k != 'challenge'} == {k:v for k,v in b.items() if k != 'challenge'}
                    for a,b in zip(old['records'],records)) and len(old['records']) == 2,'S05_RETAINED_CONTROL_SELECTION')
            else: save(path,dict(schema='cec-wallet-w03-s05-controls-v1',records=records),exclusive=True)
    elif stage == 'incoming1-restart':
        before = call(config,'reopen',anchor,stage+'-before'); incoming(before,[5])
        selected = Path(config['viewer_directory'])/'cache/observation.enc'
        before_bytes = sha(selected)
        call(config,'replace',anchor,stage+'-unapproved',scenario='unapproved-replacement')
        need(sha(selected) == before_bytes,'S05_REFUSED_UPDATE_SELECTED_CACHE_UNCHANGED')
        refused = call(config,'reopen',anchor,stage+'-after-refusal')
        need(refused['notes'] == before['notes'] and refused['package_digest'] == before['package_digest'],
             'S05_REFUSED_UPDATE_PRIOR_EVIDENCE_REOPENED')
        replaced = call(config,'replace',anchor,stage+'-same-package',scenario='same-package-replacement')
        report = call(config,'reopen',anchor,stage+'-after-replacement')
        need(report['notes'] == before['notes'] and replaced['notes'] == before['notes']
             and report['package_digest'] == before['package_digest'],'S05_EXPLICIT_SAME_PACKAGE_REPLACEMENT')
        def identities(value):
            return sorted((n['transaction'],n['output_index'],n['commitment'],n['position'],n['asset'],n['amount'])
                          for n in value['notes'])
        def floors(value):
            return {(r['package_digest'],r['scope']):r['accepted_floor'] for r in value['scopes']}
        baseline = call(config,'poll',anchor,stage+'-quiet-before')
        need(all(r['outcome'] == 'Complete' for r in baseline['scopes']),'S05_QUIET_BASELINE_COMPLETE')
        unavailable = call(config,'poll',anchor,stage+'-unavailable',scenario='unavailable-scope')
        scope = next(r for r in unavailable['scopes'] if r['scope'] == 0)
        need(scope['outcome'] == 'Unavailable' and floors(unavailable) == floors(baseline)
             and identities(unavailable) == identities(baseline),'S05_UNAVAILABLE_PRESERVES_ACCEPTED_NOTES_AND_FLOORS')
        unavailable_reopen = call(config,'reopen',anchor,stage+'-unavailable-reopen')
        need(unavailable_reopen['scopes'] == unavailable['scopes']
             and identities(unavailable_reopen) == identities(baseline),'S05_UNAVAILABLE_STATE_DURABLE_REOPEN')
        report = call(config,'poll',anchor,stage+'-quiet-restored')
        need(all(r['outcome'] == 'Complete' for r in report['scopes'])
             and floors(report) == floors(baseline) and identities(report) == identities(baseline),
             'S05_RESTORED_QUIET_READ_NONCONSUMING_CATALOGS')
        incoming(report,[5])
        save(root/'results/observer-bounded-state-checks.json',dict(status='PASS',
            refused_update_preserved_selected_ciphertext=True,refused_update_reopen=True,
            explicit_same_package_replacement=True,unavailable_scope=0,unavailable_preserved_notes_and_floors=True,
            unavailable_reopen=True,quiet_restored_catalog_floors=report['scopes'],
            unchanged_note_identities=identities(report),provider_services_mutated=False))
    elif stage == 'controls':
        rows = control_rows(root); report = call(config,'observe',anchor,stage,rows)
        for row in rows:
            note = next(n for n in report['notes'] if (n['transaction'],n['output_index']) == (row['transaction'],row['output_index']))
            need(note['original_proof'] is not None and note['original_proof']['cut']['R'] == row['anchor']
                 and note['original_proof']['spent']['status'] == 'UNSPENT_AT_CUT','S05_GENUINE_ORIGINAL_CUT_PROOF')
    else:
        if stage == 'later-spend':
            call(config,'poll',anchor,stage)
            report = call(config,'observe',anchor,stage)
        else: report = call(config,'reopen',anchor,stage)
        outgoing = load(root/'results/later-spend.json')['transaction']
        watched = control_rows(root)
        selected = [n for n in report['notes'] if any((n['transaction'],n['output_index']) == (r['transaction'],r['output_index']) for r in watched)]
        need(all(n['original_proof'] is not None and n['original_proof']['cut']['R'] == next(
            r['anchor'] for r in watched if (r['transaction'],r['output_index']) == (n['transaction'],n['output_index']))
            for n in selected),'S05_ORIGINAL_PROOF_CUT_UNCHANGED')
        need(len(selected) == 2 and any(n['spent']['status'] == 'SPENT_AT_CUT' and n['spent']['transaction'] == outgoing for n in selected),
             'S05_ACTUAL_WATCHED_NULLIFIER_CONSUMED_BY_ORIGINAL_OUTGOING')
        change = [n for n in report['notes'] if n['transaction'] == outgoing and n['role'] == 2]
        need(change and all(n['asset'] == '00'*32 and n['spent']['status'] == 'UNKNOWN' for n in change),'S05_ACTUAL_CHANGE_RECEIPT_UNKNOWN')
    save(root/'results'/f'observer-{stage}.json',dict(status='PASS',stage=stage,package_digest=report['package_digest'],
        report=report,hook_config_sha256=sha(args.config),adapter_sha256=sha(Path(__file__)),sandbox_sha256=sha(C/'scripts/wallet-w03-observer-sandbox.py')))
    print(json.dumps(dict(status='PASS',stage=stage)))

if __name__ == '__main__': main()
