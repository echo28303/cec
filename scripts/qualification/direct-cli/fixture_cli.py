#!/usr/bin/env python3
"""Public subprocess fixture only; no CEC image, API, key, DB or native state."""
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

mode, command, run_arg, run_name, *extra = sys.argv[1:]
assert run_arg == '--run-dir'
run = Path(run_name)
state_path = run / 'PUBLIC-STATE.json'
state = json.loads(state_path.read_text())
with (run / 'PUBLIC-EVENTS.txt').open('a') as log:
    log.write(command + '\n')


def save():
    state_path.write_text(json.dumps(state))


def spawn():
    child = subprocess.Popen(['/usr/bin/python3', '-c', 'import time; time.sleep(300)'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    return child.pid


def status():
    ready = state['active']
    return {'schema': 'cec-lab-status-v0', 'run_id': 'a' * 32, 'ready': ready, 'nodes': [{'operator_id': f'v{i:03}', 'processes': {'node': ready, 'engine': ready}, 'health': {'ready': True} if ready else None} for i in range(4)]}


if command == 'doctor':
    value = {'status': 'PASS'}
elif command == 'status':
    value = status()
elif command == 'start':
    state.update(active=True, pid=spawn())
    save()
    if mode == 'fail_start':
        print('{"status":"FAIL","error":"PUBLIC_PARTIAL_START"}', file=sys.stderr)
        raise SystemExit(9)
    value = status()
elif command == 'scenario':
    assert extra == ['--name', 'vertical']
    value = {'status': 'PASS'}
elif command == 'verify':
    if mode == 'fail_verify':
        print('{"status":"FAIL","error":"PUBLIC_ORIGINAL_VERIFY"}', file=sys.stderr)
        raise SystemExit(7)
    if mode == 'hang_verify':
        time.sleep(300)
    if mode == 'interrupt_verify':
        os.kill(os.getppid(), signal.SIGTERM)
        time.sleep(300)
    if mode == 'orphan_verify':
        spawn()
    if mode == 'flood_verify':
        while True:
            os.write(1, b'PUBLIC' * 4096)
    value = {'status': 'PASS', 'height': 1, 'validators': 4}
elif command == 'stop':
    if mode == 'fail_stop':
        print('{"status":"FAIL","error":"PUBLIC_STOP_FAILURE"}', file=sys.stderr)
        raise SystemExit(11)
    if state['active']:
        try:
            os.kill(state['pid'], signal.SIGTERM)
        except ProcessLookupError:
            pass
    state['active'] = False
    save()
    value = {'status': 'STOPPED', 'run_id': 'a' * 32}
elif command == 'report':
    if mode == 'fail_ready_report' and state['active']:
        print('{"status":"FAIL","error":"PUBLIC_REPORT_FAILURE"}', file=sys.stderr)
        raise SystemExit(13)
    assert extra[0] == '--output'
    output = Path(extra[1])
    output.mkdir()
    raw = json.dumps(status()).encode()
    (output / 'status.json').write_bytes(raw)
    (output / 'report.json').write_text(json.dumps({'status': 'PASS', 'private_key_scan': 'PASS', 'run_id': 'a' * 32, 'files_sha256': {'status.json': hashlib.sha256(raw).hexdigest()}}))
    value = {'status': 'EXPORTED', 'private_key_scan': 'PASS', 'output': str(output)}
else:
    raise AssertionError('fixture command')
print(json.dumps(value))
