#!/usr/bin/env python3
"""Maintain the existing signed all-old/all-target native financial handover."""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import threading
import time


def require(value, message):
    if not value:
        raise ValueError(message)


def retain(path, value):
    raw = json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
    if path.exists():
        require(path.read_bytes() == raw, 'S08 original handover record changed')
    else:
        with path.open('xb') as output:
            output.write(raw)
            output.flush()
            os.fsync(output.fileno())
    descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return value


class Capture:
    def __init__(self, root, deadline_ns):
        self.root, self.deadline_ns = root, deadline_ns

    def spawn(self, label, command, environment, *, pass_fds):
        folder = self.root / (label + '-' + secrets.token_hex(8))
        folder.mkdir(mode=0o700)
        with (folder / 'stdout').open('xb') as output, (folder / 'stderr').open('xb') as error:
            process = subprocess.Popen([str(part) for part in command], env={
                'LANG': 'C', 'LC_ALL': 'C', 'RAYON_NUM_THREADS': '4'},
                stdin=subprocess.DEVNULL, stdout=output, stderr=error,
                pass_fds=pass_fds, start_new_session=True)
        return process, folder

    @staticmethod
    def stop_one(process):
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=5)


class Controller:
    def __init__(self, run, deadline_ns, assembler_module):
        self.run, self.deadline_ns = run, deadline_ns
        self.native_directory = run.path
        permit = json.loads((run.path / 'pndr-local-authorization.json').read_bytes())
        self.nodes = []
        for node in run.manifest['validators']:
            selected = [row for row in permit['nodes']
                        if row['api_address'] == node['api_address']
                        and row['engine_node_id'] == node['engine_node_id']]
            require(len(selected) == 1, 'S08 original signed native operator binding required')
            self.nodes.append(dict(node, cec_public_key_hex=selected[0]['cec_public_key_hex']))
        require(len(self.nodes) == 4 and len({row['cec_public_key_hex'] for row in self.nodes}) == 4,
                'S08 original four signed native operators required')
        self.root = run.path.parent / 'native-handover'
        self.root.mkdir(mode=0o700, exist_ok=True)
        require(self.root.resolve() == self.root and self.root.stat().st_mode & 0o077 == 0,
                'S08 private native handover directory required')
        self.capture = Capture(self.root, deadline_ns)
        self.handover_assembler_path = run.binary('generator')
        self.assembler_module = assembler_module
        self.pair = None
        self.error = None
        self.stopped, self.ready = threading.Event(), threading.Event()
        self.thread = threading.Thread(target=self.work, daemon=True)

    def remaining(self):
        left = (self.deadline_ns - time.monotonic_ns()) / 10**9
        require(left > 0, 'S08 original native handover deadline expired')
        return left

    def control(self, node, kind, **fields):
        token = (self.run.path / f"validators/{node['operator_id']}/metrics-token").read_text().strip()
        value = self.run._local_public_request(node['api_address'],
            dict(operation='nam_s10_control', action=dict(kind=kind, **fields)),
            token=token, timeout=min(120, self.remaining()))
        require(isinstance(value, dict), 'S08 native handover control refused')
        return value

    def upload(self, node, record, raw):
        digest = hashlib.sha256(raw).hexdigest()
        for offset in range(0, len(raw), 65536):
            received = self.control(node, 'upload', record=record, sha256_hex=digest,
                total_bytes=len(raw), offset=offset,
                chunk_b64=base64.b64encode(raw[offset:offset+65536]).decode())
            require(received['received_bytes'] == min(offset+65536, len(raw)),
                    'S08 exact native handover upload refused')
        return digest

    def pin(self, value):
        # Reuse the maintained strict codec/roster/transition-ID check. It
        # authenticates DATA framing; live writers check committed authority.
        return self.assembler_module.Journey.pinned_transition(self, value)

    def complete(self, pin):
        cut = self.root / pin['transition_id_hex']
        cut.mkdir(mode=0o700, exist_ok=True)
        retain(cut / 'transition.json', pin)
        require(pin['old_signers'] == pin['target_signers'] == [0, 1, 2, 3],
                'S08 native handover must preserve all original operators')
        reports = []
        for index in pin['old_signers']:
            path = cut / f'report-{index}.json'
            if path.exists():
                report = json.loads(path.read_bytes())
            else:
                report = retain(path, self.control(self.nodes[index], 'seal_transition',
                    transition_b64=pin['transition_b64']))
            reports.append(base64.b64decode(report['report_b64'], validate=True).hex())
        manifest = self.pair.assemble(dict(operation='manifest', reports_hex=reports))
        retain(cut / 'manifest.json', manifest)
        for side in ('old', 'target'):
            require(manifest[side+'_members'] == [dict(cec_key_hex=row['key_hex'], power=row['power'])
                    for row in pin[side+'_members']], 'S08 exact original native handover members required')
            tag = manifest[side+'_authority']
            expected = bytes.fromhex(pin[side+'_authority_hex'])
            require(tag['effective_height'] == int.from_bytes(expected[:8], 'little')
                    and bytes(tag['identity']).hex() == expected[8:].hex(),
                    'S08 exact original native handover authority required')
        acks = []
        for index in pin['target_signers']:
            digest = self.upload(self.nodes[index], 'manifest', bytes.fromhex(manifest['manifest_hex']))
            ack = self.control(self.nodes[index], 'install', sha256_hex=digest)
            retain(cut / f'ack-{index}.json', ack)
            acks.append(base64.b64decode(ack['ack_b64'], validate=True).hex())
        complete = self.pair.assemble(dict(operation='completion',
            manifest_hex=manifest['manifest_hex'], acks_hex=acks))
        retain(cut / 'completion.json', complete)
        self.pair.close()
        self.pair = None
        for index in pin['target_signers']:
            digest = self.upload(self.nodes[index], 'completion', bytes.fromhex(complete['completion_hex']))
            self.control(self.nodes[index], 'release', sha256_hex=digest)
        states = [self.control(node, 'status') for node in self.nodes]
        require(all(row['financial_authority_hex'] == pin['target_authority_hex'] for row in states),
                'S08 original native financial handover not released')
        retain(cut / 'released.json', dict(transition_id_hex=pin['transition_id_hex'],
            target_epoch=pin['target_epoch'], exact_original_released=True))
        print(f"S08_NATIVE_HANDOVER released_epoch={pin['target_epoch']}", flush=True)

    def work(self):
        try:
            while not self.stopped.is_set():
                self.remaining()
                states = [self.control(node, 'status') for node in self.nodes]
                pending = {(row['pending_transition_b64'], row['pending_transition_id_hex'])
                           for row in states if row['pending_transition_b64'] is not None}
                require(len(pending) <= 1, 'S08 conflicting native handover pending transitions')
                local = [json.loads((cut/'transition.json').read_bytes()) for cut in self.root.iterdir()
                         if cut.is_dir() and (cut/'transition.json').exists() and not (cut/'released.json').exists()]
                require(len(local) <= 1, 'S08 conflicting retained native handover transitions')
                current = {row['effective_authority_hex'] for row in states}
                if not pending and not local and len(current) == 1 and all(
                        row['financial_ready'] and row['financial_authority_hex'] == row['effective_authority_hex']
                        for row in states):
                    if self.pair is None:
                        # Preload immutable public genesis while the current
                        # financial epoch is open. An epoch cut then needs only
                        # its exact signed reports/install/release sequence.
                        self.pair = self.assembler_module.HandoverAssembler(self)
                        continue
                    self.ready.set()
                    self.stopped.wait(0.2)
                    continue
                self.ready.clear()
                if not pending and not local and len(current) != 1:
                    # Native commits are observed independently. Wait for one
                    # common authority before selecting a new exact cut.
                    self.stopped.wait(0.1)
                    continue
                if self.pair is None:
                    self.pair = self.assembler_module.HandoverAssembler(self)
                    continue  # Resample after public genesis preload.
                if local:
                    pin = local[0]
                    require(not pending or pending == {(pin['transition_b64'], pin['transition_id_hex'])},
                            'S08 retained native handover pin differs')
                else:
                    selected = next((i for i, row in enumerate(states)
                                     if row['pending_transition_b64'] is not None), 1)
                    pin = self.pin(self.control(self.nodes[selected], 'transition'))
                    require(not pending or pending == {(pin['transition_b64'], pin['transition_id_hex'])},
                            'S08 original native handover pending pin changed')
                self.complete(pin)
        except BaseException as error:
            self.error = error
            print(f'S08_NATIVE_HANDOVER failure={type(error).__name__}', flush=True)
        finally:
            if self.pair is not None:
                self.pair.close()
                self.pair = None

    def start(self):
        self.thread.start()
        while not self.ready.wait(0.1):
            self.check()
            self.remaining()
        self.check()

    def check(self):
        if self.error is not None:
            raise self.error

    def close(self):
        self.stopped.set()
        while self.thread.is_alive():
            self.thread.join(timeout=min(1, self.remaining()))
        self.check()
