"""Private request transport to the selected built wallet component test."""
import json
import os
from pathlib import Path
import subprocess
import time

SELECTOR = 'swap_recovery_external_component::genuine_external_recovery_phase'

class WalletComponent:
    def __init__(self, binary, directory):
        self.binary = Path(binary).resolve(strict=True)
        self.directory = Path(directory)
        self.directory.mkdir(mode=0o700)
        self.calls = 0
        self.metrics = []

    def call(self, backend, request, refusal=False):
        index = self.calls
        self.calls += 1
        source = self.directory / f'{index:03d}.request.json'
        response = self.directory / f'{index:03d}.response.json'
        with source.open('x') as stream:
            json.dump(dict(backend=backend, request=request), stream, separators=(',', ':'))
        source.chmod(0o600)
        environment = dict(os.environ, CEC_SWAP_S08_COMPONENT_REQUEST=str(source),
                           CEC_SWAP_S08_COMPONENT_RESPONSE=str(response))
        started = time.monotonic()
        completed = subprocess.run([str(self.binary), SELECTOR, '--exact', '--ignored',
                                    '--nocapture', '--test-threads=1'],
                                   env=environment, capture_output=True, timeout=180)
        if completed.returncode != 0 or not response.is_file():
            raise RuntimeError('SELECTED_COMPONENT_EXECUTION_FAILED')
        self.metrics.append(dict(backend=backend,phase=request.get('phase',request.get('operation',{}).get('operation')),
            elapsed_seconds=time.monotonic()-started,request_bytes=source.stat().st_size,response_bytes=response.stat().st_size))
        value = json.loads(response.read_text())
        if (value['status'] == 'REFUSED') != refusal:
            raise RuntimeError('COMPONENT_REFUSAL_MISMATCH_'+value.get('error_class','UNKNOWN'))
        return value.get('result')


def negative_imports(driver, bundle, directory):
    """Actual protected-file refusals, with immutable originals retained."""
    directory = Path(directory)
    directory.mkdir(mode=0o700)
    originals = {key: Path(bundle[key]).read_bytes() for key in ('package_file','receipt_file','expected_file','opening_file')}
    for label, cipher in [('truncated', originals['package_file'][:-1]),
                          ('trailing', originals['package_file']+b'\0')]:
        candidate = directory/(label+'.age')
        candidate.write_bytes(cipher);candidate.chmod(0o600)
        driver.call('package',dict(bundle,phase='import',package_file=str(candidate)),refusal=True)
    expected = json.loads(originals['expected_file'])
    expected['inputs']['owner'][1] ^= 1
    candidate=directory/'wrong-owner.expected.json'
    candidate.write_text(json.dumps(expected,separators=(',',':')));candidate.chmod(0o600)
    driver.call('package',dict(bundle,phase='import',expected_file=str(candidate)),refusal=True)
    wrong_opening=directory/'wrong-opening'
    driver.call('package',dict(phase='create-opening',opening_file=str(wrong_opening)))
    driver.call('package',dict(bundle,phase='import',opening_file=str(wrong_opening)),refusal=True)
    driver.call('package',dict(bundle,phase='import',package_file=str(directory/'missing.age')),refusal=True)
    if any(Path(bundle[key]).read_bytes()!=raw for key,raw in originals.items()):
        raise RuntimeError('REFUSAL_MUTATED_ORIGINAL_PACKAGE')
    return ['truncated','trailing','wrong-owner-expectation','wrong-opening','missing-package']
