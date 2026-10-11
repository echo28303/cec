"""Exact crypto input census and support paths for standalone and Git worktrees."""
from pathlib import Path
import subprocess

CRYPTO_COMMON_SOURCES = {
    'crates/cec-crypto/Cargo.toml',
    'crates/cec-crypto/src/lib.rs',
    'crates/cec-crypto/src/anchor_hint.rs',
    'crates/cec-crypto/src/timings.rs',
}
SOURCE_LAYOUTS = {
    'candidate': (
        CRYPTO_COMMON_SOURCES | {'crates/cec-crypto/src/tree.rs',
                                 'crates/cec-crypto/src/verification.rs'},
        {'crates/cec-crypto/src/tests.rs', 'crates/cec-crypto/src/tree_tests.rs',
         'crates/cec-crypto/src/verification_tests.rs'}),
    'reference': (
        CRYPTO_COMMON_SOURCES | {'crates/cec-crypto/src/reference_metrics.rs'},
        {'crates/cec-crypto/src/tests.rs'}),
}
# Preserve the exact historical candidate/reference sets. Paged-tree support
# was already present in the swap baseline; swaps add one runtime module and
# one test module. Each layout is an explicit complete Rust-file census.
SOURCE_LAYOUTS['candidate-paged'] = (
    SOURCE_LAYOUTS['candidate'][0] | {'crates/cec-crypto/src/tree_pages.rs'},
    SOURCE_LAYOUTS['candidate'][1],
)
SOURCE_LAYOUTS['candidate-paged-swaps-v1'] = (
    SOURCE_LAYOUTS['candidate-paged'][0] | {'crates/cec-crypto/src/swap.rs'},
    SOURCE_LAYOUTS['candidate-paged'][1] | {'crates/cec-crypto/src/swap_tests.rs'},
)
CORE_VECTORS = {
    'genesis.bin', 'payment.bin', 'respend.bin', 'merge.bin',
    'duplicate-nullifier.bin', 'roundtrip.json',
}
EXPORT_HELPERS = {'tools/crypto/' + name for name in (
    'source_inputs.py', 'qualify.py', 'test_qualify.py',
    'prepare_vk_exporter.py', 'vk_export_main.rs',
    'vk_export_orchard.rs', 'vk_export_halo2.rs', 'vk_export_domain.rs',
)}


def check_crypto_source_census(root):
    """Refuse an added, omitted, or symlinked Rust module before qualification."""
    directory = root / 'crates/cec-crypto/src'
    entries = list(directory.rglob('*'))
    paths = [path for path in entries if path.suffix == '.rs']
    if (any(path.is_symlink() for path in entries)
            or any(not path.is_file() for path in paths)):
        raise ValueError('CRYPTO_SOURCE_CENSUS')
    found = {path.relative_to(root).as_posix() for path in paths}
    matches = [(name, runtime, tests) for name, (runtime, tests) in SOURCE_LAYOUTS.items()
               if found == {path for path in runtime | tests if path.endswith('.rs')}]
    if len(matches) != 1:
        raise ValueError('CRYPTO_SOURCE_CENSUS')
    return matches[0]


def source_sets(root):
    layout, runtime, tests = check_crypto_source_census(root)
    native = runtime | tests
    facts = runtime | {'crates/cec-crypto/examples/profile_facts.rs'}
    inputs = native | facts | {
        'Cargo.toml', 'Cargo.lock', '.cargo/config.toml', 'rust-toolchain.toml',
        'artifacts/crypto-profile.json', 'artifacts/crypto-lock.json',
        'artifacts/verification-key.bin',
    } | {'artifacts/native-vectors/' + name for name in CORE_VECTORS}
    return layout, native, facts, inputs


SOURCE_LAYOUT, NATIVE_SOURCES, FACTS_SOURCES, RUNTIME_INPUTS = source_sets(
    Path(__file__).resolve().parents[2])


def support_context(root):
    """Locate sibling support from the common Git checkout, never worktree ../."""
    common_text = subprocess.check_output(
        ['git', 'rev-parse', '--git-common-dir'], cwd=root, text=True,
        timeout=15, env={'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8',
                         'GIT_OPTIONAL_LOCKS': '0'}).strip()
    common = (root / common_text).resolve(strict=True)
    if common.name != '.git' or not (common.parent / 'Cargo.toml').is_file():
        raise ValueError('MAIN_CHECKOUT_UNAVAILABLE')
    base = common.parent.parent
    support = base / 'cec-support'
    if support.is_symlink() or not support.is_dir():
        raise ValueError('SUPPORT_CHECKOUT_UNAVAILABLE')
    return base, support.resolve(strict=True)
