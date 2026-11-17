#!/usr/bin/env python3
"""Closed S18 instance selection; selecting a path grants no effect authority."""
from __future__ import annotations

import os
from pathlib import Path
import sys

C = Path(__file__).resolve().parents[1]
R2 = C / '.local/CEC-SWAPS/S18-P2/r2'
R3 = C / '.local/CEC-SWAPS/S18-P2/r3'
ROOTS = (R2, R3)
_ENTRYPOINTS = ('swaps-s18.py', 'cec-swap-btc-s18-local.py')


class RootSelectionError(ValueError):
    pass


def _known(value):
    # Compare raw spelling before Path can normalize a slash or dot component.
    if type(value) is not str or value not in tuple(map(str, ROOTS)):
        raise RootSelectionError('S18_SELECTED_ROOT_EXACT_PATH')
    return Path(value)


def selected_root(argv=None, environ=None):
    """Choose one named instance, without reading files or changing the process.

    Only direct entrypoints inspect the default command line. A helper's child
    command may use an unrelated --root option; helpers inherit the selected
    instance through CEC_SWAPS_S18_ROOT instead. Explicit argv supports isolated
    parser tests and callers that already own their argument boundary.
    """
    environment = os.environ if environ is None else environ
    if argv is None:
        arguments = sys.argv[1:] if Path(sys.argv[0]).name in _ENTRYPOINTS else ()
    else:
        arguments = tuple(argv)
    choice = None
    offset = 0
    while offset < len(arguments):
        argument = arguments[offset]
        if argument == '--':
            break
        if argument == '--root' or argument.startswith('--root='):
            if choice is not None:
                raise RootSelectionError('S18_SELECTED_ROOT_DUPLICATE')
            if argument == '--root':
                offset += 1
                if offset == len(arguments):
                    raise RootSelectionError('S18_SELECTED_ROOT_VALUE')
                raw = arguments[offset]
            else:
                raw = argument[len('--root='):]
            choice = _known(raw)
        offset += 1
    inherited = environment.get('CEC_SWAPS_S18_ROOT')
    if inherited is not None:
        inherited = _known(inherited)
        if choice is not None and choice != inherited:
            raise RootSelectionError('S18_SELECTED_ROOT_CONFLICT')
    return choice or inherited or R2
