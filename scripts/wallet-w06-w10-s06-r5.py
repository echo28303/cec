#!/usr/bin/env python3
"""Execute only the closed S06-R5 certified-checkpoint acceptance selection."""
from pathlib import Path
import importlib.util

C = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('s06_finite_carrier', C / 'scripts/wallet-w06-w10-s06-r4.py')
carrier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(carrier)
carrier.configure_r5()

if __name__ == '__main__':
    carrier.main()
