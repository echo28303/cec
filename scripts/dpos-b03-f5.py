#!/usr/bin/env python3
"""Exact retained F2 H8 cut recovery and the one-use B03-F5 native tail."""
import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location('b03_f5_controller', Path(__file__).with_name('dpos-b03-f1.py'))
controller = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(controller)
controller.select_f5()

if __name__ == '__main__':
    controller.main()
