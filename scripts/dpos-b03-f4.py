#!/usr/bin/env python3
"""Retained F2 H6 member continuation under the one-use B03-F4 permit."""
import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location('b03_f4_controller', Path(__file__).with_name('dpos-b03-f1.py'))
controller = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(controller)
controller.select_f4()

if __name__ == '__main__':
    controller.main()
