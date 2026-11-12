#!/usr/bin/env python3
"""One explicitly authorized B03-F2 case; reuse the bounded B03/F1 controller."""
import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location('b03_f2_controller', Path(__file__).with_name('dpos-b03-f1.py'))
controller = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(controller)
controller.select_f2()

if __name__ == '__main__':
    controller.main()
