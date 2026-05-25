#!/usr/bin/env python3
import runpy, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
runpy.run_path(os.path.join(os.path.dirname(__file__), "sp_locator_v3.py"), run_name="__main__")

