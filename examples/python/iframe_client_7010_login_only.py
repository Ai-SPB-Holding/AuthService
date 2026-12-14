#!/usr/bin/env python3
"""Demo client: login only (no registration) on http://127.0.0.1:7010."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from iframe_demo_common.app import run_demo
from iframe_demo_common.settings import DemoSettings

if __name__ == "__main__":
    run_demo(DemoSettings.load_demo_7010())
