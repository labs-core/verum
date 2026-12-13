#!/usr/bin/env python3
# Copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Convenience entry point for scripts/benchmark/run_bench.py"""
import os
import sys

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
BENCH_SCRIPT = os.path.join(SCRIPTS_DIR, "benchmark", "run_bench.py")

if __name__ == "__main__":
    import subprocess
    sys.exit(subprocess.call([sys.executable, BENCH_SCRIPT] + sys.argv[1:]))
