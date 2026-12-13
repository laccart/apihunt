#!/usr/bin/env python3
"""apihunt entry point -- see README.md.

    python apihunt.py -u https://target.example
    python apihunt.py -l targets.txt --unsafe-methods
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from apihunt.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
