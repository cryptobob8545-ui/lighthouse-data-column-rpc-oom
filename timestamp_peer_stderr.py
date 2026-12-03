#!/usr/bin/env python3
"""Add host UTC receive timestamps to an attacker's existing stderr lines."""

from datetime import datetime, timezone
import sys


for line in sys.stdin:
    received = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    print(f"ts={received} {line.rstrip()}", flush=True)
