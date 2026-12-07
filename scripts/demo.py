"""Run the real pqc-ready CLI against the synthetic demo organization (no AWS credentials needed).

uv run python scripts/demo.py scan --org
uv run python scripts/demo.py scan --ou ou-ex12-prod00001 -o report.html
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pqc_ready import cli  # noqa: E402
from scripts.demo_org import build_demo  # noqa: E402

if __name__ == "__main__":
    cli.SESSION_FACTORY = build_demo()
    cli.app(prog_name="pqc-ready")
