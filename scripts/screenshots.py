"""Regenerate the README screenshots in docs/images from the synthetic demo organization.

    uv run --group docs playwright install chromium   # once
    uv run --group docs python scripts/screenshots.py

Each terminal shot runs the real CLI (scripts/demo.py -> pqc_ready.cli) in a subprocess with
colours forced on, converts the ANSI output to SVG with Rich, then rasterises it with headless
Chromium. The HTML report shot opens the report the CLI wrote.
"""

from __future__ import annotations

import io
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from rich.console import Console
from rich.terminal_theme import TerminalTheme
from rich.text import Text

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "images"
DEMO = ROOT / "scripts" / "demo.py"

# (file stem, CLI args, terminal width)
SHOTS: list[tuple[str, list[str], int]] = [
    ("scan-org", ["scan", "--org", "--show", "none"], 118),
    ("scan-account", ["scan", "--account", "444444444444", "--show", "fail"], 150),
    ("scan-ou-pqc", ["scan", "--ou", "ou-ex12-prod00001", "--check", "pqc-kex", "--show", "all", "--limit", "14"], 150),
    ("policies-apigateway", ["policies", "apigateway"], 132),
    ("scan-help", ["scan", "--help"], 112),
]

THEME = TerminalTheme(
    (13, 17, 23),
    (230, 237, 243),
    [
        (72, 79, 88),
        (255, 123, 114),
        (63, 185, 80),
        (210, 153, 34),
        (88, 166, 255),
        (188, 140, 255),
        (57, 197, 207),
        (177, 186, 196),
    ],
    [
        (110, 118, 129),
        (255, 161, 152),
        (86, 211, 100),
        (227, 179, 65),
        (121, 192, 255),
        (210, 168, 255),
        (86, 212, 221),
        (240, 246, 252),
    ],
)


def run_cli(args: list[str], width: int) -> str:
    env = {**os.environ, "COLUMNS": str(width), "FORCE_COLOR": "1", "TERM": "xterm-256color", "TTY_COMPATIBLE": "1"}
    env.pop("NO_COLOR", None)
    extra = ["-q"] if args[0] == "scan" and "--help" not in args else []
    proc = subprocess.run(
        [sys.executable, str(DEMO), *args, *extra], capture_output=True, text=True, env=env, cwd=ROOT, check=False
    )
    return proc.stdout


def to_svg(stem: str, args: list[str], width: int) -> Path:
    console = Console(record=True, width=width, force_terminal=True, color_system="truecolor", file=io.StringIO())
    console.print(Text.assemble(("$ ", "bold green"), ("pqc-ready " + " ".join(args), "bold")))
    console.print(Text.from_ansi(run_cli(args, width)), end="")
    path = OUT / f"{stem}.svg"
    console.save_svg(str(path), title="pqc-ready", theme=THEME)
    return path


def rasterise(svgs: list[Path], html_report: Path) -> None:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(device_scale_factor=2, viewport={"width": 1400, "height": 900})
        for svg in svgs:
            page.set_content(f"<html><body style='margin:0;background:transparent'>{svg.read_text()}</body></html>")
            page.wait_for_timeout(300)
            page.locator("svg").first.screenshot(path=str(svg.with_suffix(".png")), omit_background=True)
            print("wrote", svg.with_suffix(".png").relative_to(ROOT))

        for scheme, stem in (("light", "html-report"), ("dark", "html-report-dark")):
            page = browser.new_page(
                device_scale_factor=2, viewport={"width": 1320, "height": 1180}, color_scheme=scheme
            )
            page.goto(html_report.as_uri())
            page.wait_for_timeout(300)
            page.screenshot(path=str(OUT / f"{stem}.png"))
            print("wrote", (OUT / f"{stem}.png").relative_to(ROOT))
            if scheme == "light":
                box = page.locator("#findings").bounding_box()
                page.screenshot(
                    path=str(OUT / "html-report-findings.png"),
                    full_page=True,
                    clip={
                        "x": box["x"] - 24,
                        "y": box["y"] - 8,
                        "width": box["width"] + 48,
                        "height": min(box["height"], 1250),
                    },
                )
                print("wrote", (OUT / "html-report-findings.png").relative_to(ROOT))
        browser.close()


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    svgs = [to_svg(stem, args, width) for stem, args, width in SHOTS]
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "report.html"
        run_cli(["scan", "--org", "-o", str(report)], 120)
        rasterise(svgs, report)
    for svg in svgs:
        svg.unlink()  # keep only PNGs in the repo


if __name__ == "__main__":
    main()
