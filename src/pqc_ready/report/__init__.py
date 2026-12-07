"""Machine-readable report writers: json, csv, markdown, html."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

from pqc_ready.models import ScanResult, Status

FORMATS = ("table", "json", "csv", "markdown", "html")
EXTENSIONS = {
    ".json": "json",
    ".csv": "csv",
    ".md": "markdown",
    ".markdown": "markdown",
    ".html": "html",
    ".htm": "html",
}


def to_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2, default=str)


CSV_FIELDS = [
    "account_id",
    "account_name",
    "region",
    "service",
    "resource_type",
    "resource_id",
    "resource_name",
    "check",
    "status",
    "severity",
    "tier",
    "setting",
    "message",
    "recommendation",
    "details",
]


def to_csv(result: ScanResult) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_FIELDS)
    w.writeheader()
    for f in result.sorted_findings():
        row = f.to_dict()
        row["details"] = json.dumps(row["details"], default=str) if row["details"] else ""
        w.writerow(row)
    return buf.getvalue()


def to_markdown(result: ScanResult) -> str:
    from pqc_ready.report import stats

    o = stats.overall(result)
    c = result.counts_by_status()
    pq = f"{o.pq_ratio:.0%}" if o.pq_ratio is not None else "n/a"
    lines = [
        "# pqc-ready: Post-Quantum Readiness Report",
        "",
        f"*Scanned {result.started_at:%Y-%m-%d %H:%M UTC} · {len(result.scanned_accounts)} account(s) · "
        f"{len(result.regions)} region(s) · caller `{result.caller_arn}`*",
        "",
        f"**PQ-ready endpoints:** {pq} ({o.pq_pass}/{o.pq_total}) · "
        + " · ".join(f"**{s.value}** {c[s]}" for s in c)
        + f" · **errors** {len(result.errors)}",
        "",
        "## Readiness by service",
        "",
        "| Service | Resources | PQ-ready | Legacy TLS | Weak | QV keys | FAIL | WARN |",
        "|---|--:|--:|--:|--:|--:|--:|--:|",
    ]
    for r in stats.by_service(result):
        ratio = f"{r.pq_pass}/{r.pq_total}" if r.pq_total else "—"
        lines.append(
            f"| {r.label} | {len(r.resources)} | {ratio} | {r.legacy_fail} | {r.weak} | {r.qv} | "
            f"{r.status[Status.FAIL]} | {r.status[Status.WARN]} |"
        )
    lines += [
        "",
        "## Findings (FAIL & WARN)",
        "",
        "| Status | Severity | Account | Region | Service | Resource | Check | Setting | Finding | Recommendation |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]

    def esc(s: object) -> str:
        return str(s or "").replace("|", "\\|").replace("\n", " ")

    for f in result.sorted_findings():
        if not f.is_issue:
            continue
        lines.append(
            "| "
            + " | ".join(
                esc(x)
                for x in (
                    f.status.value,
                    f.severity.value,
                    f.account_name or f.account_id,
                    f.region,
                    f.service,
                    f.resource_name,
                    f.check.value,
                    f.setting,
                    f.message,
                    f.recommendation,
                )
            )
            + " |"
        )
    if result.errors:
        lines += ["", "## Errors", "", "| Account | Region | Service | Code | Message |", "|---|---|---|---|---|"]
        for e in result.errors:
            lines.append(f"| {e.account_id} | {e.region} | {e.service} | {e.code} | {esc(e.message)} |")
    return "\n".join(lines) + "\n"


def render(result: ScanResult, fmt: str) -> str:
    if fmt == "json":
        return to_json(result)
    if fmt == "csv":
        return to_csv(result)
    if fmt == "markdown":
        return to_markdown(result)
    if fmt == "html":
        from pqc_ready.report.html import to_html

        return to_html(result)
    raise ValueError(f"Unsupported format: {fmt}")


def format_for_path(path: Path) -> str:
    fmt = EXTENSIONS.get(path.suffix.lower())
    if not fmt:
        raise ValueError(f"Cannot infer report format from {path.name!r}; use .json, .csv, .md or .html")
    return fmt


def write(result: ScanResult, path: Path) -> str:
    fmt = format_for_path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render(result, fmt), encoding="utf-8")
    return fmt
