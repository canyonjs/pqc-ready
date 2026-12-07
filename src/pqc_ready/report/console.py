"""Rich terminal report."""

from __future__ import annotations

from rich import box
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from pqc_ready.models import Check, ScanResult, Severity, Status
from pqc_ready.report import stats

STATUS_STYLE = {
    Status.FAIL: "bold white on red3",
    Status.WARN: "bold black on dark_orange",
    Status.PASS: "bold black on green3",
    Status.INFO: "bold white on dodger_blue3",
    Status.NOT_APPLICABLE: "white on grey35",
}
STATUS_FG = {
    Status.FAIL: "red3",
    Status.WARN: "dark_orange",
    Status.PASS: "green3",
    Status.INFO: "dodger_blue2",
    Status.NOT_APPLICABLE: "grey50",
}
SEV_STYLE = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "dark_orange",
    Severity.LOW: "yellow",
    Severity.INFO: "grey50",
}
SEV_SHORT = {
    Severity.CRITICAL: "CRIT",
    Severity.HIGH: "HIGH",
    Severity.MEDIUM: "MED",
    Severity.LOW: "LOW",
    Severity.INFO: "INFO",
}
CHECK_LABEL = {
    Check.PQC_KEX: "PQ key exchange",
    Check.LEGACY_TLS: "Legacy TLS",
    Check.WEAK_CRYPTO: "Weak crypto",
    Check.QV_KEY: "Quantum-vuln key",
}


def badge(status: Status) -> Text:
    return Text(f" {status.value} ", style=STATUS_STYLE[status])


def bar(ratio: float | None, width: int = 12) -> Text:
    if ratio is None:
        return Text("—", style="grey50")
    filled = round(ratio * width)
    colour = "green3" if ratio >= 0.8 else "dark_orange" if ratio >= 0.4 else "red3"
    t = Text("█" * filled, style=colour)
    t.append("░" * (width - filled), style="grey35")
    t.append(f" {ratio:>4.0%}", style="bold " + colour)
    return t


def _num(n: int, style: str) -> Text:
    return Text(str(n), style=style) if n else Text("·", style="grey42")


def header(result: ScanResult, scope: str) -> Panel:
    dur = (result.finished_at - result.started_at).total_seconds() if result.finished_at else 0
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bold grey70", justify="right")
    grid.add_column()
    n_acc = len(result.scanned_accounts)
    n_target = len(result.accounts)
    acc = f"{n_acc} of {n_target} accounts" if n_target != n_acc else f"{n_acc} account{'s' if n_acc != 1 else ''}"
    grid.add_row(
        "Scope",
        f"{scope} · {acc} · {len(result.regions)} regions · {len(result.services)} services",
    )
    grid.add_row("Caller", result.caller_arn)
    grid.add_row("Scanned", f"{result.started_at:%Y-%m-%d %H:%M UTC} in {dur:.1f}s")
    return Panel(
        grid,
        title="[bold]pqc-ready[/] · Post-Quantum Readiness Report",
        title_align="left",
        border_style="cyan",
        box=box.ROUNDED,
    )


def headline(result: ScanResult, narrow: bool = False) -> Group:
    o = stats.overall(result)
    counts = result.counts_by_status()
    line1 = Text.assemble(
        ("  PQ-ready endpoints   ", "bold"),
        bar(o.pq_ratio, 12 if narrow else 24),
        (f"   {o.pq_pass} of {o.pq_total} TLS/SSH/IKE endpoints negotiate ML-KEM", "grey70"),
    )
    legacy = sum(1 for f in result.findings if f.check == Check.LEGACY_TLS and f.status == Status.FAIL)
    qv = sum(1 for f in result.findings if f.check == Check.QV_KEY and f.status == Status.WARN)
    line2 = Text.assemble(
        ("  Legacy TLS/plaintext ", "bold"),
        (f"{legacy:>3}", "bold red3" if legacy else "bold green3"),
        (" endpoints accept TLS 1.0/1.1, SSLv3 or plaintext", "grey70"),
    )
    line3 = Text.assemble(
        ("  Vulnerable keys      ", "bold"),
        (f"{qv:>3}", "bold dark_orange" if qv else "bold green3"),
        (" RSA/ECC keys or CAs with an ML-DSA/ML-KEM replacement available", "grey70"),
    )
    pills = Text("  ")
    for s in Status:
        pills.append_text(badge(s))
        pills.append(f" {counts[s]}  ", style="bold")
    pills.append(f"  {result.resource_count()} resources · ", style="grey70")
    pills.append(
        f"{len(result.errors)} error{'' if len(result.errors) == 1 else 's'}",
        style="bold red3" if result.errors else "grey70",
    )
    lines = [
        line
        for check, line in ((Check.PQC_KEX, line1), (Check.LEGACY_TLS, line2), (Check.QV_KEY, line3))
        if result.ran(check)
    ]
    return Group(Text(), *lines, Text(), pills, Text())


def service_table(result: ScanResult, narrow: bool = False) -> Table:
    t = Table(
        title="Readiness by service",
        title_justify="left",
        title_style="bold",
        box=box.SIMPLE_HEAD,
        header_style="bold cyan",
        pad_edge=False,
    )
    t.add_column("Service", no_wrap=True)
    t.add_column("Res" if narrow else "Resources", justify="right")
    t.add_column("PQ key exch." if narrow else "PQ key exchange", no_wrap=True)
    t.add_column("Legacy" if narrow else "Legacy TLS", justify="right")
    t.add_column("Weak", justify="right")
    t.add_column("QV" if narrow else "QV keys", justify="right")
    t.add_column("FAIL", justify="right")
    t.add_column("WARN", justify="right")
    for r in stats.by_service(result):
        t.add_row(
            r.label,
            str(len(r.resources)),
            bar(r.pq_ratio, 6 if narrow else 10),
            _num(r.legacy_fail, "red3"),
            _num(r.weak, "dark_orange"),
            _num(r.qv, "dodger_blue2"),
            _num(r.status[Status.FAIL], "bold red3"),
            _num(r.status[Status.WARN], "bold dark_orange"),
        )
    return t


def account_table(result: ScanResult) -> Table:
    t = Table(
        title="Readiness by account",
        title_justify="left",
        title_style="bold",
        box=box.SIMPLE_HEAD,
        header_style="bold cyan",
        pad_edge=False,
    )
    t.add_column("Account")
    t.add_column("Name")
    ous = {a.id: a.ou or "" for a in result.accounts}
    show_ou = any(ous.values())
    if show_ou:
        t.add_column("OU", style="grey70")
    t.add_column("Resources", justify="right")
    t.add_column("PQ key exchange", no_wrap=True)
    t.add_column("Legacy TLS", justify="right")
    t.add_column("FAIL", justify="right")
    t.add_column("WARN", justify="right")
    for r in stats.by_account(result):
        t.add_row(
            r.key,
            r.label,
            *([ous.get(r.key, "")] if show_ou else []),
            str(len(r.resources)),
            bar(r.pq_ratio, 10),
            _num(r.legacy_fail, "red3"),
            _num(r.status[Status.FAIL], "bold red3"),
            _num(r.status[Status.WARN], "bold dark_orange"),
        )
    return t


def findings_table(
    result: ScanResult, show: str, multi_account: bool, limit: int | None, narrow: bool = False
) -> Table:
    findings = result.sorted_findings()
    if show == "issues":
        findings = [f for f in findings if f.is_issue]
    elif show == "fail":
        findings = [f for f in findings if f.status == Status.FAIL]
    total = len(findings)
    if limit:
        findings = findings[:limit]
    title = {"issues": "Findings (FAIL & WARN)", "fail": "Findings (FAIL)", "all": "All findings"}[show]
    shown = f"{len(findings)} of {total}" if limit and total > limit else str(total)
    t = Table(
        title=f"{title} · {shown}",
        title_justify="left",
        title_style="bold",
        box=box.SIMPLE_HEAD,
        header_style="bold cyan",
        show_lines=False,
        pad_edge=False,
        expand=True,
    )
    if narrow:
        return _compact_findings(t, findings, multi_account)
    t.add_column("Status", no_wrap=True)
    t.add_column("Sev", no_wrap=True)
    if multi_account:
        t.add_column("Account", no_wrap=True, style="grey70")
    t.add_column("Region", no_wrap=True, style="grey70")
    t.add_column("Resource", ratio=2, overflow="fold")
    t.add_column("Check", no_wrap=True)
    t.add_column("Finding", ratio=5, overflow="fold")
    for f in findings:
        res = Text.assemble((f.service, "bold"), (" " + f.resource_name, ""))
        body = Text(f.message)
        if f.recommendation:
            body.append(f"\n→ {f.recommendation}", style="italic grey62")
        row = [badge(f.status), Text(SEV_SHORT[f.severity], style=SEV_STYLE[f.severity])]
        if multi_account:
            row.append(f.account_name or f.account_id)
        row += [f.region, res, Text(CHECK_LABEL[f.check], style="grey70"), body]
        t.add_row(*row)
    return t


def _compact_findings(t: Table, findings: list, multi_account: bool) -> Table:
    """Three-column layout for terminals narrower than ~120 columns."""
    t.add_column("Status", no_wrap=True)
    t.add_column("Resource", ratio=2, overflow="fold")
    t.add_column("Finding", ratio=3, overflow="fold")
    for f in findings:
        status = Text.assemble(badge(f.status), "\n ", (SEV_SHORT[f.severity], SEV_STYLE[f.severity]))
        where = f"{f.account_name or f.account_id} · {f.region}" if multi_account else f.region
        res = Text.assemble((f.service, "bold"), " ", f.resource_name, "\n", (where, "grey62"))
        body = Text.assemble((CHECK_LABEL[f.check] + ": ", "grey70"), f.message)
        if f.recommendation:
            body.append(f"\n→ {f.recommendation}", style="italic grey62")
        t.add_row(status, res, body)
    return t


def errors_table(result: ScanResult) -> Table:
    t = Table(
        title=f"Scan errors · {len(result.errors)}",
        title_justify="left",
        title_style="bold red3",
        box=box.SIMPLE_HEAD,
        header_style="bold red3",
        pad_edge=False,
        expand=True,
    )
    t.add_column("Service", no_wrap=True)
    t.add_column("Error", no_wrap=True)
    t.add_column("Count", justify="right")
    t.add_column("Example", overflow="fold", ratio=1)
    for svc, code, n, example in stats.error_groups(result):
        t.add_row(svc, code, str(n), example)
    return t


def render(console: Console, result: ScanResult, scope: str, show: str = "issues", limit: int | None = None) -> None:
    multi = len(result.scanned_accounts) > 1
    narrow = console.width < 120
    console.print(header(result, scope))
    console.print(headline(result, narrow))
    if result.findings:
        console.print(service_table(result, narrow))
        if multi:
            console.print(account_table(result))
        if show != "none":
            console.print(findings_table(result, show, multi, limit, narrow))
    else:
        console.print("  No supported resources found.", style="grey70")
    if result.errors:
        console.print(errors_table(result))
