"""Command-line interface."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Annotated

import typer
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    NoCredentialsError,
    ProfileNotFound,
)
from rich import box
from rich.console import Console
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table

from pqc_ready import __version__
from pqc_ready import report as reports
from pqc_ready.aws import SessionFactory, SessionProvider
from pqc_ready.engine import ScanOptions, run_scan
from pqc_ready.models import CHECK_INFO, Check, Status
from pqc_ready.permissions import member_role_template, policy_document
from pqc_ready.policies import CATALOGS, fmt_protocols
from pqc_ready.report.console import render as render_console
from pqc_ready.scanners import ALL_SCANNERS, SCANNERS
from pqc_ready.targets import TargetError, TargetSpec, resolve_targets

app = typer.Typer(
    name="pqc-ready",
    help="Scan AWS accounts, OUs or a whole organization for post-quantum cryptography readiness.",
    no_args_is_help=True,
    add_completion=False,
    rich_markup_mode="rich",
    context_settings={"help_option_names": ["-h", "--help"]},
)

# Tests and the demo inject a fake boto3.Session factory here.
SESSION_FACTORY: SessionFactory | None = None


def _split(values: list[str] | None) -> list[str]:
    out: list[str] = []
    for v in values or []:
        out.extend(x.strip() for x in v.split(",") if x.strip())
    return out


class _RichProgress:
    def __init__(self, console: Console):
        self.p = Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            MofNCompleteColumn(),
            TimeElapsedColumn(),
            console=console,
            transient=True,
        )
        self.task = None

    def __enter__(self):
        self.p.start()
        return self

    def __exit__(self, *exc):
        self.p.stop()

    def stage(self, description: str, total: int) -> None:
        if self.task is not None:
            self.p.remove_task(self.task)
        self.task = self.p.add_task(description, total=total)

    def advance(self, n: int = 1) -> None:
        if self.task is not None:
            self.p.advance(self.task, n)


def _version(value: bool) -> None:
    if value:
        typer.echo(f"pqc-ready {__version__}")
        raise typer.Exit()


@app.callback()
def _root(
    version: Annotated[bool, typer.Option("--version", callback=_version, is_eager=True, help="Show version.")] = False,
) -> None:
    pass


@app.command()
def scan(
    # --- targets
    account: Annotated[
        list[str] | None,
        typer.Option(
            "--account",
            "-a",
            help="Account ID(s) to scan (repeat or comma-separate). Default: the caller's account.",
            rich_help_panel="Targets",
        ),
    ] = None,
    ou: Annotated[
        list[str] | None,
        typer.Option(
            "--ou",
            help="Organizational unit or root ID(s); all accounts beneath are scanned.",
            rich_help_panel="Targets",
        ),
    ] = None,
    org: Annotated[
        bool,
        typer.Option("--org", help="Scan every active account in the AWS Organization.", rich_help_panel="Targets"),
    ] = False,
    exclude_account: Annotated[
        list[str] | None,
        typer.Option("--exclude-account", "-x", help="Account ID(s) to skip.", rich_help_panel="Targets"),
    ] = None,
    no_recurse: Annotated[
        bool,
        typer.Option(
            "--no-recurse", help="With --ou, only scan accounts directly in the OU.", rich_help_panel="Targets"
        ),
    ] = False,
    # --- access
    profile: Annotated[
        str | None,
        typer.Option(
            "--profile",
            "-p",
            envvar="AWS_PROFILE",
            help="AWS CLI profile for the starting credentials.",
            rich_help_panel="Access",
        ),
    ] = None,
    role_name: Annotated[
        str,
        typer.Option(
            "--role-name",
            help="Role assumed in each target account (not used for the caller's own account).",
            rich_help_panel="Access",
        ),
    ] = "OrganizationAccountAccessRole",
    external_id: Annotated[
        str | None, typer.Option("--external-id", help="ExternalId for AssumeRole.", rich_help_panel="Access")
    ] = None,
    org_role_arn: Annotated[
        str | None,
        typer.Option(
            "--org-role-arn",
            help="Role to assume for listing Organizations accounts (e.g. in the management account).",
            rich_help_panel="Access",
        ),
    ] = None,
    # --- scope
    region: Annotated[
        list[str] | None,
        typer.Option(
            "--region",
            "-r",
            help="Region(s) to scan. Default: every region enabled in each account.",
            rich_help_panel="Scope",
        ),
    ] = None,
    service: Annotated[
        list[str] | None,
        typer.Option("--service", "-s", help="Only these scanners (see `pqc-ready checks`).", rich_help_panel="Scope"),
    ] = None,
    exclude_service: Annotated[
        list[str] | None, typer.Option("--exclude-service", help="Skip these scanners.", rich_help_panel="Scope")
    ] = None,
    check: Annotated[
        list[str] | None,
        typer.Option(
            "--check",
            "-c",
            help="Only these checks: pqc-kex, legacy-tls, weak-crypto, qv-key.",
            rich_help_panel="Scope",
        ),
    ] = None,
    max_workers: Annotated[
        int,
        typer.Option("--max-workers", "-w", min=1, max=128, help="Concurrent API workers.", rich_help_panel="Scope"),
    ] = 16,
    # --- output
    fmt: Annotated[
        str,
        typer.Option(
            "--format", "-f", help="stdout format: table, json, csv, markdown, html.", rich_help_panel="Output"
        ),
    ] = "table",
    output: Annotated[
        list[Path] | None,
        typer.Option(
            "--output",
            "-o",
            help="Also write report file(s); format from extension (.json .csv .md .html).",
            rich_help_panel="Output",
        ),
    ] = None,
    show: Annotated[
        str, typer.Option("--show", help="Table rows: issues (FAIL+WARN), fail, all, none.", rich_help_panel="Output")
    ] = "issues",
    limit: Annotated[
        int, typer.Option("--limit", help="Max finding rows in the table (0 = no limit).", rich_help_panel="Output")
    ] = 200,
    fail_on: Annotated[
        str,
        typer.Option(
            "--fail-on",
            help="Exit 1 if any finding has this status or worse: fail, warn, never.",
            rich_help_panel="Output",
        ),
    ] = "never",
    quiet: Annotated[bool, typer.Option("--quiet", "-q", help="No progress bar.", rich_help_panel="Output")] = False,
    no_color: Annotated[bool, typer.Option("--no-color", help="Disable colours.", rich_help_panel="Output")] = False,
) -> None:
    """Scan for PQ key exchange, legacy TLS, weak crypto and quantum-vulnerable keys.

    [bold]Examples[/]

      pqc-ready scan                                   [dim]# current account, all enabled regions[/]
      pqc-ready scan -a 111111111111 -a 222222222222    [dim]# specific accounts (AssumeRole)[/]
      pqc-ready scan --ou ou-ab12-cdef3456              [dim]# every account under an OU[/]
      pqc-ready scan --org -r us-east-1,eu-west-1 -o report.html
    """
    out = Console(no_color=no_color, highlight=False, soft_wrap=False)
    err = Console(stderr=True, no_color=no_color, highlight=False)

    if fmt not in reports.FORMATS:
        err.print(f"[red]error:[/] --format must be one of {', '.join(reports.FORMATS)}")
        raise typer.Exit(2)
    if show not in ("issues", "fail", "all", "none"):
        err.print("[red]error:[/] --show must be issues, fail, all or none")
        raise typer.Exit(2)
    if fail_on not in ("fail", "warn", "never"):
        err.print("[red]error:[/] --fail-on must be fail, warn or never")
        raise typer.Exit(2)
    for p in output or []:
        try:
            reports.format_for_path(p)
        except ValueError as exc:
            err.print(f"[red]error:[/] {exc}")
            raise typer.Exit(2) from exc

    services = _split(service) or list(SCANNERS)
    unknown = [s for s in services + _split(exclude_service) if s not in SCANNERS]
    if unknown:
        err.print(f"[red]error:[/] unknown service(s) {', '.join(unknown)}. Choose from: {', '.join(SCANNERS)}")
        raise typer.Exit(2)
    services = [s for s in services if s not in set(_split(exclude_service))]
    checks = None
    if check:
        try:
            checks = {Check(c) for c in _split(check)}
        except ValueError:
            err.print(f"[red]error:[/] --check must be one of {', '.join(c.value for c in Check)}")
            raise typer.Exit(2) from None

    spec = TargetSpec(
        accounts=_split(account),
        ous=_split(ou),
        org=org,
        exclude=_split(exclude_account),
        recursive=not no_recurse,
        org_role_arn=org_role_arn,
    )
    try:
        provider = SessionProvider(
            profile=profile, role_name=role_name, external_id=external_id, session_factory=SESSION_FACTORY
        )
    except (NoCredentialsError, ProfileNotFound, ClientError, BotoCoreError) as exc:
        err.print(f"[red]error:[/] could not obtain AWS credentials: {exc}")
        err.print("Hint: run `aws login` / `aws sso login`, or pass --profile.")
        raise typer.Exit(3) from exc

    try:
        with err.status(f"Resolving targets ({spec.mode})…") if not quiet else _nullcontext():
            accounts = resolve_targets(provider, spec)
    except TargetError as exc:
        err.print(f"[red]error:[/] {exc}")
        raise typer.Exit(2) from exc

    options = ScanOptions(services=services, regions=_split(region) or None, checks=checks, max_workers=max_workers)
    if quiet:
        result = run_scan(provider, accounts, options)
    else:
        with _RichProgress(err) as prog:
            result = run_scan(provider, accounts, options, progress=prog)

    scope = {
        "organization": "Organization",
        "organizational-units": f"OU {', '.join(spec.ous)}",
        "accounts": "Selected accounts",
        "current-account": "Current account",
    }[spec.mode]
    if fmt == "table":
        render_console(out, result, scope, show=show, limit=limit or None)
    else:
        sys.stdout.write(reports.render(result, fmt))

    for p in output or []:
        kind = reports.write(result, p)
        err.print(f"[green]✓[/] wrote {kind} report to [bold]{p}[/]")

    counts = result.counts_by_status()
    if fail_on == "fail" and counts[Status.FAIL]:
        raise typer.Exit(1)
    if fail_on == "warn" and (counts[Status.FAIL] or counts[Status.WARN]):
        raise typer.Exit(1)


class _nullcontext:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@app.command()
def checks() -> None:
    """List the scanners, the AWS resources they cover and the checks they run."""
    console = Console(highlight=False)
    t = Table(title="Checks", title_justify="left", box=box.SIMPLE_HEAD, header_style="bold cyan")
    t.add_column("Check", style="bold")
    t.add_column("Title")
    t.add_column("Question asked", overflow="fold")
    for c, (title, desc) in CHECK_INFO.items():
        t.add_row(c.value, title, desc)
    console.print(t)

    s = Table(title="Scanners (--service)", title_justify="left", box=box.SIMPLE_HEAD, header_style="bold cyan")
    s.add_column("Service", style="bold")
    s.add_column("Covers")
    s.add_column("Resource types", style="grey70", overflow="fold")
    s.add_column("Checks")
    s.add_column("Scope", style="grey70")
    for sc in ALL_SCANNERS:
        s.add_row(
            sc.name,
            sc.title,
            "\n".join(sc.resource_types),
            ", ".join(c.value for c in sc.checks),
            "global" if sc.global_service else "regional",
        )
    console.print(s)


@app.command()
def policies(
    service: Annotated[str | None, typer.Argument(help=f"One of: {', '.join(CATALOGS)}")] = None,
) -> None:
    """Show the built-in TLS policy catalog: PQ support, tier and TLS versions."""
    console = Console(highlight=False)
    keys = [service] if service else list(CATALOGS)
    for key in keys:
        if key not in CATALOGS:
            console.print(f"[red]Unknown catalog {key!r}[/]; choose from {', '.join(CATALOGS)}")
            raise typer.Exit(2)
        title, cat = CATALOGS[key]
        t = Table(title=f"{key} · {title}", title_justify="left", box=box.SIMPLE_HEAD, header_style="bold cyan")
        t.add_column("Policy", no_wrap=True)
        t.add_column("TLS versions", no_wrap=True)
        t.add_column("PQ", justify="center")
        t.add_column("Tier", justify="center")
        t.add_column("Legacy", justify="center")
        t.add_column("Notes", style="grey70", overflow="fold")
        for p in sorted(cat.values(), key=lambda p: (p.tier, bool(p.allows_legacy), p.name)):
            t.add_row(
                p.name,
                fmt_protocols(p.protocols),
                "[green3]✔[/]" if p.pq else ("[grey50]?[/]" if p.pq is None else "[red3]✘[/]"),
                str(p.tier),
                "[red3]yes[/]" if p.allows_legacy else "no",
                " ".join(x for x in (p.scope, p.note) if x),
            )
        console.print(t)


@app.command("iam-policy")
def iam_policy(
    service: Annotated[list[str] | None, typer.Option("--service", "-s", help="Limit to scanners.")] = None,
    org: Annotated[bool, typer.Option("--org", help="Include Organizations listing permissions.")] = False,
    assume_role: Annotated[
        str | None, typer.Option("--assume-role", help="Also allow sts:AssumeRole on this role name in every account.")
    ] = None,
    cloudformation: Annotated[
        bool,
        typer.Option("--cloudformation", help="Emit a StackSet-ready CloudFormation template for member accounts."),
    ] = False,
) -> None:
    """Print the least-privilege IAM policy for the scanner, or a member-account role template."""
    services = _split(service) or list(SCANNERS)
    if cloudformation:
        typer.echo(member_role_template(services), nl=False)
    else:
        typer.echo(policy_document(services, include_org=org, assume_role_name=assume_role))
