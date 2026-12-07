"""Scan orchestration: accounts x regions x scanners on a thread pool."""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Protocol

from pqc_ready.aws import AccountSession, SessionProvider, error_code, is_skippable
from pqc_ready.models import Account, Check, Finding, ScanError, ScanResult
from pqc_ready.scanners import SCANNERS, ScanContext, Scanner


class Progress(Protocol):
    def stage(self, description: str, total: int) -> None: ...
    def advance(self, n: int = 1) -> None: ...


class _NullProgress:
    def stage(self, description: str, total: int) -> None:
        pass

    def advance(self, n: int = 1) -> None:
        pass


@dataclass
class ScanOptions:
    services: list[str] = field(default_factory=lambda: list(SCANNERS))
    regions: list[str] | None = None  # None = every region enabled in each account
    checks: set[Check] | None = None  # None = all checks
    max_workers: int = 16


def discover_regions(session: AccountSession) -> list[str]:
    ec2 = session.client("ec2", session.global_region)
    resp = ec2.describe_regions(Filters=[{"Name": "opt-in-status", "Values": ["opt-in-not-required", "opted-in"]}])
    return sorted(r["RegionName"] for r in resp["Regions"])


def _message(exc: BaseException) -> str:
    msg = str(exc)
    return msg if len(msg) <= 300 else msg[:297] + "..."


@dataclass
class _Task:
    account: Account
    session: AccountSession
    region: str
    scanner: type[Scanner]


def run_scan(
    provider: SessionProvider,
    accounts: list[Account],
    options: ScanOptions,
    progress: Progress | None = None,
    region_discovery: Callable[[AccountSession], list[str]] = discover_regions,
) -> ScanResult:
    progress = progress or _NullProgress()
    result = ScanResult(
        caller_arn=provider.caller.arn,
        partition=provider.partition,
        accounts=accounts,
        regions=[],
        services=list(options.services),
        checks=sorted(c.value for c in options.checks) if options.checks else None,
    )
    scanners = [SCANNERS[s] for s in options.services]
    all_regions: set[str] = set()

    with ThreadPoolExecutor(max_workers=max(1, options.max_workers)) as pool:
        # Phase 1: credentials + region discovery per account
        progress.stage(f"Connecting to {len(accounts)} account(s)", len(accounts))

        def prepare(acct: Account) -> tuple[Account, AccountSession, list[str]]:
            sess = provider.account_session(acct.id)
            regions = list(options.regions) if options.regions else region_discovery(sess)
            return acct, sess, regions

        prepared: list[tuple[Account, AccountSession, list[str]]] = []
        futures = {pool.submit(prepare, a): a for a in accounts}
        for fut in as_completed(futures):
            acct = futures[fut]
            try:
                prepared.append(fut.result())
            except Exception as exc:  # noqa: BLE001 - reported per account
                result.errors.append(
                    ScanError(acct.id, "-", "sts", error_code(exc), f"Cannot access account: {_message(exc)}")
                )
            progress.advance()

        # Phase 2: build tasks
        tasks: list[_Task] = []
        for acct, sess, regions in sorted(prepared, key=lambda p: p[0].id):
            result.scanned_accounts.append(acct.id)
            all_regions.update(regions)
            for sc in scanners:
                if sc.global_service:
                    tasks.append(_Task(acct, sess, sess.global_region, sc))
                    continue
                available = sess.available_regions(sc.boto_service)
                for region in regions:
                    if not available or region in available:
                        tasks.append(_Task(acct, sess, region, sc))
        result.regions = sorted(all_regions)

        # Phase 3: scan
        progress.stage(f"Scanning {len(tasks)} service/region combinations", len(tasks))

        def run(task: _Task) -> tuple[list[Finding], ScanError | None]:
            ctx = ScanContext(task.account, task.region, task.session)
            found: list[Finding] = []
            try:
                for f in task.scanner().scan(ctx):
                    found.append(f)
            except Exception as exc:  # noqa: BLE001
                if is_skippable(exc):
                    return found, None
                return found, ScanError(task.account.id, task.region, task.scanner.name, error_code(exc), _message(exc))
            finally:
                progress.advance()
            if task.scanner.global_service:
                for f in found:
                    f.region = "global"
            return found, None

        for fut in as_completed([pool.submit(run, t) for t in tasks]):
            found, err = fut.result()
            result.findings.extend(f for f in found if options.checks is None or f.check in options.checks)
            if err:
                result.errors.append(err)

    result.finished_at = datetime.now(UTC)
    return result
