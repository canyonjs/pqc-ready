"""Aggregations shared by every report format."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field

from pqc_ready.models import Check, Finding, ScanResult, Status


@dataclass
class Rollup:
    key: str
    label: str
    resources: set = field(default_factory=set)
    pq_pass: int = 0
    pq_total: int = 0
    legacy_fail: int = 0
    weak: int = 0
    qv: int = 0
    status: Counter = field(default_factory=Counter)

    def add(self, f: Finding) -> None:
        self.resources.add((f.account_id, f.region, f.resource_id))
        self.status[f.status] += 1
        if f.check == Check.PQC_KEX and f.status != Status.NOT_APPLICABLE and f.status != Status.INFO:
            self.pq_total += 1
            self.pq_pass += f.status == Status.PASS
        elif f.check == Check.LEGACY_TLS and f.status == Status.FAIL:
            self.legacy_fail += 1
        elif f.check == Check.WEAK_CRYPTO and f.is_issue:
            self.weak += 1
        elif f.check == Check.QV_KEY and f.status in (Status.WARN, Status.INFO):
            self.qv += 1

    @property
    def pq_ratio(self) -> float | None:
        return self.pq_pass / self.pq_total if self.pq_total else None


def by_service(result: ScanResult) -> list[Rollup]:
    from pqc_ready.scanners import SCANNERS

    rows: dict[str, Rollup] = {}
    for f in result.findings:
        if f.service not in rows:
            sc = SCANNERS.get(f.service)
            title = (sc.short or sc.title) if sc else f.service
            rows[f.service] = Rollup(f.service, title)
        rows[f.service].add(f)
    order = list(SCANNERS)
    return sorted(rows.values(), key=lambda r: order.index(r.key) if r.key in order else 99)


def by_account(result: ScanResult) -> list[Rollup]:
    names = {a.id: a.name or "" for a in result.accounts}
    rows: dict[str, Rollup] = defaultdict(lambda: Rollup("", ""))
    for a in result.accounts:
        if a.id in result.scanned_accounts:
            rows[a.id] = Rollup(a.id, names.get(a.id, ""))
    for f in result.findings:
        rows[f.account_id].key = f.account_id
        rows[f.account_id].label = names.get(f.account_id, "")
        rows[f.account_id].add(f)
    return sorted(rows.values(), key=lambda r: (-(r.status[Status.FAIL]), r.key))


def overall(result: ScanResult) -> Rollup:
    r = Rollup("all", "All")
    for f in result.findings:
        r.add(f)
    return r


def error_groups(result: ScanResult) -> list[tuple[str, str, int, str]]:
    """(service, code, count, example message)."""
    groups: dict[tuple[str, str], list] = defaultdict(list)
    for e in result.errors:
        groups[(e.service, e.code)].append(e)
    return sorted(
        (
            (svc, code, len(errs), f"{errs[0].account_id}/{errs[0].region}: {errs[0].message}")
            for (svc, code), errs in groups.items()
        ),
        key=lambda x: -x[2],
    )
