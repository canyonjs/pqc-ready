"""Scanner base class and helpers shared by every service scanner."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any, ClassVar

from pqc_ready.aws import AccountSession
from pqc_ready.models import Account, Check, Finding, Severity, Status
from pqc_ready.policies import TlsPolicy, fmt_protocols


@dataclass
class ScanContext:
    account: Account
    region: str
    aws: AccountSession

    @property
    def account_id(self) -> str:
        return self.account.id

    @property
    def partition(self) -> str:
        return self.aws.partition

    def client(self, service: str, region: str | None = None) -> Any:
        return self.aws.client(service, region or self.region)


def dig(obj: Any, path: str, default: Any = None) -> Any:
    """dig(page, 'DistributionList.Items') -> nested value or default."""
    for part in path.split("."):
        if not isinstance(obj, dict) or part not in obj:
            return default
        obj = obj[part]
    return obj


def paginate(client: Any, method: str, result_key: str, **kwargs: Any) -> Iterator[dict]:
    """Iterate items across all pages of a boto3 paginator."""
    for page in client.get_paginator(method).paginate(**kwargs):
        yield from dig(page, result_key, []) or []


def token_paginate(
    call: Any, result_key: str, token_in: str = "pageToken", token_out: str = "nextPageToken", **kwargs: Any
) -> Iterator[dict]:
    """For APIs without a botocore paginator (e.g. Lightsail)."""
    while True:
        page = call(**kwargs)
        yield from page.get(result_key, []) or []
        token = page.get(token_out)
        if not token:
            return
        kwargs[token_in] = token


class Scanner:
    """Subclasses implement `scan()` and yield Findings for one account + region."""

    name: ClassVar[str]
    title: ClassVar[str]
    short: ClassVar[str] = ""
    boto_service: ClassVar[str]
    resource_types: ClassVar[tuple[str, ...]]
    checks: ClassVar[tuple[Check, ...]]
    global_service: ClassVar[bool] = False  # scanned once per account in the partition's global region
    regions_hint: ClassVar[str] = ""

    def scan(self, ctx: ScanContext) -> Iterable[Finding]:  # pragma: no cover - interface
        raise NotImplementedError

    # -- helpers -------------------------------------------------------------------------
    def finding(
        self,
        ctx: ScanContext,
        *,
        resource_type: str,
        resource_id: str,
        name: str,
        check: Check,
        status: Status,
        severity: Severity,
        message: str,
        setting: str | None = None,
        tier: int | None = None,
        recommendation: str | None = None,
        region: str | None = None,
        **details: Any,
    ) -> Finding:
        if status in (Status.PASS, Status.NOT_APPLICABLE):
            severity = Severity.INFO
            recommendation = None
        return Finding(
            account_id=ctx.account_id,
            account_name=ctx.account.name,
            region=region or ctx.region,
            service=self.name,
            resource_type=resource_type,
            resource_id=resource_id,
            resource_name=name,
            check=check,
            status=status,
            severity=severity,
            message=message,
            setting=setting,
            tier=tier,
            recommendation=recommendation,
            details={k: v for k, v in details.items() if v is not None},
        )

    def not_applicable(self, ctx: ScanContext, checks: Iterable[Check], **kw: Any) -> list[Finding]:
        return [self.finding(ctx, check=c, status=Status.NOT_APPLICABLE, severity=Severity.INFO, **kw) for c in checks]

    def tls_findings(
        self,
        ctx: ScanContext,
        policy: TlsPolicy,
        *,
        resource_type: str,
        resource_id: str,
        name: str,
        pq_recommendation: str | None,
        legacy_recommendation: str | None = None,
        no_pq_option: str | None = None,
        pq_severity: Severity = Severity.HIGH,
        label: str = "",
        **details: Any,
    ) -> list[Finding]:
        """Standard PQC_KEX + LEGACY_TLS pair for an endpoint governed by one TLS policy.

        `no_pq_option` = explanation when AWS offers no PQ policy for this resource type; the
        PQ finding is then WARN (track/migrate) instead of FAIL (fix now).
        """
        common = dict(resource_type=resource_type, resource_id=resource_id, name=name, setting=policy.name)
        protocols = fmt_protocols(policy.protocols)
        prefix = f"{label}: " if label else ""
        out: list[Finding] = []

        if policy.pq:
            tier = policy.tier
            desc = "PQ-ready, TLS 1.3 only" if tier == 1 else "PQ-ready, backward compatible"
            note = f" - {policy.note}" if policy.note else ""
            out.append(
                self.finding(
                    ctx,
                    **common,
                    check=Check.PQC_KEX,
                    status=Status.PASS,
                    severity=Severity.INFO,
                    tier=tier,
                    message=f"{prefix}Tier {tier} ({desc}): {policy.name}{note}",
                    **details,
                )
            )
        elif no_pq_option:
            out.append(
                self.finding(
                    ctx,
                    **common,
                    check=Check.PQC_KEX,
                    status=Status.WARN,
                    severity=Severity.MEDIUM,
                    tier=3,
                    message=f"{prefix}Tier 3 (not PQ-ready): {policy.name}. {no_pq_option}",
                    recommendation=pq_recommendation,
                    **details,
                )
            )
        else:
            out.append(
                self.finding(
                    ctx,
                    **common,
                    check=Check.PQC_KEX,
                    status=Status.FAIL,
                    severity=pq_severity,
                    tier=3,
                    message=f"{prefix}Tier 3 (not PQ-ready): {policy.name}",
                    recommendation=pq_recommendation,
                    **details,
                )
            )

        if policy.allows_legacy is None:
            out.append(
                self.finding(
                    ctx,
                    **common,
                    check=Check.LEGACY_TLS,
                    status=Status.WARN,
                    severity=Severity.LOW,
                    message=f"{prefix}Unknown policy {policy.name}; could not determine TLS versions",
                    recommendation=legacy_recommendation or pq_recommendation,
                    **details,
                )
            )
        elif policy.allows_legacy:
            out.append(
                self.finding(
                    ctx,
                    **common,
                    check=Check.LEGACY_TLS,
                    status=Status.FAIL,
                    severity=Severity.HIGH,
                    message=f"{prefix}Allows legacy protocols ({protocols}): {policy.name}",
                    recommendation=legacy_recommendation or pq_recommendation,
                    protocols=protocols,
                    **details,
                )
            )
        else:
            out.append(
                self.finding(
                    ctx,
                    **common,
                    check=Check.LEGACY_TLS,
                    status=Status.PASS,
                    severity=Severity.INFO,
                    message=f"{prefix}No TLS 1.0/1.1 ({protocols}): {policy.name}",
                    protocols=protocols,
                    **details,
                )
            )
        return out
