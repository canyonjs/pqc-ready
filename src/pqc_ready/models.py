"""Core data model: checks, statuses, findings and scan results."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any


class Status(enum.StrEnum):
    """Outcome of a single check against a single resource."""

    FAIL = "FAIL"  # misconfiguration the customer can fix today
    WARN = "WARN"  # quantum-vulnerable crypto asset or partial readiness; plan migration
    PASS = "PASS"  # PQ-ready / no legacy protocol exposure
    INFO = "INFO"  # inventory item, nothing actionable yet (e.g. AWS offers no PQ option)
    NOT_APPLICABLE = "N/A"  # resource exists but the check does not apply (e.g. no TLS listener)

    @property
    def rank(self) -> int:
        return _STATUS_RANK[self]


_STATUS_RANK = {
    Status.FAIL: 0,
    Status.WARN: 1,
    Status.INFO: 2,
    Status.PASS: 3,
    Status.NOT_APPLICABLE: 4,
}


class Severity(enum.StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


class Check(enum.StrEnum):
    """The checks pqc-ready runs against each supported resource."""

    PQC_KEX = "pqc-kex"
    LEGACY_TLS = "legacy-tls"
    WEAK_CRYPTO = "weak-crypto"
    QV_KEY = "qv-key"

    @property
    def title(self) -> str:
        return CHECK_INFO[self][0]

    @property
    def description(self) -> str:
        return CHECK_INFO[self][1]


CHECK_INFO: dict[Check, tuple[str, str]] = {
    Check.PQC_KEX: (
        "Post-quantum key exchange",
        "Does the endpoint negotiate a hybrid post-quantum key exchange (ML-KEM) for "
        "TLS, SSH or IKE? Without it, recorded traffic is exposed to "
        "harvest-now-decrypt-later attacks.",
    ),
    Check.LEGACY_TLS: (
        "Legacy TLS / plaintext",
        "Does the endpoint still accept SSLv3, TLS 1.0, TLS 1.1 or unencrypted HTTP? "
        "These protocols cannot carry PQ key exchange and are deprecated (RFC 8996).",
    ),
    Check.WEAK_CRYPTO: (
        "Weak classical crypto",
        "Legacy protocol versions or parameters (IKEv1, 1024/1536-bit MODP groups, SHA-1) "
        "that should be removed before or alongside a PQ migration.",
    ),
    Check.QV_KEY: (
        "Quantum-vulnerable key",
        "Inventory of RSA / ECC / EdDSA keys and certificates that a cryptographically "
        "relevant quantum computer could break, and whether an ML-DSA / ML-KEM "
        "replacement is available in that service.",
    ),
}


@dataclass
class Account:
    id: str
    name: str | None = None
    email: str | None = None
    ou: str | None = None

    @property
    def label(self) -> str:
        return f"{self.name} ({self.id})" if self.name else self.id


@dataclass
class Finding:
    account_id: str
    region: str
    service: str
    resource_type: str
    resource_id: str
    resource_name: str
    check: Check
    status: Status
    severity: Severity
    message: str
    setting: str | None = None
    tier: int | None = None
    recommendation: str | None = None
    account_name: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def is_issue(self) -> bool:
        return self.status in (Status.FAIL, Status.WARN)

    def to_dict(self) -> dict[str, Any]:
        return {
            "account_id": self.account_id,
            "account_name": self.account_name,
            "region": self.region,
            "service": self.service,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "resource_name": self.resource_name,
            "check": self.check.value,
            "status": self.status.value,
            "severity": self.severity.value,
            "tier": self.tier,
            "setting": self.setting,
            "message": self.message,
            "recommendation": self.recommendation,
            "details": self.details,
        }


@dataclass
class ScanError:
    account_id: str
    region: str
    service: str
    code: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "account_id": self.account_id,
            "region": self.region,
            "service": self.service,
            "code": self.code,
            "message": self.message,
        }


@dataclass
class ScanResult:
    caller_arn: str
    partition: str
    accounts: list[Account]
    regions: list[str]
    services: list[str]
    started_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    finished_at: datetime | None = None
    findings: list[Finding] = field(default_factory=list)
    errors: list[ScanError] = field(default_factory=list)
    scanned_accounts: list[str] = field(default_factory=list)
    checks: list[str] | None = None  # None = all checks

    def ran(self, check: Check) -> bool:
        return self.checks is None or check.value in self.checks

    def sorted_findings(self) -> list[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (
                f.status.rank,
                f.severity.rank,
                f.account_id,
                f.service,
                f.region,
                f.resource_name,
                f.check.value,
            ),
        )

    def counts_by_status(self) -> dict[Status, int]:
        counts = {s: 0 for s in Status}
        for f in self.findings:
            counts[f.status] += 1
        return counts

    def resource_count(self) -> int:
        return len({(f.account_id, f.region, f.resource_id) for f in self.findings})

    def to_dict(self) -> dict[str, Any]:
        from pqc_ready import __version__

        counts = self.counts_by_status()
        return {
            "tool": "pqc-ready",
            "version": __version__,
            "started_at": self.started_at.isoformat(),
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "caller_arn": self.caller_arn,
            "partition": self.partition,
            "accounts": [
                {"id": a.id, "name": a.name, "ou": a.ou, "scanned": a.id in self.scanned_accounts}
                for a in self.accounts
            ],
            "regions": self.regions,
            "services": self.services,
            "checks": self.checks or [c.value for c in Check],
            "summary": {
                "resources": self.resource_count(),
                "findings": len(self.findings),
                **{s.value: counts[s] for s in Status},
                "errors": len(self.errors),
            },
            "findings": [f.to_dict() for f in self.sorted_findings()],
            "errors": [e.to_dict() for e in self.errors],
        }
