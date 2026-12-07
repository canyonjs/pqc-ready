"""RDS, Aurora, DocumentDB and Neptune: PQ TLS by engine version / parameters, plaintext & legacy TLS.

PQ TLS (hybrid ML-KEM on TLS 1.3) per AWS PQ readiness page, Dec 2026:
  RDS & Aurora PostgreSQL >= 18 with `ssl_groups` including an ML-KEM group (opt-in)
  RDS MySQL >= 8.4.11 (and 9.7+), Aurora MySQL >= 8.4.8, MariaDB >= 12.3.3 (automatic)
  DocumentDB >= 8.0.3 (automatic)
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from botocore.exceptions import ClientError

from pqc_ready.models import Check, Finding, Severity, Status
from pqc_ready.scanners.base import ScanContext, Scanner, paginate

PARAMS = {
    "rds.force_ssl",
    "ssl_min_protocol_version",
    "ssl_groups",  # PostgreSQL (+ force_ssl on SQL Server)
    "require_secure_transport",
    "tls_version",  # MySQL / MariaDB
    "rds.tls10",
    "rds.tls11",  # SQL Server
    "tls",  # DocumentDB
}
PG_SSL_GROUPS = "X25519MLKEM768:X25519:prime256v1"

TYPES = {
    "docdb": "AWS::DocDB::DBCluster",
    "neptune": "AWS::Neptune::DBCluster",
}


def parse_version(v: str) -> tuple[int, ...]:
    m = re.match(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?", v or "")
    return tuple(int(x) for x in m.groups() if x is not None) if m else ()


def pq_status(engine: str, version: str, params: dict[str, str]) -> tuple[Status, Severity, int, str, str | None]:
    """(status, severity, tier, message, recommendation) for the PQC_KEX check."""
    v = parse_version(version)
    fam = engine.replace("aurora-", "")
    if fam == "postgresql" or engine == "postgres":
        if v and v[0] >= 18:
            groups = params.get("ssl_groups", "")
            if "mlkem" in groups.lower():
                return Status.PASS, Severity.INFO, 2, f"Tier 2: PostgreSQL {version} with ssl_groups={groups}", None
            return (
                Status.FAIL,
                Severity.HIGH,
                3,
                f"Tier 3: PostgreSQL {version} supports ML-KEM but ssl_groups={groups or 'default (prime256v1:X25519)'}",
                f"Set parameter ssl_groups={PG_SSL_GROUPS}",
            )
        return (
            Status.FAIL,
            Severity.MEDIUM,
            3,
            f"Tier 3: PostgreSQL {version} has no PQ TLS (needs 18+)",
            f"Upgrade to PostgreSQL 18+ and set ssl_groups={PG_SSL_GROUPS}",
        )
    if engine == "mysql":
        if (v >= (8, 4, 11) and v < (9,)) or v >= (9, 7):
            return Status.PASS, Severity.INFO, 2, f"Tier 2: MySQL {version} negotiates ML-KEM automatically", None
        return Status.FAIL, Severity.MEDIUM, 3, f"Tier 3: MySQL {version} has no PQ TLS", "Upgrade to RDS MySQL 8.4.11+"
    if engine == "aurora-mysql":
        if len(v) >= 3 and "aurora" not in version and v >= (8, 4, 8):
            return Status.PASS, Severity.INFO, 2, f"Tier 2: Aurora MySQL {version} negotiates ML-KEM", None
        if v[:2] >= (8, 4):
            return (
                Status.WARN,
                Severity.LOW,
                3,
                f"Aurora MySQL {version}: PQ TLS needs 8.4.8+; patch level not determinable from version string",
                "Confirm Aurora MySQL 8.4.8+",
            )
        return (
            Status.FAIL,
            Severity.MEDIUM,
            3,
            f"Tier 3: Aurora MySQL {version} has no PQ TLS",
            "Upgrade to Aurora MySQL 8.4.8+",
        )
    if engine == "mariadb":
        if v >= (12, 3, 3):
            return Status.PASS, Severity.INFO, 2, f"Tier 2: MariaDB {version} negotiates ML-KEM", None
        return Status.FAIL, Severity.MEDIUM, 3, f"Tier 3: MariaDB {version} has no PQ TLS", "Upgrade to MariaDB 12.3.3+"
    if engine == "docdb":
        if v >= (8, 0, 3):
            return Status.PASS, Severity.INFO, 2, f"Tier 2: DocumentDB {version} negotiates ML-KEM", None
        if v[:2] == (8, 0):
            return (
                Status.WARN,
                Severity.LOW,
                3,
                f"DocumentDB {version}: PQ TLS needs engine patch 8.0.3+",
                "Apply the latest DocumentDB 8.0 engine patch",
            )
        return (
            Status.FAIL,
            Severity.MEDIUM,
            3,
            f"Tier 3: DocumentDB {version} has no PQ TLS",
            "Upgrade to DocumentDB 8.0.3+",
        )
    return (
        Status.WARN,
        Severity.MEDIUM,
        3,
        f"Tier 3: no PQ TLS option documented for {engine} {version}",
        "Track AWS PQ readiness for this engine",
    )


def legacy_status(engine: str, version: str, params: dict[str, str]) -> tuple[Status, Severity, str, str | None] | None:
    problems: list[str] = []
    rec: list[str] = []
    fam = engine.replace("aurora-", "")
    if fam in ("postgresql", "postgres"):
        if params.get("rds.force_ssl") == "0":
            problems.append("rds.force_ssl=0 (plaintext accepted)")
            rec.append("rds.force_ssl=1")
        if params.get("ssl_min_protocol_version") in ("TLSv1", "TLSv1.1"):
            problems.append(f"ssl_min_protocol_version={params['ssl_min_protocol_version']}")
            rec.append("ssl_min_protocol_version=TLSv1.2")
    elif fam in ("mysql", "mariadb"):
        if params.get("require_secure_transport", "").upper() in ("0", "OFF"):
            problems.append("require_secure_transport=OFF (plaintext accepted)")
            rec.append("require_secure_transport=ON")
        tv = params.get("tls_version", "")
        if re.search(r"TLSv1(\.1)?(,|$)", tv):
            problems.append(f"tls_version={tv}")
            rec.append("tls_version=TLSv1.2,TLSv1.3")
    elif engine.startswith("sqlserver"):
        if params.get("rds.force_ssl") == "0":
            problems.append("rds.force_ssl=0 (plaintext accepted)")
            rec.append("rds.force_ssl=1")
        for p in ("rds.tls10", "rds.tls11"):
            if params.get(p) == "enabled":
                problems.append(f"{p}=enabled")
                rec.append(f"{p}=disabled")
    elif engine == "docdb":
        if params.get("tls") == "disabled":
            problems.append("tls=disabled (plaintext accepted)")
            rec.append("tls=enabled")
    else:
        return None
    if problems:
        sev = Severity.HIGH if any("plaintext" in p for p in problems) else Severity.MEDIUM
        return Status.FAIL, sev, "; ".join(problems), ", ".join(rec)
    return Status.PASS, Severity.INFO, "TLS required, no TLS 1.0/1.1 parameters set", None


class RdsScanner(Scanner):
    name = "rds"
    title = "RDS, Aurora, DocumentDB & Neptune databases"
    short = "RDS / Aurora / DocDB"
    boto_service = "rds"
    resource_types = ("AWS::RDS::DBInstance", "AWS::RDS::DBCluster", TYPES["docdb"], TYPES["neptune"])
    checks = (Check.PQC_KEX, Check.LEGACY_TLS)

    def scan(self, ctx: ScanContext) -> Iterable[Finding]:
        client = ctx.client("rds")
        self._cache: dict[tuple[str, str], dict[str, str]] = {}
        for c in paginate(client, "describe_db_clusters", "DBClusters"):
            params = self._params(client, "cluster", c.get("DBClusterParameterGroup"))
            rtype = TYPES.get(c["Engine"], "AWS::RDS::DBCluster")
            yield from self._evaluate(
                ctx, rtype, c["DBClusterArn"], c["DBClusterIdentifier"], c["Engine"], c.get("EngineVersion", ""), params
            )
        for i in paginate(client, "describe_db_instances", "DBInstances"):
            if i.get("DBClusterIdentifier"):
                continue  # evaluated at cluster level
            groups = [g["DBParameterGroupName"] for g in i.get("DBParameterGroups", [])]
            params = self._params(client, "instance", groups[0] if groups else None)
            yield from self._evaluate(
                ctx,
                "AWS::RDS::DBInstance",
                i["DBInstanceArn"],
                i["DBInstanceIdentifier"],
                i["Engine"],
                i.get("EngineVersion", ""),
                params,
                public=i.get("PubliclyAccessible"),
            )

    def _params(self, client, kind: str, group: str | None) -> dict[str, str]:
        if not group:
            return {}
        key = (kind, group)
        if key not in self._cache:
            out: dict[str, str] = {}
            try:
                if kind == "cluster":
                    items = paginate(
                        client, "describe_db_cluster_parameters", "Parameters", DBClusterParameterGroupName=group
                    )
                else:
                    items = paginate(client, "describe_db_parameters", "Parameters", DBParameterGroupName=group)
                for p in items:
                    if p["ParameterName"] in PARAMS and p.get("ParameterValue") is not None:
                        out[p["ParameterName"]] = p["ParameterValue"]
            except ClientError:
                pass
            self._cache[key] = out
        return self._cache[key]

    def _evaluate(self, ctx, rtype, arn, ident, engine, version, params, public=None) -> Iterable[Finding]:
        common = dict(resource_type=rtype, resource_id=arn, name=ident)
        status, sev, tier, msg, rec = pq_status(engine, version, params)
        yield self.finding(
            ctx,
            **common,
            check=Check.PQC_KEX,
            status=status,
            severity=sev,
            tier=tier,
            setting=f"{engine} {version}",
            message=msg,
            recommendation=rec,
            engine=engine,
            publicly_accessible=public,
        )
        legacy = legacy_status(engine, version, params)
        if legacy:
            lstatus, lsev, lmsg, lrec = legacy
            yield self.finding(
                ctx,
                **common,
                check=Check.LEGACY_TLS,
                status=lstatus,
                severity=lsev,
                setting=f"{engine} {version}",
                message=lmsg,
                recommendation=f"Set {lrec}" if lrec else None,
                engine=engine,
            )
