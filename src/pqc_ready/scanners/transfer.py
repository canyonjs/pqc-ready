"""AWS Transfer Family: SFTP server & connector SSH key exchange, FTP plaintext, host keys."""

from __future__ import annotations

from collections.abc import Iterable

from botocore.exceptions import ClientError

from pqc_ready.models import Check, Finding, Severity, Status
from pqc_ready.policies import (
    TRANSFER_CONNECTOR_RECOMMENDED,
    TRANSFER_EXPERIMENTAL_PQ,
    TRANSFER_PQ_SERVER_POLICIES,
    TRANSFER_RECOMMENDED,
    TRANSFER_RECOMMENDED_FIPS,
    ssh_kex_is_experimental_pq,
    ssh_kex_is_pq,
)
from pqc_ready.scanners.base import ScanContext, Scanner, paginate, token_paginate

SERVER_TYPE = "AWS::Transfer::Server"
CONNECTOR_TYPE = "AWS::Transfer::Connector"
HOSTKEY_TYPE = "AWS::Transfer::Server (host key)"

DEFAULT_SERVER_POLICY = "TransferSecurityPolicy-2018-11"  # CloudFormation default; API default is newer
DEFAULT_CONNECTOR_POLICY = "TransferSFTPConnectorSecurityPolicy-2024-03"
WEAK_SSH = ("sha1", "umac-64", "3des", "-cbc")


class TransferScanner(Scanner):
    name = "transfer"
    title = "Transfer Family SFTP/FTPS servers & SFTP connectors"
    short = "Transfer Family"
    boto_service = "transfer"
    resource_types = (SERVER_TYPE, CONNECTOR_TYPE)
    checks = (Check.PQC_KEX, Check.LEGACY_TLS, Check.WEAK_CRYPTO, Check.QV_KEY)

    def scan(self, ctx: ScanContext) -> Iterable[Finding]:
        client = ctx.client("transfer")
        self._policies: dict[str, dict] = {}
        for s in paginate(client, "list_servers", "Servers"):
            server = client.describe_server(ServerId=s["ServerId"])["Server"]
            yield from self._server(ctx, client, server)
        for c in paginate(client, "list_connectors", "Connectors"):
            conn = client.describe_connector(ConnectorId=c["ConnectorId"])["Connector"]
            if conn.get("SftpConfig") is not None or "sftp://" in conn.get("Url", ""):
                yield from self._connector(ctx, client, conn)

    def _policy(self, client, name: str) -> dict:
        if name not in self._policies:
            try:
                self._policies[name] = client.describe_security_policy(SecurityPolicyName=name)["SecurityPolicy"]
            except ClientError:
                self._policies[name] = {"SecurityPolicyName": name}
        return self._policies[name]

    def _server(self, ctx: ScanContext, client, server: dict) -> Iterable[Finding]:
        sid = server["ServerId"]
        arn = server.get("Arn") or f"arn:{ctx.partition}:transfer:{ctx.region}:{ctx.account_id}:server/{sid}"
        protocols = server.get("Protocols") or ["SFTP"]
        pol_name = server.get("SecurityPolicyName") or DEFAULT_SERVER_POLICY
        pol = self._policy(client, pol_name)
        kexs = pol.get("SshKexs") or []
        common = dict(resource_type=SERVER_TYPE, resource_id=arn, name=sid, setting=pol_name)
        rec = TRANSFER_RECOMMENDED_FIPS if pol.get("Fips") or "FIPS" in pol_name else TRANSFER_RECOMMENDED
        proto_str = "/".join(protocols)

        if "SFTP" in protocols:
            pq = ssh_kex_is_pq(kexs) if kexs else pol_name in TRANSFER_PQ_SERVER_POLICIES
            experimental = ssh_kex_is_experimental_pq(kexs) or pol_name in TRANSFER_EXPERIMENTAL_PQ
            if pq:
                pq_only = all("mlkem" in k.lower() for k in kexs) if kexs else False
                tier = 1 if pq_only else 2
                ml = [k for k in kexs if "mlkem" in k.lower()]
                yield self.finding(
                    ctx,
                    **common,
                    check=Check.PQC_KEX,
                    status=Status.PASS,
                    severity=Severity.INFO,
                    tier=tier,
                    message=f"Tier {tier}: SFTP offers ML-KEM hybrid key exchange"
                    + (f" ({', '.join(ml)})" if ml else ""),
                    protocols=proto_str,
                )
            elif experimental:
                yield self.finding(
                    ctx,
                    **common,
                    check=Check.PQC_KEX,
                    status=Status.WARN,
                    severity=Severity.MEDIUM,
                    tier=2,
                    message="Deprecated pre-standard Kyber policy; replace with an ML-KEM policy",
                    recommendation=rec,
                    protocols=proto_str,
                )
            else:
                yield self.finding(
                    ctx,
                    **common,
                    check=Check.PQC_KEX,
                    status=Status.FAIL,
                    severity=Severity.HIGH,
                    tier=3,
                    message="Tier 3: SFTP key exchange is classical only (no ML-KEM)",
                    recommendation=rec,
                    protocols=proto_str,
                )
            weak = [
                x
                for x in kexs + (pol.get("SshMacs") or []) + (pol.get("SshCiphers") or [])
                if any(w in x.lower() for w in WEAK_SSH)
            ]
            if weak:
                yield self.finding(
                    ctx,
                    **common,
                    check=Check.WEAK_CRYPTO,
                    status=Status.WARN,
                    severity=Severity.MEDIUM,
                    message=f"SSH policy still offers SHA-1/CBC/UMAC-64 algorithms: {', '.join(weak[:4])}"
                    + (" ..." if len(weak) > 4 else ""),
                    recommendation=rec,
                    protocols=proto_str,
                )
            elif kexs:
                yield self.finding(
                    ctx,
                    **common,
                    check=Check.WEAK_CRYPTO,
                    status=Status.PASS,
                    severity=Severity.INFO,
                    message="No SHA-1/CBC SSH algorithms offered",
                    protocols=proto_str,
                )
        elif "FTPS" in protocols:
            yield self.finding(
                ctx,
                **common,
                check=Check.PQC_KEX,
                status=Status.WARN,
                severity=Severity.MEDIUM,
                tier=3,
                message="FTPS-only server: Transfer Family TLS ciphers are classical ECDHE; no PQ option for FTPS",
                recommendation="Prefer SFTP with " + rec + " for PQ protection",
                protocols=proto_str,
            )

        if "FTP" in protocols:
            yield self.finding(
                ctx,
                **common,
                check=Check.LEGACY_TLS,
                status=Status.FAIL,
                severity=Severity.HIGH,
                message="Plaintext FTP is enabled",
                recommendation="Remove FTP; use SFTP or FTPS",
                protocols=proto_str,
            )
        else:
            yield self.finding(
                ctx,
                **common,
                check=Check.LEGACY_TLS,
                status=Status.PASS,
                severity=Severity.INFO,
                message=f"No plaintext FTP ({proto_str}); FTPS policies are TLS 1.2+",
                protocols=proto_str,
            )

        try:
            host_keys = list(
                token_paginate(
                    client.list_host_keys, "HostKeys", token_in="NextToken", token_out="NextToken", ServerId=sid
                )
            )
        except ClientError:
            host_keys = []
        if host_keys:
            for hk in host_keys:
                ktype = hk.get("Type", "unknown")
                yield self.finding(
                    ctx,
                    resource_type=HOSTKEY_TYPE,
                    resource_id=hk.get("Arn") or f"{arn}/host-key/{hk['HostKeyId']}",
                    name=f"{sid}/{hk['HostKeyId']}",
                    check=Check.QV_KEY,
                    status=Status.INFO,
                    severity=Severity.LOW,
                    setting=ktype,
                    message=f"SSH host key {ktype} is quantum-vulnerable (no PQ host key type yet)",
                    recommendation="Track SSH ML-DSA host key support",
                    server=sid,
                )

    def _connector(self, ctx: ScanContext, client, conn: dict) -> Iterable[Finding]:
        cid = conn["ConnectorId"]
        arn = conn.get("Arn") or f"arn:{ctx.partition}:transfer:{ctx.region}:{ctx.account_id}:connector/{cid}"
        pol_name = conn.get("SecurityPolicyName") or DEFAULT_CONNECTOR_POLICY
        pol = self._policy(client, pol_name)
        kexs = pol.get("SshKexs") or []
        common = dict(
            resource_type=CONNECTOR_TYPE, resource_id=arn, name=f"{cid} -> {conn.get('Url', '')}", setting=pol_name
        )
        if kexs and ssh_kex_is_pq(kexs):
            yield self.finding(
                ctx,
                **common,
                check=Check.PQC_KEX,
                status=Status.PASS,
                severity=Severity.INFO,
                tier=2,
                message="Tier 2: connector offers ML-KEM hybrid key exchange",
            )
        else:
            yield self.finding(
                ctx,
                **common,
                check=Check.PQC_KEX,
                status=Status.WARN,
                severity=Severity.MEDIUM,
                tier=3,
                message="Tier 3: outbound SFTP connector key exchange is classical; AWS offers no PQ connector policy yet",
                recommendation=f"Use {TRANSFER_CONNECTOR_RECOMMENDED}; track ML-KEM connector policies",
            )
        weak = [x for x in kexs + (pol.get("SshMacs") or []) if any(w in x.lower() for w in WEAK_SSH)]
        if weak:
            yield self.finding(
                ctx,
                **common,
                check=Check.WEAK_CRYPTO,
                status=Status.WARN,
                severity=Severity.MEDIUM,
                message=f"Connector policy offers SHA-1 algorithms: {', '.join(weak[:4])}",
                recommendation=TRANSFER_CONNECTOR_RECOMMENDED,
            )
