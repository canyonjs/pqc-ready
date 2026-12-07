"""Quantum-vulnerable key & certificate inventory: KMS, ACM, Private CA, IAM, Roles Anywhere, EC2."""

from __future__ import annotations

from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from pqc_ready.keys import certificate_key
from pqc_ready.models import Check, Finding, Severity, Status
from pqc_ready.scanners.base import ScanContext, Scanner, paginate

PQ_PREFIXES = ("ML_DSA", "ML_KEM", "ML-DSA", "ML-KEM", "SLH")


def _is_pq(alg: str | None) -> bool:
    return bool(alg) and alg.upper().replace("-", "_").startswith(("ML_DSA", "ML_KEM", "SLH_DSA"))


# --------------------------------------------------------------------------------------
class KmsScanner(Scanner):
    name = "kms"
    title = "KMS asymmetric keys"
    short = "KMS keys"
    boto_service = "kms"
    resource_types = ("AWS::KMS::Key",)
    checks = (Check.QV_KEY,)

    def scan(self, ctx: ScanContext) -> Iterable[Finding]:
        client = ctx.client("kms")
        key_ids = [k["KeyId"] for k in paginate(client, "list_keys", "Keys")]
        if not key_ids:
            return
        aliases: dict[str, str] = {}
        for a in paginate(client, "list_aliases", "Aliases"):
            if a.get("TargetKeyId") and not a["AliasName"].startswith("alias/aws/"):
                aliases.setdefault(a["TargetKeyId"], a["AliasName"])

        def describe(kid: str) -> dict | None:
            try:
                return client.describe_key(KeyId=kid)["KeyMetadata"]
            except ClientError:
                return None

        with ThreadPoolExecutor(max_workers=8) as pool:
            metas = [m for m in pool.map(describe, key_ids) if m]
        for md in metas:
            f = self._classify(ctx, md, aliases.get(md["KeyId"]))
            if f:
                yield f

    def _classify(self, ctx: ScanContext, md: dict, alias: str | None) -> Finding | None:
        if md.get("KeyManager") == "AWS":
            return None
        spec = md.get("KeySpec") or md.get("CustomerMasterKeySpec") or ""
        if spec.startswith(("SYMMETRIC", "HMAC")):
            return None  # AES-256 / HMAC: not broken by Shor; Grover leaves >=128-bit security
        usage = md.get("KeyUsage", "")
        state = md.get("KeyState", "")
        common = dict(
            resource_type=self.resource_types[0],
            resource_id=md["Arn"],
            name=alias or md["KeyId"],
            check=Check.QV_KEY,
            setting=f"{spec} / {usage}",
            key_state=state,
            multi_region=md.get("MultiRegion"),
        )
        if _is_pq(spec):
            return self.finding(
                ctx, **common, status=Status.PASS, severity=Severity.INFO, message=f"Post-quantum key ({spec})"
            )
        inactive = state in ("Disabled", "PendingDeletion", "PendingReplicaDeletion")
        if usage in ("ENCRYPT_DECRYPT", "KEY_AGREEMENT"):
            sev = Severity.LOW if inactive else Severity.HIGH
            return self.finding(
                ctx,
                **common,
                status=Status.WARN,
                severity=sev,
                message=f"{spec} {usage.lower().replace('_', '/')} key: data protected with it is exposed to "
                "harvest-now-decrypt-later" + (f" (key {state})" if inactive else ""),
                recommendation="Migrate to an ML_KEM_768 key (ENCAPSULATE_DECAPSULATE) or symmetric KMS keys",
            )
        sev = Severity.LOW if inactive else Severity.MEDIUM
        return self.finding(
            ctx,
            **common,
            status=Status.WARN,
            severity=sev,
            message=f"{spec} signing key is quantum-vulnerable" + (f" (key {state})" if inactive else ""),
            recommendation="Create an ML_DSA_65 signing key and dual-sign during migration",
        )


# --------------------------------------------------------------------------------------
class AcmScanner(Scanner):
    name = "acm"
    title = "ACM certificates"
    short = "ACM certificates"
    boto_service = "acm"
    resource_types = ("AWS::CertificateManager::Certificate",)
    checks = (Check.QV_KEY,)

    def scan(self, ctx: ScanContext) -> Iterable[Finding]:
        client = ctx.client("acm")
        # ListCertificates returns only RSA_2048 certificates unless keyTypes is set explicitly.
        key_types = list(client.meta.service_model.shape_for("KeyAlgorithm").enum)
        for c in paginate(
            client,
            "list_certificates",
            "CertificateSummaryList",
            CertificateStatuses=["ISSUED", "INACTIVE", "PENDING_VALIDATION"],
            Includes={"keyTypes": key_types},
        ):
            alg = c.get("KeyAlgorithm", "unknown")
            common = dict(
                resource_type=self.resource_types[0],
                resource_id=c["CertificateArn"],
                name=c.get("DomainName", c["CertificateArn"].split("/")[-1]),
                check=Check.QV_KEY,
                setting=alg,
                in_use=c.get("InUse"),
                cert_type=c.get("Type"),
            )
            if _is_pq(alg):
                yield self.finding(
                    ctx,
                    **common,
                    status=Status.PASS,
                    severity=Severity.INFO,
                    message=f"Post-quantum certificate ({alg})",
                )
            elif alg == "RSA_1024":
                yield self.finding(
                    ctx,
                    **common,
                    status=Status.WARN,
                    severity=Severity.HIGH,
                    message="RSA-1024 certificate is weak even classically",
                    recommendation="Replace with RSA_2048+ or EC_prime256v1 now",
                )
            else:
                yield self.finding(
                    ctx,
                    **common,
                    status=Status.INFO,
                    severity=Severity.LOW,
                    message=f"{alg} certificate ({'in use' if c.get('InUse') else 'not in use'}); "
                    "ACM and ALB/NLB accept only RSA/ECDSA today",
                    recommendation="No ML-DSA option in ACM yet; keep lifetimes short and track ACM PQ support",
                )


# --------------------------------------------------------------------------------------
class PrivateCaScanner(Scanner):
    name = "acm-pca"
    title = "AWS Private CA certificate authorities"
    short = "Private CA"
    boto_service = "acm-pca"
    resource_types = ("AWS::ACMPCA::CertificateAuthority",)
    checks = (Check.QV_KEY,)

    def scan(self, ctx: ScanContext) -> Iterable[Finding]:
        client = ctx.client("acm-pca")
        for ca in paginate(client, "list_certificate_authorities", "CertificateAuthorities"):
            if ca.get("Status") in ("DELETED", "FAILED"):
                continue
            cfg = ca.get("CertificateAuthorityConfiguration") or {}
            ka, sa = cfg.get("KeyAlgorithm", "unknown"), cfg.get("SigningAlgorithm", "unknown")
            cn = (cfg.get("Subject") or {}).get("CommonName") or ca["Arn"].split("/")[-1]
            common = dict(
                resource_type=self.resource_types[0],
                resource_id=ca["Arn"],
                name=f"{cn} ({ca.get('Type', '')})",
                check=Check.QV_KEY,
                setting=f"{ka} / {sa}",
                ca_type=ca.get("Type"),
                ca_status=ca.get("Status"),
            )
            if _is_pq(ka):
                yield self.finding(
                    ctx, **common, status=Status.PASS, severity=Severity.INFO, message=f"Post-quantum CA ({ka})"
                )
            else:
                yield self.finding(
                    ctx,
                    **common,
                    status=Status.WARN,
                    severity=Severity.HIGH if ca.get("Type") == "ROOT" else Severity.MEDIUM,
                    message=f"{ka} CA is quantum-vulnerable; Private CA supports ML-DSA since Nov 2025",
                    recommendation="Stand up a parallel ML_DSA_65 CA hierarchy for PQ-capable clients",
                )


# --------------------------------------------------------------------------------------
class IamServerCertScanner(Scanner):
    name = "iam"
    title = "IAM server certificates"
    short = "IAM server certs"
    boto_service = "iam"
    resource_types = ("AWS::IAM::ServerCertificate",)
    checks = (Check.QV_KEY,)
    global_service = True

    def scan(self, ctx: ScanContext) -> Iterable[Finding]:
        client = ctx.client("iam")
        for meta in paginate(client, "list_server_certificates", "ServerCertificateMetadataList"):
            name = meta["ServerCertificateName"]
            try:
                body = client.get_server_certificate(ServerCertificateName=name)["ServerCertificate"]["CertificateBody"]
                info = certificate_key(body)
            except ClientError:
                info = None
            label = info.label if info else "unknown"
            common = dict(
                resource_type=self.resource_types[0],
                resource_id=meta["Arn"],
                name=name,
                check=Check.QV_KEY,
                setting=label,
                expiration=str(meta.get("Expiration", "")),
            )
            if info and info.algorithm == "RSA" and (info.size or 0) < 2048:
                yield self.finding(
                    ctx,
                    **common,
                    status=Status.WARN,
                    severity=Severity.HIGH,
                    message=f"{label} server certificate is weak even classically",
                    recommendation="Replace with an ACM certificate (RSA-2048+/ECDSA)",
                )
            else:
                yield self.finding(
                    ctx,
                    **common,
                    status=Status.INFO,
                    severity=Severity.LOW,
                    message=f"{label} IAM server certificate (used by CLB/CloudFront) is quantum-vulnerable",
                    recommendation="Move to ACM-managed certificates; track ML-DSA support",
                )


# --------------------------------------------------------------------------------------
class RolesAnywhereScanner(Scanner):
    name = "rolesanywhere"
    title = "IAM Roles Anywhere trust anchors"
    short = "Roles Anywhere"
    boto_service = "rolesanywhere"
    resource_types = ("AWS::RolesAnywhere::TrustAnchor",)
    checks = (Check.QV_KEY,)

    def scan(self, ctx: ScanContext) -> Iterable[Finding]:
        client = ctx.client("rolesanywhere")
        for ta in paginate(client, "list_trust_anchors", "trustAnchors"):
            src = ta.get("source") or {}
            data = src.get("sourceData") or {}
            alg = None
            if data.get("acmPcaArn"):
                arn = data["acmPcaArn"]
                try:
                    pca = ctx.client("acm-pca", arn.split(":")[3])
                    ca = pca.describe_certificate_authority(CertificateAuthorityArn=arn)["CertificateAuthority"]
                    alg = ca["CertificateAuthorityConfiguration"]["KeyAlgorithm"]
                except (ClientError, KeyError, IndexError):
                    alg = None
            elif data.get("x509CertificateData"):
                info = certificate_key(data["x509CertificateData"])
                alg = info.label if info else None
            common = dict(
                resource_type=self.resource_types[0],
                resource_id=ta["trustAnchorArn"],
                name=ta.get("name", ta["trustAnchorId"]),
                check=Check.QV_KEY,
                setting=f"{src.get('sourceType')}: {alg or 'unknown'}",
                enabled=ta.get("enabled"),
            )
            if alg and _is_pq(alg):
                yield self.finding(
                    ctx,
                    **common,
                    status=Status.PASS,
                    severity=Severity.INFO,
                    message=f"Post-quantum trust anchor ({alg})",
                )
            elif alg is None:
                yield self.finding(
                    ctx,
                    **common,
                    status=Status.INFO,
                    severity=Severity.LOW,
                    message="Could not determine the trust anchor key algorithm",
                )
            else:
                yield self.finding(
                    ctx,
                    **common,
                    status=Status.WARN,
                    severity=Severity.MEDIUM,
                    message=f"{alg} trust anchor; Roles Anywhere accepts ML-DSA anchors since Mar 2026",
                    recommendation="Add an ML-DSA (Private CA ML_DSA_65) trust anchor and migrate workloads",
                )


# --------------------------------------------------------------------------------------
class Ec2KeyPairScanner(Scanner):
    name = "ec2"
    title = "EC2 SSH key pairs"
    short = "EC2 key pairs"
    boto_service = "ec2"
    resource_types = ("AWS::EC2::KeyPair",)
    checks = (Check.QV_KEY,)

    def scan(self, ctx: ScanContext) -> Iterable[Finding]:
        client = ctx.client("ec2")
        for kp in client.describe_key_pairs().get("KeyPairs", []):
            ktype = kp.get("KeyType", "rsa")
            arn = f"arn:{ctx.partition}:ec2:{ctx.region}:{ctx.account_id}:key-pair/{kp.get('KeyPairId', kp['KeyName'])}"
            yield self.finding(
                ctx,
                resource_type=self.resource_types[0],
                resource_id=arn,
                name=kp["KeyName"],
                check=Check.QV_KEY,
                status=Status.INFO,
                severity=Severity.LOW,
                setting=ktype,
                message=f"{ktype} SSH key pair; EC2 offers no PQ key pair type",
                recommendation="Prefer SSM Session Manager / EC2 Instance Connect over long-lived SSH keys",
            )
