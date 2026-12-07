"""CloudFront distributions (viewer + origin TLS) and signed-URL public keys."""

from __future__ import annotations

from collections.abc import Iterable

from pqc_ready.keys import public_key
from pqc_ready.models import Check, Finding, Severity, Status
from pqc_ready.policies import (
    CLOUDFRONT_ORIGIN_LEGACY,
    CLOUDFRONT_POLICIES,
    CLOUDFRONT_RECOMMENDED,
    TlsPolicy,
    fmt_protocols,
)
from pqc_ready.scanners.base import ScanContext, Scanner, dig, paginate

DIST_TYPE = "AWS::CloudFront::Distribution"
PUBKEY_TYPE = "AWS::CloudFront::PublicKey"


class CloudFrontScanner(Scanner):
    name = "cloudfront"
    title = "CloudFront distributions & signing keys"
    short = "CloudFront"
    boto_service = "cloudfront"
    resource_types = (DIST_TYPE, PUBKEY_TYPE)
    checks = (Check.PQC_KEX, Check.LEGACY_TLS, Check.QV_KEY)
    global_service = True

    def scan(self, ctx: ScanContext) -> Iterable[Finding]:
        client = ctx.client("cloudfront")
        for dist in paginate(client, "list_distributions", "DistributionList.Items"):
            yield from self._distribution(ctx, dist)
        for key in paginate(client, "list_public_keys", "PublicKeyList.Items"):
            yield from self._public_key(ctx, key)

    def _distribution(self, ctx: ScanContext, dist: dict) -> Iterable[Finding]:
        arn = dist["ARN"]
        aliases = dig(dist, "Aliases.Items", []) or []
        name = aliases[0] if aliases else dist["DomainName"]
        vc = dist.get("ViewerCertificate", {})
        default_cert = bool(vc.get("CloudFrontDefaultCertificate"))
        configured = vc.get("MinimumProtocolVersion", "TLSv1")
        effective = "TLSv1" if default_cert else configured
        pol = CLOUDFRONT_POLICIES.get(effective) or TlsPolicy(effective, None, True, "Unknown CloudFront policy")
        common = dict(resource_type=DIST_TYPE, resource_id=arn, name=name)
        enabled = dist.get("Enabled", True)

        https_origins = [
            o
            for o in dig(dist, "Origins.Items", []) or []
            if o.get("CustomOriginConfig") and o["CustomOriginConfig"].get("OriginProtocolPolicy") != "http-only"
        ]
        origin_note = (
            "CloudFront-to-origin TLS is classical only (AWS: origin PQ 'coming soon')" if https_origins else None
        )

        tier = pol.tier
        yield self.finding(
            ctx,
            **common,
            check=Check.PQC_KEX,
            status=Status.PASS,
            severity=Severity.INFO,
            tier=tier,
            setting=effective,
            message=f"Tier {tier}: hybrid ML-KEM enabled by default for TLS 1.3 viewers ({effective})",
            enabled=enabled,
            origin_note=origin_note,
        )

        if default_cert:
            yield self.finding(
                ctx,
                **common,
                check=Check.LEGACY_TLS,
                status=Status.FAIL,
                severity=Severity.MEDIUM,
                setting="TLSv1 (default certificate)",
                message="Default *.cloudfront.net certificate forces security policy TLSv1 (TLS 1.0-1.3)",
                recommendation=f"Use an alternate domain + ACM certificate with {CLOUDFRONT_RECOMMENDED}",
                enabled=enabled,
            )
        elif pol.allows_legacy:
            yield self.finding(
                ctx,
                **common,
                check=Check.LEGACY_TLS,
                status=Status.FAIL,
                severity=Severity.HIGH,
                setting=effective,
                message=f"Viewer policy allows legacy protocols ({fmt_protocols(pol.protocols)})",
                recommendation=CLOUDFRONT_RECOMMENDED,
                enabled=enabled,
            )
        else:
            yield self.finding(
                ctx,
                **common,
                check=Check.LEGACY_TLS,
                status=Status.PASS,
                severity=Severity.INFO,
                setting=effective,
                message=f"Viewer policy {effective} ({fmt_protocols(pol.protocols)})",
                enabled=enabled,
            )

        for origin in https_origins:
            protos = set(dig(origin, "CustomOriginConfig.OriginSslProtocols.Items", []) or [])
            legacy = sorted(protos & CLOUDFRONT_ORIGIN_LEGACY)
            if legacy:
                yield self.finding(
                    ctx,
                    resource_type=DIST_TYPE + " (origin)",
                    resource_id=f"{arn}/origin/{origin['Id']}",
                    name=f"{name} -> {origin['DomainName']}",
                    check=Check.LEGACY_TLS,
                    status=Status.FAIL,
                    severity=Severity.MEDIUM,
                    setting=", ".join(sorted(protos)),
                    message=f"Origin connection allows {', '.join(legacy)}",
                    recommendation="Set OriginSslProtocols to TLSv1.2 only",
                    distribution=arn,
                )

    def _public_key(self, ctx: ScanContext, key: dict) -> Iterable[Finding]:
        info = public_key(key.get("EncodedKey", ""))
        label = info.label if info else "unknown"
        arn = f"arn:{ctx.partition}:cloudfront::{ctx.account_id}:public-key/{key['Id']}"
        yield self.finding(
            ctx,
            resource_type=PUBKEY_TYPE,
            resource_id=arn,
            name=key.get("Name", key["Id"]),
            check=Check.QV_KEY,
            status=Status.INFO,
            severity=Severity.LOW,
            setting=label,
            message=f"Signed URL/cookie key is {label}; CloudFront accepts only RSA-2048/ECDSA-256 (no PQ option)",
            recommendation="Track CloudFront for ML-DSA support; keep key rotation short",
        )
