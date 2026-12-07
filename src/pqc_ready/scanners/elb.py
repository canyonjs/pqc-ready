"""Elastic Load Balancing: ALB/NLB listeners (port of the upstream AWS Config rule) and Classic LBs."""

from __future__ import annotations

from collections.abc import Iterable

from botocore.exceptions import ClientError

from pqc_ready.models import Check, Finding, Severity, Status
from pqc_ready.policies import (
    CLB_POLICIES,
    ELBV2_RECOMMENDED,
    LEGACY_PROTOCOLS,
    TlsPolicy,
    elbv2_policy,
    elbv2_recommendation,
    fmt_protocols,
    normalise_protocol,
)
from pqc_ready.scanners.base import ScanContext, Scanner, paginate

ELBV2_TYPE = "AWS::ElasticLoadBalancingV2::LoadBalancer"
CLB_TYPE = "AWS::ElasticLoadBalancing::LoadBalancer"
SECURE_V2 = {"HTTPS", "TLS"}


class Elbv2Scanner(Scanner):
    name = "elbv2"
    title = "Application & Network Load Balancers"
    short = "ALB / NLB"
    boto_service = "elbv2"
    resource_types = (ELBV2_TYPE,)
    checks = (Check.PQC_KEX, Check.LEGACY_TLS)

    def scan(self, ctx: ScanContext) -> Iterable[Finding]:
        client = ctx.client("elbv2")
        live: dict[str, list[str]] | None = None

        for lb in paginate(client, "describe_load_balancers", "LoadBalancers"):
            if lb.get("Type") == "gateway":
                continue  # GWLB is a transparent bump-in-the-wire, no TLS termination
            arn, name = lb["LoadBalancerArn"], lb["LoadBalancerName"]
            kind = {"application": "ALB", "network": "NLB"}.get(lb.get("Type", ""), lb.get("Type", ""))
            listeners = [
                l
                for l in paginate(client, "describe_listeners", "Listeners", LoadBalancerArn=arn)
                if l.get("Protocol") in SECURE_V2
            ]
            common = dict(resource_type=ELBV2_TYPE, resource_id=arn, name=name)
            if not listeners:
                yield from self.not_applicable(
                    ctx,
                    (Check.PQC_KEX, Check.LEGACY_TLS),
                    **common,
                    message=f"{kind} has no HTTPS/TLS listeners",
                    lb_type=kind,
                )
                continue

            if live is None:
                live = self._ssl_policies(client)
            evaluated = []
            for l in listeners:
                name_ = l.get("SslPolicy") or "ELBSecurityPolicy-2016-08"
                pol = elbv2_policy(name_, live.get(name_))
                evaluated.append((l, pol))
            yield from self._evaluate(ctx, common, kind, evaluated)

    @staticmethod
    def _ssl_policies(client) -> dict[str, list[str]]:
        try:
            return {
                p["Name"]: p.get("SslProtocols", []) for p in paginate(client, "describe_ssl_policies", "SslPolicies")
            }
        except ClientError:
            return {}

    def _evaluate(self, ctx, common, kind, evaluated: list[tuple[dict, TlsPolicy]]) -> Iterable[Finding]:
        details = [
            {
                "port": l["Port"],
                "protocol": l["Protocol"],
                "policy": p.name,
                "tier": p.tier,
                "tls_versions": fmt_protocols(p.protocols),
            }
            for l, p in evaluated
        ]
        policies = sorted({p.name for _, p in evaluated})
        setting = ", ".join(policies)
        n = len(evaluated)

        # --- PQC key exchange -------------------------------------------------------------
        not_pq = [(l, p) for l, p in evaluated if not p.pq]
        tiers = [p.tier for _, p in evaluated]
        if not_pq:
            worst = not_pq[0][1].name
            ports = ", ".join(f"{l['Port']}/{l['Protocol']}" for l, _ in not_pq)
            msg = (
                f"{len(not_pq)} of {n} {kind} listener(s) are Tier 3 (not PQ-ready) on {ports}: "
                f"{', '.join(sorted({p.name for _, p in not_pq}))}"
            )
            yield self.finding(
                ctx,
                **common,
                check=Check.PQC_KEX,
                status=Status.FAIL,
                severity=Severity.HIGH,
                tier=3,
                setting=setting,
                message=msg,
                recommendation=elbv2_recommendation(worst),
                lb_type=kind,
                listeners=details,
            )
        else:
            tier = max(tiers)
            label = "TLS 1.3 only" if tier == 1 else "backward compatible"
            notes = {p.note for _, p in evaluated if "CNSA" in p.note}
            extra = f" ({next(iter(notes))})" if notes else ""
            yield self.finding(
                ctx,
                **common,
                check=Check.PQC_KEX,
                status=Status.PASS,
                severity=Severity.INFO,
                tier=tier,
                setting=setting,
                message=f"All {n} {kind} listener(s) are Tier {tier} (PQ-ready, {label}){extra}",
                lb_type=kind,
                listeners=details,
            )

        # --- Legacy TLS ---------------------------------------------------------------------
        unknown = [(l, p) for l, p in evaluated if p.allows_legacy is None]
        legacy = [(l, p) for l, p in evaluated if p.allows_legacy]
        if legacy:
            ports = ", ".join(f"{l['Port']} ({fmt_protocols(p.protocols)})" for l, p in legacy)
            yield self.finding(
                ctx,
                **common,
                check=Check.LEGACY_TLS,
                status=Status.FAIL,
                severity=Severity.HIGH,
                setting=setting,
                message=f"{len(legacy)} {kind} listener(s) allow TLS 1.0/1.1 on port {ports}",
                recommendation=elbv2_recommendation(legacy[0][1].name),
                lb_type=kind,
                listeners=details,
            )
        elif unknown:
            yield self.finding(
                ctx,
                **common,
                check=Check.LEGACY_TLS,
                status=Status.WARN,
                severity=Severity.LOW,
                setting=setting,
                message=f"Could not resolve TLS versions for {unknown[0][1].name}",
                recommendation=ELBV2_RECOMMENDED,
                lb_type=kind,
                listeners=details,
            )
        else:
            yield self.finding(
                ctx,
                **common,
                check=Check.LEGACY_TLS,
                status=Status.PASS,
                severity=Severity.INFO,
                setting=setting,
                message=f"No {kind} listener allows TLS 1.0/1.1",
                lb_type=kind,
                listeners=details,
            )


class ClassicElbScanner(Scanner):
    name = "elb"
    title = "Classic Load Balancers"
    short = "Classic ELB"
    boto_service = "elb"
    resource_types = (CLB_TYPE,)
    checks = (Check.PQC_KEX, Check.LEGACY_TLS)

    def scan(self, ctx: ScanContext) -> Iterable[Finding]:
        client = ctx.client("elb")
        for lb in paginate(client, "describe_load_balancers", "LoadBalancerDescriptions"):
            name = lb["LoadBalancerName"]
            arn = f"arn:{ctx.partition}:elasticloadbalancing:{ctx.region}:{ctx.account_id}:loadbalancer/{name}"
            common = dict(resource_type=CLB_TYPE, resource_id=arn, name=name)
            secure = [
                ld
                for ld in lb.get("ListenerDescriptions", [])
                if ld["Listener"]["Protocol"].upper() in ("HTTPS", "SSL")
            ]
            if not secure:
                yield from self.not_applicable(
                    ctx, (Check.PQC_KEX, Check.LEGACY_TLS), **common, message="No HTTPS/SSL listeners"
                )
                continue

            policy_names = sorted({p for ld in secure for p in ld.get("PolicyNames", [])})
            protocols, reference = self._negotiation(client, name, policy_names)
            ports = ", ".join(str(ld["Listener"]["LoadBalancerPort"]) for ld in secure)
            setting = reference or (policy_names[0] if policy_names else "ELBSecurityPolicy-2016-08 (default)")

            yield self.finding(
                ctx,
                **common,
                check=Check.PQC_KEX,
                status=Status.FAIL,
                severity=Severity.HIGH,
                tier=3,
                setting=setting,
                message=f"Classic Load Balancer cannot negotiate PQ key exchange (listeners on {ports}); "
                "AWS has no PQ plan for CLB",
                recommendation=f"Migrate to ALB/NLB with {ELBV2_RECOMMENDED}",
            )
            if protocols is None:
                known = CLB_POLICIES.get(reference or "ELBSecurityPolicy-2016-08")
                protocols = known.protocols if known else None
            if protocols is None:
                yield self.finding(
                    ctx,
                    **common,
                    check=Check.LEGACY_TLS,
                    status=Status.WARN,
                    severity=Severity.LOW,
                    setting=setting,
                    message="Could not resolve TLS versions from the negotiation policy",
                    recommendation="ELBSecurityPolicy-TLS-1-2-2017-01",
                )
            elif protocols & LEGACY_PROTOCOLS:
                yield self.finding(
                    ctx,
                    **common,
                    check=Check.LEGACY_TLS,
                    status=Status.FAIL,
                    severity=Severity.HIGH,
                    setting=setting,
                    message=f"Allows legacy protocols ({fmt_protocols(protocols)}) on {ports}",
                    recommendation="ELBSecurityPolicy-TLS-1-2-2017-01 now; migrate to ALB/NLB for PQ",
                )
            else:
                yield self.finding(
                    ctx,
                    **common,
                    check=Check.LEGACY_TLS,
                    status=Status.PASS,
                    severity=Severity.INFO,
                    setting=setting,
                    message=f"No TLS 1.0/1.1 ({fmt_protocols(protocols)})",
                )

    @staticmethod
    def _negotiation(client, lb_name: str, policy_names: list[str]) -> tuple[frozenset[str] | None, str | None]:
        """Read Protocol-* attributes of the SSL negotiation policy (custom policies are possible)."""
        if not policy_names:
            return None, None
        try:
            descs = client.describe_load_balancer_policies(LoadBalancerName=lb_name, PolicyNames=policy_names)[
                "PolicyDescriptions"
            ]
        except ClientError:
            return None, None
        for d in descs:
            if d.get("PolicyTypeName") != "SSLNegotiationPolicyType":
                continue
            attrs = {a["AttributeName"]: a.get("AttributeValue") for a in d.get("PolicyAttributeDescriptions", [])}
            enabled = frozenset(
                normalise_protocol(k) for k, v in attrs.items() if k.startswith("Protocol-") and v == "true"
            )
            return (enabled or None), attrs.get("Reference-Security-Policy") or d.get("PolicyName")
        return None, None
