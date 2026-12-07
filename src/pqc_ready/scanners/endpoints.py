"""Smaller TLS-endpoint scanners: IoT Core, OpenSearch, Lightsail, Cognito, MSK."""

from __future__ import annotations

from collections.abc import Iterable

from botocore.exceptions import ClientError

from pqc_ready.models import Check, Finding, Severity, Status
from pqc_ready.policies import (
    COGNITO_POLICIES,
    COGNITO_RECOMMENDED,
    IOT_POLICIES,
    IOT_RECOMMENDED,
    IOT_WEAK,
    LEGACY_PROTOCOLS,
    OPENSEARCH_POLICIES,
    OPENSEARCH_RECOMMENDED,
    TlsPolicy,
    fmt_protocols,
    normalise_protocol,
)
from pqc_ready.scanners.base import ScanContext, Scanner, paginate, token_paginate


class IotScanner(Scanner):
    name = "iot"
    title = "IoT Core domain configurations"
    short = "IoT Core"
    boto_service = "iot"
    resource_types = ("AWS::IoT::DomainConfiguration",)
    checks = (Check.PQC_KEX, Check.LEGACY_TLS, Check.WEAK_CRYPTO)

    def scan(self, ctx: ScanContext) -> Iterable[Finding]:
        client = ctx.client("iot")
        configs = list(paginate(client, "list_domain_configurations", "domainConfigurations"))
        custom = [dc for dc in configs if not dc["domainConfigurationName"].startswith("iot:")]
        # AWS-managed default endpoints (iot:Data-ATS, iot:CredentialProvider, iot:Jobs...) exist in every
        # region; only report them where the account actually uses IoT Core.
        in_use = bool(custom) or self._has_things(client)
        for dc in configs:
            name = dc["domainConfigurationName"]
            if name.startswith("iot:") and not in_use:
                continue
            d = client.describe_domain_configuration(domainConfigurationName=name)
            pol_name = (d.get("tlsConfig") or {}).get("securityPolicy") or "IoTSecurityPolicy_TLS13_1_2_2022_10"
            pol = IOT_POLICIES.get(pol_name) or TlsPolicy(pol_name, None, False, "Not in pqc-ready catalog")
            common = dict(
                resource_type=self.resource_types[0],
                resource_id=d.get("domainConfigurationArn", name),
                name=f"{name} ({d.get('domainName') or dc.get('serviceType', '')})",
            )
            status = d.get("domainConfigurationStatus")
            yield from self.tls_findings(
                ctx,
                pol,
                **common,
                pq_recommendation="Track AWS IoT Core for PQ TLS policies",
                legacy_recommendation=IOT_RECOMMENDED,
                no_pq_option="AWS IoT Core offers no PQ TLS policy yet.",
                service_type=dc.get("serviceType"),
                domain_status=status,
            )
            if pol_name in IOT_WEAK:
                yield self.finding(
                    ctx,
                    **common,
                    setting=pol_name,
                    check=Check.WEAK_CRYPTO,
                    status=Status.WARN,
                    severity=Severity.LOW,
                    message="Policy allows non-forward-secret ciphers (e.g. AES128-SHA)",
                    recommendation=IOT_RECOMMENDED,
                )

    @staticmethod
    def _has_things(client) -> bool:
        try:
            return bool(client.list_things(maxResults=1).get("things"))
        except ClientError:
            return True  # can't tell: report rather than hide


class OpenSearchScanner(Scanner):
    name = "opensearch"
    title = "OpenSearch Service domains"
    short = "OpenSearch"
    boto_service = "opensearch"
    resource_types = ("AWS::OpenSearchService::Domain",)
    checks = (Check.PQC_KEX, Check.LEGACY_TLS)

    def scan(self, ctx: ScanContext) -> Iterable[Finding]:
        client = ctx.client("opensearch")
        names = [d["DomainName"] for d in client.list_domain_names().get("DomainNames", [])]
        for i in range(0, len(names), 5):  # DescribeDomains accepts up to 5 names
            for ds in client.describe_domains(DomainNames=names[i : i + 5]).get("DomainStatusList", []):
                opts = ds.get("DomainEndpointOptions") or {}
                pol_name = opts.get("TLSSecurityPolicy") or "Policy-Min-TLS-1-0-2019-07"
                pol = OPENSEARCH_POLICIES.get(pol_name) or TlsPolicy(pol_name, None, "-PQ-" in pol_name)
                common = dict(resource_type=self.resource_types[0], resource_id=ds["ARN"], name=ds["DomainName"])
                findings = self.tls_findings(
                    ctx,
                    pol,
                    **common,
                    pq_recommendation=OPENSEARCH_RECOMMENDED,
                    legacy_recommendation=OPENSEARCH_RECOMMENDED,
                    custom_endpoint=opts.get("CustomEndpoint") if opts.get("CustomEndpointEnabled") else None,
                )
                if not opts.get("EnforceHTTPS", False):
                    findings = [f for f in findings if f.check != Check.LEGACY_TLS]
                    findings.append(
                        self.finding(
                            ctx,
                            **common,
                            setting=f"{pol_name}, EnforceHTTPS=false",
                            check=Check.LEGACY_TLS,
                            status=Status.FAIL,
                            severity=Severity.HIGH,
                            message="Plaintext HTTP is accepted (EnforceHTTPS=false)"
                            + (f" and policy allows {fmt_protocols(pol.protocols)}" if pol.allows_legacy else ""),
                            recommendation=f"Enable EnforceHTTPS and set {OPENSEARCH_RECOMMENDED}",
                        )
                    )
                yield from findings


class LightsailScanner(Scanner):
    name = "lightsail"
    title = "Lightsail load balancers & distributions"
    short = "Lightsail"
    boto_service = "lightsail"
    resource_types = ("AWS::Lightsail::LoadBalancer", "AWS::Lightsail::Distribution")
    checks = (Check.PQC_KEX, Check.LEGACY_TLS)

    def scan(self, ctx: ScanContext) -> Iterable[Finding]:
        client = ctx.client("lightsail")
        lbs = list(token_paginate(client.get_load_balancers, "loadBalancers"))
        policies: dict[str, dict] = {}
        if lbs:
            try:
                for p in token_paginate(client.get_load_balancer_tls_policies, "tlsPolicies"):
                    policies[p["name"]] = p
            except ClientError:
                pass
        default = next((n for n, p in policies.items() if p.get("isDefault")), "TLS-2016-08")
        for lb in lbs:
            common = dict(resource_type=self.resource_types[0], resource_id=lb["arn"], name=lb["name"])
            has_tls = any(c.get("isAttached") for c in lb.get("tlsCertificateSummaries") or []) or (
                443 in (lb.get("publicPorts") or [])
            )
            if not has_tls:
                yield from self.not_applicable(
                    ctx, (Check.PQC_KEX, Check.LEGACY_TLS), **common, message="No attached TLS certificate"
                )
                continue
            pol_name = lb.get("tlsPolicyName") or default
            live = policies.get(pol_name, {}).get("protocols")
            known = {"TLS-2016-08": "1.0-1.2", "TLS-FS-Res-1-2-2019-08": "1.2"}
            if live:
                protocols = frozenset(normalise_protocol(p) for p in live)
            elif pol_name in known:
                from pqc_ready.policies import protos

                protocols = protos(known[pol_name])
            else:
                protocols = None
            pol = TlsPolicy(pol_name, protocols, False)
            yield from self.tls_findings(
                ctx,
                pol,
                **common,
                pq_recommendation="Move TLS termination to an ALB with ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09 "
                "or front with CloudFront",
                legacy_recommendation="TLS-FS-Res-1-2-2019-08",
                no_pq_option="Lightsail load balancers offer no PQ TLS policy.",
            )

        if ctx.region == "us-east-1":  # Lightsail distributions are a global (us-east-1) resource
            for dist in token_paginate(client.get_distributions, "distributions"):
                v = dist.get("viewerMinimumTlsProtocolVersion") or "TLSv1.2_2021"
                common = dict(resource_type=self.resource_types[1], resource_id=dist["arn"], name=dist["name"])
                if v in ("TLSv1.1_2016", "TLSv1_2016", "TLSv1"):
                    yield self.finding(
                        ctx,
                        **common,
                        check=Check.LEGACY_TLS,
                        status=Status.FAIL,
                        severity=Severity.HIGH,
                        setting=v,
                        message=f"Viewer minimum protocol {v} allows TLS 1.1",
                        recommendation="TLSv1.2_2021",
                    )
                else:
                    yield self.finding(
                        ctx,
                        **common,
                        check=Check.LEGACY_TLS,
                        status=Status.PASS,
                        severity=Severity.INFO,
                        setting=v,
                        message=f"Viewer minimum protocol {v}",
                    )


class CognitoScanner(Scanner):
    name = "cognito"
    title = "Cognito user pool custom domains"
    short = "Cognito domains"
    boto_service = "cognito-idp"
    resource_types = ("AWS::Cognito::UserPoolDomain",)
    checks = (Check.PQC_KEX, Check.LEGACY_TLS)

    def scan(self, ctx: ScanContext) -> Iterable[Finding]:
        client = ctx.client("cognito-idp")
        for pool in paginate(client, "list_user_pools", "UserPools", MaxResults=60):
            up = client.describe_user_pool(UserPoolId=pool["Id"])["UserPool"]
            domain = up.get("CustomDomain")
            if not domain:
                continue
            dd = client.describe_user_pool_domain(Domain=domain).get("DomainDescription") or {}
            pol_name = (dd.get("CustomDomainConfig") or {}).get("SecurityPolicy")
            arn = (
                up.get("Arn") or f"arn:{ctx.partition}:cognito-idp:{ctx.region}:{ctx.account_id}:userpool/{pool['Id']}"
            )
            common = dict(
                resource_type=self.resource_types[0],
                resource_id=f"{arn}/domain/{domain}",
                name=f"{domain} ({pool.get('Name', pool['Id'])})",
            )
            if not pol_name:
                yield self.finding(
                    ctx,
                    **common,
                    check=Check.PQC_KEX,
                    status=Status.INFO,
                    severity=Severity.LOW,
                    message="Custom domain did not report a SecurityPolicy",
                    recommendation=f"Set CustomDomainConfig.SecurityPolicy={COGNITO_RECOMMENDED}",
                )
                continue
            pol = COGNITO_POLICIES.get(pol_name) or TlsPolicy(pol_name, None, None)
            yield from self.tls_findings(
                ctx, pol, **common, pq_recommendation=COGNITO_RECOMMENDED, user_pool=pool["Id"]
            )


class MskScanner(Scanner):
    name = "msk"
    title = "Amazon MSK clusters"
    short = "MSK (Kafka)"
    boto_service = "kafka"
    resource_types = ("AWS::MSK::Cluster",)
    checks = (Check.PQC_KEX, Check.LEGACY_TLS)

    def scan(self, ctx: ScanContext) -> Iterable[Finding]:
        client = ctx.client("kafka")
        for cl in paginate(client, "list_clusters_v2", "ClusterInfoList"):
            common = dict(resource_type=self.resource_types[0], resource_id=cl["ClusterArn"], name=cl["ClusterName"])
            if cl.get("ClusterType") == "SERVERLESS":
                client_broker, in_cluster = "TLS", True
            else:
                enc = ((cl.get("Provisioned") or {}).get("EncryptionInfo") or {}).get("EncryptionInTransit") or {}
                client_broker, in_cluster = enc.get("ClientBroker", "TLS"), enc.get("InCluster", True)
            yield self.finding(
                ctx,
                **common,
                check=Check.PQC_KEX,
                status=Status.WARN,
                severity=Severity.MEDIUM,
                tier=3,
                setting=f"ClientBroker={client_broker}",
                message="Tier 3: MSK broker TLS has no PQ key exchange option (TLS 1.3 policies added Oct 2026; PQ not offered)",
                recommendation="Adopt tls.security.policy=MSK-TLSv1.3-2026 now; track MSK PQ support",
            )
            if client_broker == "PLAINTEXT" or client_broker == "TLS_PLAINTEXT":
                yield self.finding(
                    ctx,
                    **common,
                    check=Check.LEGACY_TLS,
                    status=Status.FAIL,
                    severity=Severity.HIGH if client_broker == "PLAINTEXT" else Severity.MEDIUM,
                    setting=f"ClientBroker={client_broker}",
                    message=f"Client-broker traffic may be plaintext ({client_broker})",
                    recommendation="Set EncryptionInTransit.ClientBroker=TLS",
                )
            elif not in_cluster:
                yield self.finding(
                    ctx,
                    **common,
                    check=Check.LEGACY_TLS,
                    status=Status.FAIL,
                    severity=Severity.MEDIUM,
                    setting="InCluster=false",
                    message="Broker-to-broker traffic is not encrypted",
                    recommendation="Recreate the cluster with InCluster encryption enabled",
                )
            else:
                yield self.finding(
                    ctx,
                    **common,
                    check=Check.LEGACY_TLS,
                    status=Status.PASS,
                    severity=Severity.INFO,
                    setting="ClientBroker=TLS",
                    message="TLS-only client and in-cluster traffic (TLS 1.2+)",
                )


__all__ = ["LEGACY_PROTOCOLS", "CognitoScanner", "IotScanner", "LightsailScanner", "MskScanner", "OpenSearchScanner"]
