"""API Gateway: REST APIs, custom domain names (v1/v2) and HTTP/WebSocket APIs.

Port of the upstream `api-gateway-pqc` Config rule with these differences:
  * custom domain names are evaluated as separate resources on their own policy, where upstream
    used them only as a fallback for the API they map to;
  * edge-optimized endpoints are reported as PQ-ready via CloudFront instead of NOT_APPLICABLE,
    while still being checked for TLS 1.0/1.1;
  * APIs whose default execute-api endpoint is disabled are NOT_APPLICABLE (only their custom
    domains carry traffic).
"""

from __future__ import annotations

from collections.abc import Iterable

from botocore.exceptions import ClientError

from pqc_ready.models import Check, Finding, Severity
from pqc_ready.policies import (
    APIGW_POLICIES,
    TlsPolicy,
    apigw_policy,
    apigw_recommendation,
)
from pqc_ready.scanners.base import ScanContext, Scanner, paginate

REST_TYPE = "AWS::ApiGateway::RestApi"
DOMAIN_TYPE = "AWS::ApiGateway::DomainName"
V2_TYPE = "AWS::ApiGatewayV2::Api"
V2_DOMAIN_TYPE = "AWS::ApiGatewayV2::DomainName"

NO_ENHANCED_DOWNGRADE = (
    "Note: an API on TLS_1_0 cannot be switched to TLS_1_2; move straight to an enhanced "
    "SecurityPolicy_* policy (requires endpointAccessMode)."
)


def _endpoint_type(obj: dict, default: str = "EDGE") -> str:
    types = (obj.get("endpointConfiguration") or {}).get("types") or []
    return types[0] if types else default


class ApiGatewayScanner(Scanner):
    name = "apigateway"
    title = "API Gateway REST, HTTP & WebSocket APIs, custom domains"
    short = "API Gateway"
    boto_service = "apigateway"
    resource_types = (REST_TYPE, DOMAIN_TYPE, V2_TYPE)
    checks = (Check.PQC_KEX, Check.LEGACY_TLS)

    def scan(self, ctx: ScanContext) -> Iterable[Finding]:
        yield from self._rest_apis(ctx)
        seen = yield from self._domains_v1(ctx)
        yield from self._v2(ctx, seen)

    # -- REST APIs -------------------------------------------------------------------------
    def _rest_apis(self, ctx: ScanContext) -> Iterable[Finding]:
        client = ctx.client("apigateway")
        for api in paginate(client, "get_rest_apis", "items", PaginationConfig={"PageSize": 500}):
            etype = _endpoint_type(api)
            arn = f"arn:{ctx.partition}:apigateway:{ctx.region}::/restapis/{api['id']}"
            common = dict(resource_type=REST_TYPE, resource_id=arn, name=api.get("name", api["id"]))
            if api.get("disableExecuteApiEndpoint"):
                yield from self.not_applicable(
                    ctx,
                    (Check.PQC_KEX, Check.LEGACY_TLS),
                    **common,
                    setting=api.get("securityPolicy"),
                    message=f"{etype} REST API: default execute-api endpoint disabled (custom domains evaluated separately)",
                    endpoint_type=etype,
                )
                continue
            raw = api.get("securityPolicy")
            pol = apigw_policy(raw, etype)
            yield from self._emit(ctx, pol, raw, etype, common, f"{etype} REST API")

    # -- Custom domain names (shared by REST and HTTP APIs) -----------------------------------
    def _domains_v1(self, ctx: ScanContext):
        client = ctx.client("apigateway")
        seen: set[str] = set()
        out: list[Finding] = []
        for d in paginate(client, "get_domain_names", "items", PaginationConfig={"PageSize": 500}):
            name = d["domainName"]
            seen.add(name)
            etype = _endpoint_type(d, "REGIONAL" if d.get("regionalDomainName") else "EDGE")
            arn = d.get("domainNameArn") or f"arn:{ctx.partition}:apigateway:{ctx.region}::/domainnames/{name}"
            raw = d.get("securityPolicy")
            pol = apigw_policy(raw or "TLS_1_2", etype)  # custom domains default to TLS_1_2
            common = dict(resource_type=DOMAIN_TYPE, resource_id=arn, name=name)
            out.extend(self._emit(ctx, pol, raw, etype, common, f"{etype} custom domain", domain_default=True))
        yield from out
        return seen

    def _v2(self, ctx: ScanContext, seen_domains: set[str]) -> Iterable[Finding]:
        client = ctx.client("apigatewayv2")
        try:
            apis = list(paginate(client, "get_apis", "Items"))
        except ClientError as exc:
            if exc.response["Error"]["Code"] in ("NotFoundException",):
                apis = []
            else:
                raise
        for api in apis:
            proto = api.get("ProtocolType", "HTTP")
            arn = f"arn:{ctx.partition}:apigateway:{ctx.region}::/apis/{api['ApiId']}"
            common = dict(resource_type=V2_TYPE, resource_id=arn, name=api.get("Name", api["ApiId"]))
            if api.get("DisableExecuteApiEndpoint"):
                yield from self.not_applicable(
                    ctx,
                    (Check.PQC_KEX, Check.LEGACY_TLS),
                    **common,
                    setting="TLS_1_2",
                    message=f"{proto} API: default endpoint disabled (custom domains evaluated separately)",
                    protocol_type=proto,
                )
                continue
            pol = APIGW_POLICIES["TLS_1_2"]
            yield from self.tls_findings(
                ctx,
                pol,
                **common,
                label=f"{proto} API",
                pq_recommendation=(
                    "Front with CloudFront (PQ by default) or move to a REGIONAL REST API with "
                    "SecurityPolicy_TLS13_1_2_PQ_2025_09"
                ),
                pq_severity=Severity.MEDIUM,
                protocol_type=proto,
                note=f"{proto} APIs are fixed at TLS_1_2; API Gateway offers no PQ policy for them",
            )

        for d in paginate(client, "get_domain_names", "Items"):
            name = d["DomainName"]
            if name in seen_domains:
                continue
            cfg = (d.get("DomainNameConfigurations") or [{}])[0]
            etype = cfg.get("EndpointType", "REGIONAL")
            raw = cfg.get("SecurityPolicy")
            pol = apigw_policy(raw or "TLS_1_2", etype)
            arn = d.get("DomainNameArn") or f"arn:{ctx.partition}:apigateway:{ctx.region}::/domainnames/{name}"
            common = dict(resource_type=V2_DOMAIN_TYPE, resource_id=arn, name=name)
            yield from self._emit(ctx, pol, raw, etype, common, f"{etype} custom domain", domain_default=True)

    # -- shared ---------------------------------------------------------------------------
    def _emit(
        self, ctx, pol: TlsPolicy, raw: str | None, etype: str, common: dict, label: str, domain_default=False
    ) -> list[Finding]:
        assumed = None
        if raw is None:
            assumed = f"securityPolicy not returned; assumed API Gateway default {pol.name}"
        rec = apigw_recommendation(raw, etype)
        legacy_rec = rec
        if pol.name == "TLS_1_0" and not domain_default:
            legacy_rec = f"{rec}. {NO_ENHANCED_DOWNGRADE}"
        return self.tls_findings(
            ctx,
            pol,
            **common,
            label=label,
            pq_recommendation=rec,
            legacy_recommendation=legacy_rec,
            endpoint_type=etype,
            assumed=assumed,
            inherited="CloudFront" if etype == "EDGE" else None,
        )
