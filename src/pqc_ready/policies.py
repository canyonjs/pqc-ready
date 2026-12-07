"""Security-policy catalogs: which predefined AWS policies are PQ-ready and which allow legacy TLS.

Sources (verified December 2026):
  ALB   https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html
  NLB   https://docs.aws.amazon.com/elasticloadbalancing/latest/network/describe-ssl-policies.html
  CLB   https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/elb-security-policy-table.html
  APIGW https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-security-policies-list.html
  CF    https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-viewer-protocols-ciphers.html
  IoT   https://docs.aws.amazon.com/iot/latest/developerguide/transport-security.html
  AOS   https://docs.aws.amazon.com/opensearch-service/latest/APIReference/API_DomainEndpointOptions.html
  XFER  https://docs.aws.amazon.com/transfer/latest/userguide/security-policies.html
  COG   https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_CustomDomainConfigType.html
  PQR   https://aws.amazon.com/security/post-quantum-cryptography/aws-pq-readiness-confidentiality/

Where an API exposes policy contents at runtime (elbv2:DescribeSSLPolicies,
transfer:DescribeSecurityPolicy, lightsail:GetLoadBalancerTlsPolicies, classic ELB policy
attributes) the scanners prefer that over these tables, so new policies are handled
without a release. These tables are the fallback and the source for `pqc-ready policies`.
"""

from __future__ import annotations

from dataclasses import dataclass

SSL3, TLS10, TLS11, TLS12, TLS13 = "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"
LEGACY_PROTOCOLS = frozenset({SSL3, TLS10, TLS11})
_ORDER = [SSL3, TLS10, TLS11, TLS12, TLS13]


def protos(spec: str) -> frozenset[str]:
    """'1.0-1.3' -> {TLSv1, TLSv1.1, TLSv1.2, TLSv1.3}; '1.2' -> {TLSv1.2}; 'ssl3-1.3' too."""
    alias = {"ssl3": SSL3, "1.0": TLS10, "1.1": TLS11, "1.2": TLS12, "1.3": TLS13}
    if "-" in spec:
        lo, hi = (alias[s] for s in spec.split("-"))
        return frozenset(_ORDER[_ORDER.index(lo) : _ORDER.index(hi) + 1])
    return frozenset({alias[spec]})


def normalise_protocol(p: str) -> str:
    p = p.strip().replace("Protocol-", "")
    return {"TLSv1.0": TLS10, "TLS1.0": TLS10, "TLS1.1": TLS11, "TLS1.2": TLS12, "TLS1.3": TLS13}.get(p, p)


_SHORT = {TLS10: "1.0", TLS11: "1.1", TLS12: "1.2", TLS13: "1.3"}


def fmt_protocols(p: frozenset[str] | None) -> str:
    """{TLSv1, TLSv1.1, TLSv1.2} -> 'TLS 1.0-1.2'; adds 'SSLv3 + ' when present."""
    if not p:
        return "unknown"
    tls = [_SHORT[x] for x in _ORDER if x in p and x in _SHORT]
    other = sorted(x for x in p if x not in _SHORT)
    parts = [*other]
    if tls:
        order = list(_SHORT.values())
        start = order.index(tls[0])
        contiguous = order[start : start + len(tls)] == tls
        parts.append(f"TLS {tls[0]}-{tls[-1]}" if len(tls) > 1 and contiguous else "TLS " + ", ".join(tls))
    return " + ".join(parts)


@dataclass(frozen=True)
class TlsPolicy:
    name: str
    protocols: frozenset[str] | None  # None = unknown
    pq: bool | None  # hybrid/pure ML-KEM key exchange offered? None = unknown
    note: str = ""
    scope: str = ""  # e.g. "ALB only", "EDGE", "REGIONAL/PRIVATE"

    @property
    def allows_legacy(self) -> bool | None:
        return None if self.protocols is None else bool(self.protocols & LEGACY_PROTOCOLS)

    @property
    def tls13_only(self) -> bool:
        return self.protocols == frozenset({TLS13})

    @property
    def tier(self) -> int:
        """Upstream sample's tiers: 1 = PQ + TLS 1.3 only, 2 = PQ + TLS 1.2 fallback, 3 = not PQ."""
        if not self.pq:
            return 3
        return 1 if self.tls13_only else 2

    @property
    def fips(self) -> bool:
        return "FIPS" in self.name.upper()


def _cat(*entries: TlsPolicy) -> dict[str, TlsPolicy]:
    return {p.name: p for p in entries}


def _P(name: str, spec: str, pq: bool = False, note: str = "", scope: str = "") -> TlsPolicy:
    return TlsPolicy(name, protos(spec), pq, note, scope)


# --------------------------------------------------------------------------------------
# Elastic Load Balancing v2 (ALB / NLB)
# --------------------------------------------------------------------------------------
_E = "ELBSecurityPolicy-"
_HYBRID = "Hybrid ML-KEM (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) on TLS 1.3"
_CNSA2 = "Pure ML-KEM-1024 (CNSA 2.0), not hybrid; secp384r1 classical fallback"

ELBV2_POLICIES = _cat(
    # TLS 1.0 - 1.3
    _P(_E + "TLS13-1-0-2021-06", "1.0-1.3"),
    _P(_E + "TLS13-1-0-FIPS-2023-04", "1.0-1.3"),
    _P(_E + "TLS13-1-0-PQ-2025-09", "1.0-1.3", True, _HYBRID),
    _P(_E + "TLS13-1-0-FIPS-PQ-2025-09", "1.0-1.3", True, _HYBRID),
    # TLS 1.0 - 1.2
    _P(_E + "2016-08", "1.0-1.2", note="Default for CLI/CloudFormation/CDK listeners"),
    _P(_E + "FS-2018-06", "1.0-1.2"),
    _P(_E + "2015-05", "1.0-1.2", scope="NLB"),
    _P(_E + "TLS-1-0-2015-04", "1.0-1.2"),
    # TLS 1.1 - 1.3 / 1.1 - 1.2
    _P(_E + "TLS13-1-1-2021-06", "1.1-1.3"),
    _P(_E + "TLS13-1-1-FIPS-2023-04", "1.1-1.3"),
    _P(_E + "TLS-1-1-2017-01", "1.1-1.2"),
    _P(_E + "FS-1-1-2019-08", "1.1-1.2"),
    # TLS 1.2 only
    _P(_E + "TLS-1-2-2017-01", "1.2"),
    _P(_E + "TLS-1-2-Ext-2018-06", "1.2"),
    _P(_E + "FS-1-2-2019-08", "1.2"),
    _P(_E + "FS-1-2-Res-2019-08", "1.2"),
    _P(_E + "FS-1-2-Res-2020-10", "1.2"),
    # TLS 1.2 - 1.3, classical
    _P(_E + "TLS13-1-2-2021-06", "1.2-1.3"),
    _P(_E + "TLS13-1-2-Res-2021-06", "1.2-1.3"),
    _P(_E + "TLS13-1-2-Ext1-2021-06", "1.2-1.3"),
    _P(_E + "TLS13-1-2-Ext2-2021-06", "1.2-1.3"),
    _P(_E + "TLS13-1-2-FIPS-2023-04", "1.2-1.3"),
    _P(_E + "TLS13-1-2-Res-FIPS-2023-04", "1.2-1.3"),
    _P(_E + "TLS13-1-2-Ext0-FIPS-2023-04", "1.2-1.3"),
    _P(_E + "TLS13-1-2-Ext1-FIPS-2023-04", "1.2-1.3"),
    _P(_E + "TLS13-1-2-Ext2-FIPS-2023-04", "1.2-1.3"),
    _P(_E + "TLS13-1-2-RFC9151-FIPS-2023-07", "1.2-1.3", note="RFC 9151 policies have no PQ groups"),
    _P(_E + "TLS13-1-2-Ext0-RFC9151-FIPS-2023-07", "1.2-1.3"),
    _P(_E + "TLS13-1-2-RFC9151-INTEROP1-FIPS-2023-07", "1.2-1.3"),
    _P(_E + "TLS13-1-2-RFC9151-INTEROP2-FIPS-2023-07", "1.2-1.3"),
    _P(_E + "TLS13-1-2-RFC9151-INTEROP3-FIPS-2023-07", "1.2-1.3"),
    _P(_E + "TLS13-1-2-RFC9151-INTEROP4-FIPS-2023-07", "1.2-1.3"),
    # TLS 1.2 - 1.3, hybrid PQ
    _P(_E + "TLS13-1-2-PQ-2025-09", "1.2-1.3", True, _HYBRID),
    _P(_E + "TLS13-1-2-Res-PQ-2025-09", "1.2-1.3", True, _HYBRID + " (recommended)"),
    _P(_E + "TLS13-1-2-Ext1-PQ-2025-09", "1.2-1.3", True, _HYBRID),
    _P(_E + "TLS13-1-2-Ext2-PQ-2025-09", "1.2-1.3", True, _HYBRID),
    _P(_E + "TLS13-1-2-FIPS-PQ-2025-09", "1.2-1.3", True, _HYBRID),
    _P(_E + "TLS13-1-2-Res-FIPS-PQ-2025-09", "1.2-1.3", True, _HYBRID),
    _P(_E + "TLS13-1-2-Ext0-FIPS-PQ-2025-09", "1.2-1.3", True, _HYBRID),
    _P(_E + "TLS13-1-2-Ext1-FIPS-PQ-2025-09", "1.2-1.3", True, _HYBRID),
    _P(_E + "TLS13-1-2-Ext2-FIPS-PQ-2025-09", "1.2-1.3", True, _HYBRID),
    # TLS 1.3 only
    _P(_E + "TLS13-1-3-2021-06", "1.3"),
    _P(_E + "TLS13-1-3-FIPS-2023-04", "1.3"),
    _P(_E + "TLS13-1-3-RFC9151-FIPS-2023-07", "1.3"),
    _P(_E + "TLS13-1-3-PQ-2025-09", "1.3", True, _HYBRID),
    _P(_E + "TLS13-1-3-FIPS-PQ-2025-09", "1.3", True, _HYBRID),
    # CNSA 2.0 (ALB only, Nov 2026)
    _P(_E + "TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07", "1.3", True, _CNSA2, "ALB"),
    _P(_E + "TLS13-1-2-CNSA2-INTEROP2-FIPS-PQ-2026-07", "1.2-1.3", True, _CNSA2, "ALB"),
)

ELBV2_RECOMMENDED = _E + "TLS13-1-2-Res-PQ-2025-09"
ELBV2_RECOMMENDED_FIPS = _E + "TLS13-1-2-Res-FIPS-PQ-2025-09"
ELBV2_RECOMMENDED_TLS13 = _E + "TLS13-1-3-PQ-2025-09"


def elbv2_policy(name: str, protocols: list[str] | None = None) -> TlsPolicy:
    """Classify an ALB/NLB policy, preferring live DescribeSSLPolicies protocol data."""
    known = ELBV2_POLICIES.get(name)
    live = frozenset(normalise_protocol(p) for p in protocols) if protocols else None
    if known:
        return TlsPolicy(name, live or known.protocols, known.pq, known.note, known.scope)
    # Unknown (newer) policy: AWS names PQ policies with a "-PQ-" token.
    return TlsPolicy(name, live, "-PQ-" in name, "Not in pqc-ready catalog; classified from name")


def elbv2_recommendation(current: str) -> str:
    return ELBV2_RECOMMENDED_FIPS if "FIPS" in current.upper() else ELBV2_RECOMMENDED


# --------------------------------------------------------------------------------------
# Classic Load Balancer - no PQ support at all (AWS: "No PQC plan", migrate to ALB/NLB)
# --------------------------------------------------------------------------------------
CLB_POLICIES = _cat(
    _P(_E + "2016-08", "1.0-1.2", note="Default"),
    _P(_E + "2015-05", "1.0-1.2"),
    _P(_E + "2015-03", "1.0-1.2"),
    _P(_E + "2015-02", "1.0-1.2"),
    _P(_E + "TLS-1-1-2017-01", "1.1-1.2"),
    _P(_E + "TLS-1-2-2017-01", "1.2"),
)


# --------------------------------------------------------------------------------------
# API Gateway REST APIs and custom domain names (v1)
# --------------------------------------------------------------------------------------
_A = "SecurityPolicy_"
_RP = "REGIONAL/PRIVATE"
APIGW_POLICIES = _cat(
    _P("TLS_1_0", "1.0-1.3", note="Default for REGIONAL and EDGE REST APIs"),
    _P("TLS_1_2", "1.2-1.3", note="Default for PRIVATE APIs and all custom domain names"),
    _P(_A + "TLS13_1_3_2025_09", "1.3", scope=_RP),
    _P(_A + "TLS13_1_3_FIPS_2025_09", "1.3", scope=_RP),
    _P(_A + "TLS13_1_2_2021_06", "1.2-1.3", scope=_RP),
    _P(_A + "TLS13_1_2_PQ_2025_09", "1.2-1.3", True, "Hybrid ML-KEM on TLS 1.3 (recommended)", _RP),
    _P(_A + "TLS13_1_2_PFS_PQ_2025_09", "1.2-1.3", True, "Hybrid ML-KEM on TLS 1.3, PFS only", _RP),
    _P(_A + "TLS13_1_2_FIPS_PQ_2025_09", "1.2-1.3", True, "Hybrid ML-KEM on TLS 1.3", _RP),
    _P(_A + "TLS13_1_2_FIPS_PFS_PQ_2025_09", "1.2-1.3", True, "Hybrid ML-KEM on TLS 1.3", _RP),
    _P(_A + "TLS13_1_2_Ext2_PQ_2025_09", "1.2-1.3", True, "Hybrid ML-KEM on TLS 1.3", _RP),
    _P(_A + "TLS13_1_2_Ext2_FIPS_PQ_2025_09", "1.2-1.3", True, "Hybrid ML-KEM on TLS 1.3", _RP),
    # Edge-optimized endpoints terminate on CloudFront, which negotiates hybrid PQ under every policy.
    _P(_A + "TLS13_2025_EDGE", "1.3", True, "PQ via CloudFront edge", "EDGE"),
    _P(_A + "TLS12_PFS_2025_EDGE", "1.2-1.3", True, "PQ via CloudFront edge", "EDGE"),
    _P(_A + "TLS12_2018_EDGE", "1.2-1.3", True, "PQ via CloudFront edge", "EDGE"),
)
APIGW_RECOMMENDED = _A + "TLS13_1_2_PQ_2025_09"
APIGW_RECOMMENDED_FIPS = _A + "TLS13_1_2_FIPS_PQ_2025_09"
APIGW_RECOMMENDED_EDGE = _A + "TLS13_2025_EDGE"


def apigw_policy(name: str | None, endpoint_type: str) -> TlsPolicy:
    """Classify a REST API / domain policy for a given endpoint type (EDGE/REGIONAL/PRIVATE)."""
    name = name or ("TLS_1_2" if endpoint_type == "PRIVATE" else "TLS_1_0")
    known = APIGW_POLICIES.get(name) or TlsPolicy(
        name, None, "_PQ_" in name, "Not in pqc-ready catalog; classified from name"
    )
    if endpoint_type == "EDGE" and not known.pq:
        # Edge-optimized: the TLS handshake happens at CloudFront, PQ on by default.
        return TlsPolicy(name, known.protocols, True, "PQ via CloudFront edge", known.scope)
    return known


def apigw_recommendation(current: str | None, endpoint_type: str) -> str:
    if endpoint_type == "EDGE":
        return APIGW_RECOMMENDED_EDGE
    return APIGW_RECOMMENDED_FIPS if current and "FIPS" in current else APIGW_RECOMMENDED


# --------------------------------------------------------------------------------------
# CloudFront viewer security policies (MinimumProtocolVersion). Hybrid PQ (X25519MLKEM768,
# SecP256r1MLKEM768) is on by default for every policy since 2025-09 for TLS 1.3 viewers.
# Origin connections: not PQ yet ("coming soon" per AWS PQ readiness page).
# --------------------------------------------------------------------------------------
_CF = "Hybrid ML-KEM on TLS 1.3, enabled by default"
CLOUDFRONT_POLICIES = _cat(
    _P("SSLv3", "ssl3-1.3", True, _CF),
    _P("TLSv1", "1.0-1.3", True, _CF + "; forced when using the *.cloudfront.net certificate"),
    _P("TLSv1_2016", "1.0-1.3", True, _CF),
    _P("TLSv1.1_2016", "1.1-1.3", True, _CF),
    _P("TLSv1.2_2018", "1.2-1.3", True, _CF),
    _P("TLSv1.2_2019", "1.2-1.3", True, _CF),
    _P("TLSv1.2_2021", "1.2-1.3", True, _CF + " (recommended)"),
    _P("TLSv1.2_2025", "1.2-1.3", True, _CF),
    _P("TLSv1.3_2025", "1.3", True, _CF),
)
CLOUDFRONT_RECOMMENDED = "TLSv1.2_2021"
CLOUDFRONT_ORIGIN_LEGACY = {"SSLv3", "TLSv1", "TLSv1.1"}


# --------------------------------------------------------------------------------------
# AWS IoT Core domain configurations - no PQ policy offered yet.
# --------------------------------------------------------------------------------------
_I = "IoTSecurityPolicy_"
IOT_POLICIES = _cat(
    _P(_I + "TLS13_1_3_2022_10", "1.3"),
    _P(_I + "TLS13_1_2_2022_10", "1.2-1.3", note="Default"),
    _P(_I + "TLS12_1_2_2022_10", "1.2"),
    _P(_I + "TLS12_1_0_2016_01", "1.2", note="Allows non-PFS ciphers (e.g. AES128-SHA)"),
    _P(_I + "TLS12_1_0_2015_01", "1.2", note="Allows non-PFS ciphers (e.g. AES128-SHA)"),
    _P(_I + "TLS13_1_2_2022_01", "1.2-1.3", note="GovCloud FIPS default"),
)
IOT_WEAK = {_I + "TLS12_1_0_2016_01", _I + "TLS12_1_0_2015_01"}
IOT_RECOMMENDED = _I + "TLS13_1_2_2022_10"


# --------------------------------------------------------------------------------------
# Amazon OpenSearch Service domain endpoints
# --------------------------------------------------------------------------------------
OPENSEARCH_POLICIES = _cat(
    _P("Policy-Min-TLS-1-0-2019-07", "1.0-1.2"),
    _P("Policy-Min-TLS-1-2-2019-07", "1.2"),
    _P("Policy-Min-TLS-1-2-PFS-2023-10", "1.2-1.3"),
    _P("Policy-Min-TLS-1-2-RFC9151-FIPS-2024-08", "1.3"),
    _P("Policy-Min-TLS-1-2-FIPS-PQ-2026-10", "1.2-1.3", True, "FIPS + post-quantum (Oct 2026)"),
)
OPENSEARCH_RECOMMENDED = "Policy-Min-TLS-1-2-FIPS-PQ-2026-10"


# --------------------------------------------------------------------------------------
# Amazon Cognito user pool custom domains
# --------------------------------------------------------------------------------------
COGNITO_POLICIES = _cat(
    _P("TLS_V1", "1.0-1.3", None, "Not listed as PQ-ready by AWS"),
    _P("TLS_V1_2_2021", "1.2-1.3", True, "PQ-ready (recommended)"),
    _P("TLS_V1_3_2025", "1.3", True, "PQ-ready, TLS 1.3 only"),
)
COGNITO_RECOMMENDED = "TLS_V1_2_2021"


# --------------------------------------------------------------------------------------
# AWS Transfer Family (SSH key exchange). Prefer transfer:DescribeSecurityPolicy at runtime.
# --------------------------------------------------------------------------------------
TRANSFER_PQ_SERVER_POLICIES = {
    "TransferSecurityPolicy-2025-03",
    "TransferSecurityPolicy-FIPS-2025-03",
    "TransferSecurityPolicy-AS2Restricted-2025-07",
}
TRANSFER_EXPERIMENTAL_PQ = {
    "TransferSecurityPolicy-PQ-SSH-Experimental-2023-04",
    "TransferSecurityPolicy-PQ-SSH-FIPS-Experimental-2023-04",
}
TRANSFER_RECOMMENDED = "TransferSecurityPolicy-2025-03"
TRANSFER_RECOMMENDED_FIPS = "TransferSecurityPolicy-FIPS-2025-03"
TRANSFER_CONNECTOR_RECOMMENDED = "TransferSFTPConnectorSecurityPolicy-2024-03"
MLKEM_SSH_KEX = ("mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384")


def ssh_kex_is_pq(kexs: list[str]) -> bool:
    return any("mlkem" in k.lower() or "sntrup761" in k.lower() for k in kexs)


def ssh_kex_is_experimental_pq(kexs: list[str]) -> bool:
    return any("kyber" in k.lower() for k in kexs)


# --------------------------------------------------------------------------------------
# Site-to-Site VPN (IKEv2 RFC 9370 additional key exchanges, Nov 2026)
# --------------------------------------------------------------------------------------
IKE_MLKEM_METHODS = {35: "ML-KEM-512", 36: "ML-KEM-768", 37: "ML-KEM-1024"}
IKE_WEAK_DH_GROUPS = {1: "MODP-768", 2: "MODP-1024", 5: "MODP-1536", 22: "MODP-1024/160 subgroup"}
VPN_DEFAULTS = {
    "IkeVersions": ["ikev1", "ikev2"],
    "Phase1DHGroupNumbers": [2, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24],
    "Phase2DHGroupNumbers": [2, 5, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24],
    "Phase1IntegrityAlgorithms": ["SHA1", "SHA2-256", "SHA2-384", "SHA2-512"],
    "Phase2IntegrityAlgorithms": ["SHA1", "SHA2-256", "SHA2-384", "SHA2-512"],
}


# --------------------------------------------------------------------------------------
# Catalog registry for `pqc-ready policies`
# --------------------------------------------------------------------------------------
CATALOGS: dict[str, tuple[str, dict[str, TlsPolicy]]] = {
    "elbv2": ("Application / Network Load Balancer listeners", ELBV2_POLICIES),
    "elb": ("Classic Load Balancer listeners (no PQ support)", CLB_POLICIES),
    "apigateway": ("API Gateway REST APIs & custom domains", APIGW_POLICIES),
    "cloudfront": ("CloudFront viewer security policies", CLOUDFRONT_POLICIES),
    "opensearch": ("OpenSearch Service domain endpoints", OPENSEARCH_POLICIES),
    "cognito-idp": ("Cognito user pool custom domains", COGNITO_POLICIES),
    "iot": ("IoT Core domain configurations (no PQ policy yet)", IOT_POLICIES),
}
