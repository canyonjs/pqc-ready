import botocore.session

from pqc_ready.keys import certificate_key, public_key
from pqc_ready.policies import (
    APIGW_POLICIES,
    CLOUDFRONT_POLICIES,
    ELBV2_POLICIES,
    OPENSEARCH_POLICIES,
    apigw_policy,
    elbv2_policy,
    fmt_protocols,
    protos,
)


def test_elbv2_catalog_has_all_pq_policies():
    hybrid = [p for p in ELBV2_POLICIES.values() if p.pq and "CNSA2" not in p.name]
    cnsa = [p for p in ELBV2_POLICIES.values() if "CNSA2" in p.name]
    assert len(hybrid) == 13  # 4 non-FIPS 1.2 + 5 FIPS 1.2 + 2 TLS1.3 + 2 TLS1.0
    assert len(cnsa) == 2 and all(p.pq for p in cnsa)
    # every policy with "-PQ-" in the name is PQ and vice versa
    for p in ELBV2_POLICIES.values():
        assert p.pq == ("-PQ-" in p.name), p.name


def test_elbv2_tiers_and_legacy():
    assert ELBV2_POLICIES["ELBSecurityPolicy-TLS13-1-3-PQ-2025-09"].tier == 1
    assert ELBV2_POLICIES["ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"].tier == 2
    pq10 = ELBV2_POLICIES["ELBSecurityPolicy-TLS13-1-0-PQ-2025-09"]
    assert pq10.tier == 2 and pq10.allows_legacy  # PQ-ready but still flagged by the legacy check
    old = ELBV2_POLICIES["ELBSecurityPolicy-2016-08"]
    assert old.tier == 3 and old.allows_legacy


def test_elbv2_unknown_policy_uses_live_protocols_and_name():
    p = elbv2_policy("ELBSecurityPolicy-TLS13-1-2-Future-PQ-2027-01", ["TLSv1.2", "TLSv1.3"])
    assert p.pq and p.tier == 2 and p.allows_legacy is False
    unknown = elbv2_policy("MyCustomPolicy", None)
    assert unknown.pq is False and unknown.allows_legacy is None


def test_apigateway_catalog_matches_botocore_enum():
    enum = botocore.session.get_session().get_service_model("apigateway").shape_for("SecurityPolicy").enum
    assert set(enum) <= set(APIGW_POLICIES), set(enum) - set(APIGW_POLICIES)


def test_cloudfront_and_opensearch_catalogs_match_botocore_enums():
    s = botocore.session.get_session()
    cf = s.get_service_model("cloudfront").shape_for("MinimumProtocolVersion").enum
    assert set(cf) <= set(CLOUDFRONT_POLICIES)
    aos = s.get_service_model("opensearch").shape_for("TLSSecurityPolicy").enum
    assert set(aos) <= set(OPENSEARCH_POLICIES)


def test_apigateway_defaults_and_edge():
    assert apigw_policy(None, "REGIONAL").name == "TLS_1_0"
    assert apigw_policy(None, "PRIVATE").name == "TLS_1_2"
    edge = apigw_policy("TLS_1_0", "EDGE")
    assert edge.pq and edge.allows_legacy  # PQ via CloudFront, but TLS 1.0 still accepted
    assert not apigw_policy("SecurityPolicy_TLS13_1_3_2025_09", "REGIONAL").pq


def test_fmt_protocols():
    assert fmt_protocols(protos("1.0-1.3")) == "TLS 1.0-1.3"
    assert fmt_protocols(protos("1.3")) == "TLS 1.3"
    assert fmt_protocols(protos("ssl3-1.2")) == "SSLv3 + TLS 1.0-1.2"
    assert fmt_protocols(frozenset({"TLSv1", "TLSv1.2"})) == "TLS 1.0, 1.2"
    assert fmt_protocols(None) == "unknown"


def test_key_parsing():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    from scripts.demo_org import _self_signed

    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert certificate_key(_self_signed("t", k)).label == "RSA-2048"
    e = ec.generate_private_key(ec.SECP384R1())
    pem = e.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    info = public_key(pem.decode())
    assert info.label == "ECDSA secp384r1" and not info.post_quantum
    assert certificate_key("garbage") is None
