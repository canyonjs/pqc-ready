"""Scanner behaviour against the offline fake (requests are validated against botocore models)."""

import base64

import pytest

from pqc_ready.keys import _oid_der, certificate_key
from pqc_ready.models import Check, Severity, Status
from pqc_ready.scanners.rds import legacy_status, pq_status
from pqc_ready.scanners.vpn import evaluate_tunnel
from tests.conftest import ACCOUNT, by_check, run_scanner

E1 = "us-east-1"


def lb(name, kind="application"):
    return {
        "LoadBalancerArn": f"arn:aws:elasticloadbalancing:{E1}:{ACCOUNT}:loadbalancer/app/{name}/1",
        "LoadBalancerName": name,
        "Type": kind,
    }


def test_elbv2_mixed_listeners(fake):
    fake.on(
        "elbv2", "DescribeLoadBalancers", {"LoadBalancers": [lb("a"), lb("b", "network"), lb("c"), lb("gw", "gateway")]}
    )
    listeners = {
        "a": [
            (443, "HTTPS", "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09"),
            (8443, "HTTPS", "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"),
        ],
        "b": [(443, "TLS", "ELBSecurityPolicy-2016-08")],
        "c": [(80, "HTTP", None)],
    }
    fake.on(
        "elbv2",
        "DescribeListeners",
        lambda p: {
            "Listeners": [
                {"ListenerArn": "l", "Port": port, "Protocol": proto, **({"SslPolicy": pol} if pol else {})}
                for port, proto, pol in listeners[p["LoadBalancerArn"].split("/")[-2]]
            ]
        },
    )
    f = by_check(run_scanner(fake, "elbv2"))
    assert f[("a", "pqc-kex")].status == Status.PASS and f[("a", "pqc-kex")].tier == 2  # worst listener wins
    assert f[("a", "legacy-tls")].status == Status.PASS
    assert f[("b", "pqc-kex")].status == Status.FAIL and f[("b", "pqc-kex")].severity == Severity.HIGH
    assert f[("b", "legacy-tls")].status == Status.FAIL
    assert "NLB" in f[("b", "pqc-kex")].message
    assert f[("c", "pqc-kex")].status == Status.NOT_APPLICABLE
    assert not any(k[0] == "gw" for k in f)  # gateway LBs skipped
    # DescribeSSLPolicies is only called once per region
    assert len(fake.calls_for("elbv2", "DescribeSSLPolicies")) == 1


def test_elbv2_live_policy_data_overrides_catalog(fake):
    fake.on("elbv2", "DescribeLoadBalancers", {"LoadBalancers": [lb("a")]})
    fake.on(
        "elbv2",
        "DescribeListeners",
        {
            "Listeners": [
                {
                    "ListenerArn": "l",
                    "Port": 443,
                    "Protocol": "HTTPS",
                    "SslPolicy": "ELBSecurityPolicy-Brand-New-PQ-2027-01",
                }
            ]
        },
    )
    fake.on(
        "elbv2",
        "DescribeSSLPolicies",
        {"SslPolicies": [{"Name": "ELBSecurityPolicy-Brand-New-PQ-2027-01", "SslProtocols": ["TLSv1.3"]}]},
    )
    f = by_check(run_scanner(fake, "elbv2"))
    assert f[("a", "pqc-kex")].tier == 1
    assert f[("a", "legacy-tls")].status == Status.PASS


def test_classic_elb_reads_protocol_attributes(fake):
    fake.on(
        "elb",
        "DescribeLoadBalancers",
        {
            "LoadBalancerDescriptions": [
                {
                    "LoadBalancerName": "clb",
                    "ListenerDescriptions": [
                        {
                            "Listener": {"Protocol": "SSL", "LoadBalancerPort": 443, "InstancePort": 80},
                            "PolicyNames": ["custom"],
                        }
                    ],
                }
            ]
        },
    )
    fake.on(
        "elb",
        "DescribeLoadBalancerPolicies",
        {
            "PolicyDescriptions": [
                {
                    "PolicyName": "custom",
                    "PolicyTypeName": "SSLNegotiationPolicyType",
                    "PolicyAttributeDescriptions": [
                        {"AttributeName": "Protocol-TLSv1.2", "AttributeValue": "true"},
                        {"AttributeName": "Protocol-TLSv1", "AttributeValue": "false"},
                    ],
                }
            ]
        },
    )
    f = by_check(run_scanner(fake, "elb"))
    assert f[("clb", "pqc-kex")].status == Status.FAIL  # CLB can never do PQ
    assert f[("clb", "legacy-tls")].status == Status.PASS


def test_apigateway_rest_domains_and_http(fake):
    fake.on(
        "apigateway",
        "GetRestApis",
        {
            "items": [
                {
                    "id": "r1",
                    "name": "pq",
                    "endpointConfiguration": {"types": ["REGIONAL"]},
                    "securityPolicy": "SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09",
                },
                {"id": "r2", "name": "edge", "endpointConfiguration": {"types": ["EDGE"]}},
                {"id": "r3", "name": "private", "endpointConfiguration": {"types": ["PRIVATE"]}},
                {
                    "id": "r4",
                    "name": "disabled",
                    "endpointConfiguration": {"types": ["REGIONAL"]},
                    "disableExecuteApiEndpoint": True,
                },
            ]
        },
    )
    fake.on(
        "apigateway",
        "GetDomainNames",
        {
            "items": [
                {
                    "domainName": "api.example.com",
                    "endpointConfiguration": {"types": ["REGIONAL"]},
                    "securityPolicy": "SecurityPolicy_TLS13_1_3_2025_09",
                }
            ]
        },
    )
    fake.on(
        "apigatewayv2",
        "GetApis",
        {"Items": [{"ApiId": "h1", "Name": "http", "ProtocolType": "HTTP", "RouteSelectionExpression": "x"}]},
    )
    fake.on(
        "apigatewayv2",
        "GetDomainNames",
        {
            "Items": [
                {"DomainName": "api.example.com", "DomainNameConfigurations": [{"SecurityPolicy": "TLS_1_2"}]},
                {
                    "DomainName": "ws.example.com",
                    "DomainNameConfigurations": [{"SecurityPolicy": "TLS_1_0", "EndpointType": "REGIONAL"}],
                },
            ]
        },
    )
    f = by_check(run_scanner(fake, "apigateway"))
    assert f[("pq", "pqc-kex")].status == Status.PASS
    assert f[("edge", "pqc-kex")].status == Status.PASS and f[("edge", "pqc-kex")].details["inherited"] == "CloudFront"
    assert f[("edge", "legacy-tls")].status == Status.FAIL  # default TLS_1_0 on edge
    assert f[("private", "pqc-kex")].status == Status.FAIL and f[("private", "legacy-tls")].status == Status.PASS
    assert f[("disabled", "pqc-kex")].status == Status.NOT_APPLICABLE
    assert f[("api.example.com", "pqc-kex")].status == Status.FAIL  # TLS 1.3-only but not PQ
    assert f[("http", "pqc-kex")].status == Status.FAIL and f[("http", "pqc-kex")].severity == Severity.MEDIUM
    assert f[("ws.example.com", "legacy-tls")].status == Status.FAIL  # v2-only domain picked up
    assert sum(1 for k in f if k[0] == "api.example.com") == 2  # de-duplicated across v1/v2


def test_cloudfront(fake):
    def dist(i, vc, origins=()):
        return {
            "Id": i,
            "ARN": f"arn:aws:cloudfront::{ACCOUNT}:distribution/{i}",
            "DomainName": f"{i}.cloudfront.net",
            "Enabled": True,
            "ViewerCertificate": vc,
            "Origins": {"Quantity": len(origins), "Items": list(origins)},
        }

    origin = {
        "Id": "o",
        "DomainName": "o.example.com",
        "CustomOriginConfig": {
            "HTTPPort": 80,
            "HTTPSPort": 443,
            "OriginProtocolPolicy": "https-only",
            "OriginSslProtocols": {"Quantity": 2, "Items": ["TLSv1", "TLSv1.2"]},
        },
    }
    fake.on(
        "cloudfront",
        "ListDistributions",
        {
            "DistributionList": {
                "Marker": "",
                "MaxItems": 1,
                "IsTruncated": False,
                "Quantity": 3,
                "Items": [
                    dist("D1", {"CloudFrontDefaultCertificate": True}),
                    dist("D2", {"ACMCertificateArn": "a", "MinimumProtocolVersion": "TLSv1.3_2025"}, [origin]),
                    dist("D3", {"ACMCertificateArn": "a", "MinimumProtocolVersion": "TLSv1.1_2016"}),
                ],
            }
        },
    )
    findings = run_scanner(fake, "cloudfront")
    f = by_check(findings)
    assert all(x.region == "us-east-1" for x in findings)  # engine relabels global later
    assert f[("D1.cloudfront.net", "legacy-tls")].status == Status.FAIL
    assert f[("D2.cloudfront.net", "pqc-kex")].tier == 1
    assert f[("D2.cloudfront.net", "legacy-tls")].status == Status.PASS
    assert f[("D3.cloudfront.net", "legacy-tls")].severity == Severity.HIGH
    assert f[("D2.cloudfront.net -> o.example.com", "legacy-tls")].status == Status.FAIL


def test_transfer(fake):
    fake.on(
        "transfer",
        "ListServers",
        {"Servers": [{"Arn": "a", "ServerId": "s-1111111111111111a"}, {"Arn": "b", "ServerId": "s-2222222222222222b"}]},
    )
    servers = {
        "s-1111111111111111a": {"SecurityPolicyName": "TransferSecurityPolicy-2025-03", "Protocols": ["SFTP"]},
        "s-2222222222222222b": {"Protocols": ["FTPS", "FTP"]},
    }
    fake.on(
        "transfer",
        "DescribeServer",
        lambda p: {"Server": {"Arn": "x", "ServerId": p["ServerId"], **servers[p["ServerId"]]}},
    )
    fake.on(
        "transfer",
        "DescribeSecurityPolicy",
        lambda p: {
            "SecurityPolicy": {
                "SecurityPolicyName": p["SecurityPolicyName"],
                "SshKexs": ["mlkem768x25519-sha256", "curve25519-sha256"]
                if "2025" in p["SecurityPolicyName"]
                else ["diffie-hellman-group14-sha1"],
            }
        },
    )
    fake.on("transfer", "ListConnectors", {"Connectors": [{"ConnectorId": "c-1111111111111111a"}]})
    fake.on(
        "transfer",
        "DescribeConnector",
        {"Connector": {"ConnectorId": "c-1111111111111111a", "Arn": "c", "Url": "sftp://partner", "SftpConfig": {}}},
    )
    f = by_check(run_scanner(fake, "transfer"))
    assert (
        f[("s-1111111111111111a", "pqc-kex")].status == Status.PASS and f[("s-1111111111111111a", "pqc-kex")].tier == 2
    )
    assert f[("s-2222222222222222b", "pqc-kex")].status == Status.WARN  # FTPS has no PQ option
    assert f[("s-2222222222222222b", "legacy-tls")].status == Status.FAIL  # plaintext FTP
    assert f[("c-1111111111111111a -> sftp://partner", "pqc-kex")].status == Status.WARN


@pytest.mark.parametrize(
    "tunnel,tier,weak",
    [
        ({}, 3, ["IKEv1", "DH group 2/5/22", "SHA1"]),
        (
            {
                "IkeVersions": [{"Value": "ikev2"}],
                "Phase1DHGroupNumbers": [{"Value": 20}],
                "Phase2DHGroupNumbers": [{"Value": 20}],
                "Phase1IntegrityAlgorithms": [{"Value": "SHA2-256"}],
                "Phase2IntegrityAlgorithms": [{"Value": "SHA2-256"}],
                "Phase1AdditionalKeyExchanges": [
                    {"AdditionalKeyExchangeRound": 1, "KeyExchangeMethods": [{"Value": 36}], "Requirement": "required"}
                ],
            },
            1,
            [],
        ),
        (
            {
                "IkeVersions": [{"Value": "ikev2"}],
                "Phase1AdditionalKeyExchanges": [
                    {
                        "AdditionalKeyExchangeRound": 1,
                        "KeyExchangeMethods": [{"Value": 37}, {"Value": 20}],
                        "Requirement": "optional",
                    }
                ],
            },
            2,
            None,
        ),
        (
            {
                "IkeVersions": [{"Value": "ikev1"}],
                "Phase1AdditionalKeyExchanges": [
                    {"AdditionalKeyExchangeRound": 1, "KeyExchangeMethods": [{"Value": 36}]}
                ],
            },
            3,
            None,
        ),  # ML-KEM requires IKEv2
    ],
)
def test_vpn_tunnel_evaluation(tunnel, tier, weak):
    r = evaluate_tunnel(tunnel)
    assert r["tier"] == tier
    if weak is not None:
        assert r["weak"] == weak


def test_vpn_scanner_fails_if_any_tunnel_is_classical(fake):
    good = {
        "OutsideIpAddress": "1.1.1.1",
        "IkeVersions": [{"Value": "ikev2"}],
        "Phase1AdditionalKeyExchanges": [{"AdditionalKeyExchangeRound": 1, "KeyExchangeMethods": [{"Value": 36}]}],
    }
    fake.on(
        "ec2",
        "DescribeVpnConnections",
        {
            "VpnConnections": [
                {"VpnConnectionId": "vpn-1", "Options": {"TunnelOptions": [good, {"OutsideIpAddress": "2.2.2.2"}]}}
            ]
        },
    )
    f = by_check(run_scanner(fake, "vpn"))
    assert f[("vpn-1", "pqc-kex")].status == Status.FAIL
    assert "AWS defaults" in f[("vpn-1", "weak-crypto")].message


@pytest.mark.parametrize(
    "engine,version,params,status",
    [
        ("postgres", "18.1", {"ssl_groups": "X25519MLKEM768:X25519"}, Status.PASS),
        ("aurora-postgresql", "18.1", {}, Status.FAIL),
        ("postgres", "16.4", {}, Status.FAIL),
        ("mysql", "8.4.11", {}, Status.PASS),
        ("mysql", "8.4.7", {}, Status.FAIL),
        ("mysql", "9.7.0", {}, Status.PASS),
        ("aurora-mysql", "8.0.mysql_aurora.3.08.0", {}, Status.FAIL),
        ("aurora-mysql", "8.4.mysql_aurora.4.0.1", {}, Status.WARN),
        ("mariadb", "12.3.3", {}, Status.PASS),
        ("docdb", "8.0.3", {}, Status.PASS),
        ("docdb", "5.0.0", {}, Status.FAIL),
        ("sqlserver-se", "16.00", {}, Status.WARN),
    ],
)
def test_rds_pq_matrix(engine, version, params, status):
    assert pq_status(engine, version, params)[0] == status


def test_rds_legacy():
    assert legacy_status("postgres", "16", {"rds.force_ssl": "0"})[0] == Status.FAIL
    assert legacy_status("mysql", "8.0", {"tls_version": "TLSv1,TLSv1.1,TLSv1.2"})[0] == Status.FAIL
    assert (
        legacy_status("mysql", "8.0", {"tls_version": "TLSv1.2,TLSv1.3", "require_secure_transport": "ON"})[0]
        == Status.PASS
    )
    assert legacy_status("sqlserver-ee", "16", {"rds.tls10": "enabled"})[0] == Status.FAIL
    assert legacy_status("oracle-ee", "19", {}) is None


def test_rds_scanner_cluster_and_instance(fake):
    fake.on(
        "rds",
        "DescribeDBClusters",
        {
            "DBClusters": [
                {
                    "DBClusterIdentifier": "c1",
                    "DBClusterArn": "arn:c1",
                    "Engine": "aurora-postgresql",
                    "EngineVersion": "18.1",
                    "DBClusterParameterGroup": "g",
                }
            ]
        },
    )
    fake.on(
        "rds",
        "DescribeDBClusterParameters",
        {
            "Parameters": [
                {"ParameterName": "ssl_groups", "ParameterValue": "X25519MLKEM768"},
                {"ParameterName": "unrelated", "ParameterValue": "1"},
            ]
        },
    )
    fake.on(
        "rds",
        "DescribeDBInstances",
        {
            "DBInstances": [
                {
                    "DBInstanceIdentifier": "c1-a",
                    "DBInstanceArn": "arn:i1",
                    "Engine": "aurora-postgresql",
                    "DBClusterIdentifier": "c1",
                },
                {
                    "DBInstanceIdentifier": "solo",
                    "DBInstanceArn": "arn:i2",
                    "Engine": "mariadb",
                    "EngineVersion": "10.11.9",
                    "DBParameterGroups": [{"DBParameterGroupName": "default.mariadb10.11"}],
                },
            ]
        },
    )
    f = by_check(run_scanner(fake, "rds"))
    assert f[("c1", "pqc-kex")].status == Status.PASS
    assert ("c1-a", "pqc-kex") not in f  # cluster members evaluated once at cluster level
    assert f[("solo", "pqc-kex")].status == Status.FAIL


def test_kms_classification(fake):
    specs = {
        "rsa": ("RSA_2048", "ENCRYPT_DECRYPT", "Enabled"),
        "ecdh": ("ECC_NIST_P384", "KEY_AGREEMENT", "Enabled"),
        "sig": ("ECC_NIST_EDWARDS25519", "SIGN_VERIFY", "Disabled"),
        "pq": ("ML_DSA_87", "SIGN_VERIFY", "Enabled"),
        "sym": ("SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT", "Enabled"),
    }
    fake.on("kms", "ListKeys", {"Keys": [{"KeyId": k} for k in specs]})
    fake.on(
        "kms",
        "DescribeKey",
        lambda p: {
            "KeyMetadata": {
                "KeyId": p["KeyId"],
                "Arn": f"arn:{p['KeyId']}",
                "KeyManager": "CUSTOMER",
                "KeySpec": specs[p["KeyId"]][0],
                "KeyUsage": specs[p["KeyId"]][1],
                "KeyState": specs[p["KeyId"]][2],
            }
        },
    )
    f = {x.resource_name: x for x in run_scanner(fake, "kms")}
    assert set(f) == {"rsa", "ecdh", "sig", "pq"}  # symmetric keys are quantum-safe, not reported
    assert f["rsa"].status == Status.WARN and f["rsa"].severity == Severity.HIGH
    assert f["ecdh"].severity == Severity.HIGH
    assert f["sig"].severity == Severity.LOW  # disabled
    assert f["pq"].status == Status.PASS


def test_acm_requests_all_key_types(fake):
    fake.on(
        "acm",
        "ListCertificates",
        {
            "CertificateSummaryList": [
                {"CertificateArn": "arn:c/1", "DomainName": "a", "KeyAlgorithm": "RSA_1024"},
                {"CertificateArn": "arn:c/2", "DomainName": "b", "KeyAlgorithm": "EC_secp384r1"},
            ]
        },
    )
    f = {x.resource_name: x for x in run_scanner(fake, "acm")}
    assert f["a"].status == Status.WARN and f["b"].status == Status.INFO
    ((_, _, params),) = fake.calls_for("acm", "ListCertificates")
    assert "EC_secp384r1" in params["Includes"]["keyTypes"]  # otherwise ACM only lists RSA_2048


def test_opensearch_plaintext(fake):
    fake.on("opensearch", "ListDomainNames", {"DomainNames": [{"DomainName": "dom"}]})
    fake.on(
        "opensearch",
        "DescribeDomains",
        {
            "DomainStatusList": [
                {
                    "DomainId": "x",
                    "DomainName": "dom",
                    "ARN": "arn:d",
                    "ClusterConfig": {},
                    "DomainEndpointOptions": {
                        "EnforceHTTPS": False,
                        "TLSSecurityPolicy": "Policy-Min-TLS-1-2-FIPS-PQ-2026-10",
                    },
                }
            ]
        },
    )
    f = by_check(run_scanner(fake, "opensearch"))
    assert f[("dom", "pqc-kex")].status == Status.PASS
    assert f[("dom", "legacy-tls")].status == Status.FAIL and "EnforceHTTPS" in f[("dom", "legacy-tls")].message


def test_ml_dsa_certificate_detected_by_oid():
    der = b"\x30\x10" + _oid_der("2.16.840.1.101.3.4.3.18") + b"\x00" * 4
    pem = "-----BEGIN CERTIFICATE-----\n" + base64.b64encode(der).decode() + "\n-----END CERTIFICATE-----\n"
    info = certificate_key(pem)
    assert info.algorithm == "ML-DSA-65" and info.post_quantum


def test_every_scanner_runs_against_empty_account(fake):
    from pqc_ready.scanners import SCANNERS

    for name in SCANNERS:
        assert run_scanner(fake, name) == [], name
    assert all(c[0] == ACCOUNT for c in fake.calls)


def test_check_metadata():
    for c in Check:
        assert c.title and c.description


def test_iot_default_endpoints_only_reported_when_iot_is_used(fake):
    fake.on(
        "iot",
        "ListDomainConfigurations",
        {
            "domainConfigurations": [
                {"domainConfigurationName": "iot:Data-ATS", "serviceType": "DATA"},
                {"domainConfigurationName": "iot:CredentialProvider", "serviceType": "CREDENTIAL_PROVIDER"},
            ]
        },
    )
    fake.on(
        "iot",
        "DescribeDomainConfiguration",
        lambda p: {
            "domainConfigurationName": p["domainConfigurationName"],
            "domainConfigurationArn": "arn:" + p["domainConfigurationName"],
            "tlsConfig": {"securityPolicy": "IoTSecurityPolicy_TLS13_1_2_2022_10"},
        },
    )
    fake.on("iot", "ListThings", {"things": []})
    assert run_scanner(fake, "iot") == []
    fake.on("iot", "ListThings", {"things": [{"thingName": "sensor-1"}]})
    assert {f.check for f in run_scanner(fake, "iot")} == {Check.PQC_KEX, Check.LEGACY_TLS}
