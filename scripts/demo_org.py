"""A synthetic AWS Organization used for README screenshots and integration tests.

Every account ID, name, domain and ARN here is made up (example.com / 1111... style IDs).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from tests.fakeaws import FakeAWS

MGMT, SECURITY, PAYMENTS, WEB, WEBDEV, SANDBOX = (
    "111111111111",
    "222222222222",
    "333333333333",
    "444444444444",
    "555555555555",
    "666666666666",
)
ROOT = "r-ex12"
OUS = {
    "ou-ex12-security1": ("Security", ROOT),
    "ou-ex12-workload1": ("Workloads", ROOT),
    "ou-ex12-prod00001": ("Prod", "ou-ex12-workload1"),
    "ou-ex12-dev000001": ("Dev", "ou-ex12-workload1"),
    "ou-ex12-sandbox01": ("Sandbox", ROOT),
}
ACCOUNTS = {
    MGMT: ("example-management", ROOT),
    SECURITY: ("security-tooling", "ou-ex12-security1"),
    PAYMENTS: ("payments-prod", "ou-ex12-prod00001"),
    WEB: ("web-prod", "ou-ex12-prod00001"),
    WEBDEV: ("web-dev", "ou-ex12-dev000001"),
    SANDBOX: ("sandbox-01", "ou-ex12-sandbox01"),
}
REGIONS = ["us-east-1", "eu-west-1"]
NOW = datetime(2026, 12, 7, 9, 0, tzinfo=UTC)


def _acct(aid: str) -> dict:
    name, _ = ACCOUNTS[aid]
    return {
        "Id": aid,
        "Arn": f"arn:aws:organizations::{MGMT}:account/o-example/{aid}",
        "Name": name,
        "Email": f"aws+{name}@example.com",
        "Status": "ACTIVE",
        "State": "ACTIVE",
    }


def _self_signed(cn: str, key) -> str:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1000)
        .not_valid_before(NOW - timedelta(days=400))
        .not_valid_after(NOW + timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _organizations(fake: FakeAWS) -> None:
    fake.on("organizations", "ListAccounts", {"Accounts": [_acct(a) for a in ACCOUNTS]}, account=MGMT)

    def for_parent(p):
        return {"Accounts": [_acct(a) for a, (_, parent) in ACCOUNTS.items() if parent == p["ParentId"]]}

    def ous_for_parent(p):
        return {
            "OrganizationalUnits": [
                {"Id": o, "Name": n, "Arn": f"arn:aws:organizations::{MGMT}:ou/{o}"}
                for o, (n, parent) in OUS.items()
                if parent == p["ParentId"]
            ]
        }

    def describe_ou(p):
        n, _ = OUS[p["OrganizationalUnitId"]]
        return {"OrganizationalUnit": {"Id": p["OrganizationalUnitId"], "Name": n}}

    fake.on("organizations", "ListRoots", {"Roots": [{"Id": ROOT, "Name": "Root", "Arn": "x"}]}, account=MGMT)
    fake.on("organizations", "ListAccountsForParent", for_parent, account=MGMT)
    fake.on("organizations", "ListOrganizationalUnitsForParent", ous_for_parent, account=MGMT)
    fake.on("organizations", "DescribeOrganizationalUnit", describe_ou, account=MGMT)
    fake.on("organizations", "DescribeAccount", lambda p: {"Account": _acct(p["AccountId"])}, account=MGMT)
    fake.on("iam", "ListAccountAliases", {"AccountAliases": ["example-management"]}, account=MGMT)
    fake.on("ec2", "DescribeRegions", {"Regions": [{"RegionName": r} for r in REGIONS]})
    fake.denied_roles.add(f"arn:aws:iam::{SANDBOX}:role/OrganizationAccountAccessRole")


def _elb(fake: FakeAWS, account: str, region: str, lbs: list[tuple[str, str, list[tuple[int, str, str]]]]) -> None:
    """lbs = [(name, type, [(port, protocol, policy)])]."""
    arns = {}
    items = []
    for name, kind, _ in lbs:
        arn = f"arn:aws:elasticloadbalancing:{region}:{account}:loadbalancer/{'app' if kind == 'application' else 'net'}/{name}/50dc6c495c0c9188"
        arns[arn] = name
        items.append({"LoadBalancerArn": arn, "LoadBalancerName": name, "Type": kind, "Scheme": "internet-facing"})
    by_arn = {a: next(listeners for n, _, listeners in lbs if n == name) for a, name in arns.items()}
    fake.on("elbv2", "DescribeLoadBalancers", {"LoadBalancers": items}, account, region)
    fake.on(
        "elbv2",
        "DescribeListeners",
        lambda p: {
            "Listeners": [
                {"ListenerArn": f"{p['LoadBalancerArn']}/l{port}", "Port": port, "Protocol": proto, "SslPolicy": pol}
                for port, proto, pol in by_arn[p["LoadBalancerArn"]]
            ]
        },
        account,
        region,
    )


def build_demo() -> FakeAWS:
    fake = FakeAWS(caller_account=MGMT, caller_arn=f"arn:aws:sts::{MGMT}:assumed-role/SecurityAuditor/pqc-ready")
    _organizations(fake)
    e1, w1 = "us-east-1", "eu-west-1"

    # ---------------- payments-prod ---------------------------------------------------------
    _elb(
        fake,
        PAYMENTS,
        e1,
        [
            ("payments-api-alb", "application", [(443, "HTTPS", "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09")]),
            ("payments-mtls-nlb", "network", [(8443, "TLS", "ELBSecurityPolicy-TLS13-1-2-2021-06")]),
            (
                "card-vault-alb",
                "application",
                [(443, "HTTPS", "ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07")],
            ),
        ],
    )
    fake.on(
        "apigateway",
        "GetRestApis",
        {
            "items": [
                {
                    "id": "a1b2c3d4e5",
                    "name": "payments-v2",
                    "endpointConfiguration": {"types": ["REGIONAL"]},
                    "securityPolicy": "SecurityPolicy_TLS13_1_2_PQ_2025_09",
                    "endpointAccessMode": "STRICT",
                },
                {"id": "f6g7h8i9j0", "name": "payments-partner", "endpointConfiguration": {"types": ["EDGE"]}},
                {"id": "k1l2m3n4o5", "name": "ledger-internal", "endpointConfiguration": {"types": ["PRIVATE"]}},
            ]
        },
        PAYMENTS,
        e1,
    )
    fake.on(
        "apigateway",
        "GetDomainNames",
        {
            "items": [
                {
                    "domainName": "api.payments.example.com",
                    "endpointConfiguration": {"types": ["REGIONAL"]},
                    "securityPolicy": "TLS_1_2",
                    "regionalDomainName": "d-abc123.execute-api.us-east-1.amazonaws.com",
                },
            ]
        },
        PAYMENTS,
        e1,
    )
    fake.on(
        "kms",
        "ListKeys",
        {"Keys": [{"KeyId": k} for k in ("k-rsa", "k-mldsa", "k-ecc", "k-sym", "k-mlkem")]},
        PAYMENTS,
        e1,
    )
    fake.on(
        "kms",
        "ListAliases",
        {
            "Aliases": [
                {"AliasName": "alias/payments-envelope-rsa", "TargetKeyId": "k-rsa"},
                {"AliasName": "alias/receipt-signing-mldsa", "TargetKeyId": "k-mldsa"},
                {"AliasName": "alias/jwt-signing", "TargetKeyId": "k-ecc"},
                {"AliasName": "alias/token-wrap-mlkem", "TargetKeyId": "k-mlkem"},
            ]
        },
        PAYMENTS,
        e1,
    )
    specs = {
        "k-rsa": ("RSA_4096", "ENCRYPT_DECRYPT"),
        "k-mldsa": ("ML_DSA_65", "SIGN_VERIFY"),
        "k-ecc": ("ECC_NIST_P256", "SIGN_VERIFY"),
        "k-sym": ("SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT"),
        "k-mlkem": ("ML_KEM_768", "ENCAPSULATE_DECAPSULATE"),
    }
    fake.on(
        "kms",
        "DescribeKey",
        lambda p: {
            "KeyMetadata": {
                "KeyId": p["KeyId"],
                "Arn": f"arn:aws:kms:{e1}:{PAYMENTS}:key/{p['KeyId']}",
                "KeyManager": "CUSTOMER",
                "KeySpec": specs[p["KeyId"]][0],
                "KeyUsage": specs[p["KeyId"]][1],
                "KeyState": "Enabled",
            }
        },
        PAYMENTS,
        e1,
    )
    fake.on(
        "ec2",
        "DescribeVpnConnections",
        {
            "VpnConnections": [
                {
                    "VpnConnectionId": "vpn-0a1b2c3d4e5f60718",
                    "State": "available",
                    "Type": "ipsec.1",
                    "Tags": [{"Key": "Name", "Value": "dc-frankfurt"}],
                    "Options": {
                        "TunnelOptions": [
                            {
                                "OutsideIpAddress": "203.0.113.10",
                                "IkeVersions": [{"Value": "ikev2"}],
                                "Phase1DHGroupNumbers": [{"Value": 20}],
                                "Phase2DHGroupNumbers": [{"Value": 20}],
                                "Phase1IntegrityAlgorithms": [{"Value": "SHA2-384"}],
                                "Phase2IntegrityAlgorithms": [{"Value": "SHA2-384"}],
                                "Phase1AdditionalKeyExchanges": [
                                    {
                                        "AdditionalKeyExchangeRound": 1,
                                        "KeyExchangeMethods": [{"Value": 36}],
                                        "Requirement": "required",
                                    }
                                ],
                            },
                            {"OutsideIpAddress": "203.0.113.20"},
                        ]
                    },
                }
            ]
        },
        PAYMENTS,
        e1,
    )
    fake.on(
        "rds",
        "DescribeDBClusters",
        {
            "DBClusters": [
                {
                    "DBClusterIdentifier": "ledger-aurora",
                    "DBClusterArn": f"arn:aws:rds:{e1}:{PAYMENTS}:cluster:ledger-aurora",
                    "Engine": "aurora-postgresql",
                    "EngineVersion": "18.1",
                    "DBClusterParameterGroup": "ledger-pg18",
                },
            ]
        },
        PAYMENTS,
        e1,
    )
    fake.on(
        "rds",
        "DescribeDBClusterParameters",
        {
            "Parameters": [
                {"ParameterName": "ssl_groups", "ParameterValue": "X25519MLKEM768:X25519:prime256v1"},
                {"ParameterName": "rds.force_ssl", "ParameterValue": "1"},
            ]
        },
        PAYMENTS,
        e1,
    )
    fake.on(
        "rds",
        "DescribeDBInstances",
        {
            "DBInstances": [
                {
                    "DBInstanceIdentifier": "merchants-mysql",
                    "DBInstanceArn": f"arn:aws:rds:{e1}:{PAYMENTS}:db:merchants-mysql",
                    "Engine": "mysql",
                    "EngineVersion": "8.0.40",
                    "DBParameterGroups": [{"DBParameterGroupName": "default.mysql8.0"}],
                },
            ]
        },
        PAYMENTS,
        e1,
    )
    fake.on(
        "rds",
        "DescribeDBParameters",
        {
            "Parameters": [
                {"ParameterName": "require_secure_transport", "ParameterValue": "0"},
                {"ParameterName": "tls_version", "ParameterValue": "TLSv1.2,TLSv1.3"},
            ]
        },
        PAYMENTS,
        e1,
    )
    fake.on(
        "transfer",
        "ListServers",
        {"Servers": [{"Arn": "x", "ServerId": "s-01234567890abcdef"}, {"Arn": "y", "ServerId": "s-0fedcba9876543210"}]},
        PAYMENTS,
        e1,
    )
    servers = {
        "s-01234567890abcdef": {"SecurityPolicyName": "TransferSecurityPolicy-2025-03", "Protocols": ["SFTP"]},
        "s-0fedcba9876543210": {"SecurityPolicyName": "TransferSecurityPolicy-2018-11", "Protocols": ["SFTP", "FTP"]},
    }
    fake.on(
        "transfer",
        "DescribeServer",
        lambda p: {
            "Server": {
                "Arn": f"arn:aws:transfer:{e1}:{PAYMENTS}:server/{p['ServerId']}",
                "ServerId": p["ServerId"],
                **servers[p["ServerId"]],
            }
        },
        PAYMENTS,
        e1,
    )
    sec = {
        "TransferSecurityPolicy-2025-03": {
            "SshKexs": [
                "mlkem768x25519-sha256",
                "mlkem768nistp256-sha256",
                "mlkem1024nistp384-sha384",
                "ecdh-sha2-nistp256",
                "curve25519-sha256",
            ],
            "SshMacs": ["hmac-sha2-256-etm@openssh.com"],
            "Fips": False,
        },
        "TransferSecurityPolicy-2018-11": {
            "SshKexs": ["curve25519-sha256", "diffie-hellman-group14-sha1"],
            "SshMacs": ["hmac-sha2-256", "hmac-sha1", "umac-64-etm@openssh.com"],
            "Fips": False,
        },
    }
    fake.on(
        "transfer",
        "DescribeSecurityPolicy",
        lambda p: {"SecurityPolicy": {"SecurityPolicyName": p["SecurityPolicyName"], **sec[p["SecurityPolicyName"]]}},
    )
    fake.on(
        "transfer",
        "ListHostKeys",
        {
            "ServerId": "s",
            "HostKeys": [
                {
                    "Arn": f"arn:aws:transfer:{e1}:{PAYMENTS}:host-key/s/hostkey-01",
                    "HostKeyId": "hostkey-01",
                    "Fingerprint": "SHA256:x",
                    "Type": "ssh-ed25519",
                }
            ],
        },
        PAYMENTS,
        e1,
    )

    # ---------------- web-prod ---------------------------------------------------------------
    _elb(
        fake,
        WEB,
        e1,
        [
            (
                "web-storefront-alb",
                "application",
                [
                    (443, "HTTPS", "ELBSecurityPolicy-2016-08"),
                    (8443, "HTTPS", "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"),
                ],
            ),
            ("web-internal-alb", "application", [(80, "HTTP", "")]),
        ],
    )
    fake.on(
        "elb",
        "DescribeLoadBalancers",
        {
            "LoadBalancerDescriptions": [
                {
                    "LoadBalancerName": "legacy-checkout-clb",
                    "ListenerDescriptions": [
                        {
                            "Listener": {
                                "Protocol": "HTTPS",
                                "LoadBalancerPort": 443,
                                "InstanceProtocol": "HTTP",
                                "InstancePort": 80,
                            },
                            "PolicyNames": ["ELBSecurityPolicy-2016-08"],
                        }
                    ],
                }
            ]
        },
        WEB,
        e1,
    )
    fake.on(
        "elb",
        "DescribeLoadBalancerPolicies",
        {
            "PolicyDescriptions": [
                {
                    "PolicyName": "ELBSecurityPolicy-2016-08",
                    "PolicyTypeName": "SSLNegotiationPolicyType",
                    "PolicyAttributeDescriptions": [
                        {"AttributeName": "Reference-Security-Policy", "AttributeValue": "ELBSecurityPolicy-2016-08"},
                        {"AttributeName": "Protocol-TLSv1", "AttributeValue": "true"},
                        {"AttributeName": "Protocol-TLSv1.1", "AttributeValue": "true"},
                        {"AttributeName": "Protocol-TLSv1.2", "AttributeValue": "true"},
                        {"AttributeName": "Protocol-SSLv3", "AttributeValue": "false"},
                    ],
                }
            ]
        },
        WEB,
        e1,
    )
    fake.on(
        "apigatewayv2",
        "GetApis",
        {
            "Items": [
                {
                    "ApiId": "q1w2e3r4t5",
                    "Name": "storefront-bff",
                    "ProtocolType": "HTTP",
                    "ApiEndpoint": "https://q1w2e3r4t5.execute-api.us-east-1.amazonaws.com",
                    "RouteSelectionExpression": "$request.method $request.path",
                },
            ]
        },
        WEB,
        e1,
    )
    fake.on(
        "cloudfront",
        "ListDistributions",
        {
            "DistributionList": {
                "Marker": "",
                "MaxItems": 100,
                "IsTruncated": False,
                "Quantity": 2,
                "Items": [
                    {
                        "Id": "E1EXAMPLE1",
                        "ARN": f"arn:aws:cloudfront::{WEB}:distribution/E1EXAMPLE1",
                        "DomainName": "d111111abcdef8.cloudfront.net",
                        "Enabled": True,
                        "Aliases": {"Quantity": 1, "Items": ["www.example.com"]},
                        "ViewerCertificate": {
                            "ACMCertificateArn": "arn:aws:acm:us-east-1:444444444444:certificate/1",
                            "SSLSupportMethod": "sni-only",
                            "MinimumProtocolVersion": "TLSv1.2_2021",
                        },
                        "Origins": {
                            "Quantity": 1,
                            "Items": [
                                {
                                    "Id": "legacy-origin",
                                    "DomainName": "origin.example.com",
                                    "CustomOriginConfig": {
                                        "HTTPPort": 80,
                                        "HTTPSPort": 443,
                                        "OriginProtocolPolicy": "https-only",
                                        "OriginSslProtocols": {"Quantity": 2, "Items": ["TLSv1.1", "TLSv1.2"]},
                                    },
                                }
                            ],
                        },
                    },
                    {
                        "Id": "E2EXAMPLE2",
                        "ARN": f"arn:aws:cloudfront::{WEB}:distribution/E2EXAMPLE2",
                        "DomainName": "d222222abcdef8.cloudfront.net",
                        "Enabled": True,
                        "Aliases": {"Quantity": 0},
                        "ViewerCertificate": {"CloudFrontDefaultCertificate": True, "MinimumProtocolVersion": "TLSv1"},
                        "Origins": {
                            "Quantity": 1,
                            "Items": [
                                {
                                    "Id": "s3",
                                    "DomainName": "assets.s3.amazonaws.com",
                                    "S3OriginConfig": {"OriginAccessIdentity": ""},
                                }
                            ],
                        },
                    },
                ],
            }
        },
        WEB,
    )
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    fake.on(
        "cloudfront",
        "ListPublicKeys",
        {
            "PublicKeyList": {
                "MaxItems": 100,
                "Quantity": 1,
                "Items": [
                    {
                        "Id": "K2JCJMDEHXQW5F",
                        "Name": "signed-downloads",
                        "CreatedTime": NOW,
                        "Comment": "",
                        "EncodedKey": rsa_key.public_key()
                        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
                        .decode(),
                    }
                ],
            }
        },
        WEB,
    )
    fake.on(
        "cognito-idp", "ListUserPools", {"UserPools": [{"Id": "us-east-1_AbCdEfGhI", "Name": "customers"}]}, WEB, e1
    )
    fake.on(
        "cognito-idp",
        "DescribeUserPool",
        {
            "UserPool": {
                "Id": "us-east-1_AbCdEfGhI",
                "Name": "customers",
                "Arn": f"arn:aws:cognito-idp:{e1}:{WEB}:userpool/us-east-1_AbCdEfGhI",
                "CustomDomain": "auth.example.com",
            }
        },
        WEB,
        e1,
    )
    fake.on(
        "cognito-idp",
        "DescribeUserPoolDomain",
        {
            "DomainDescription": {
                "Domain": "auth.example.com",
                "CustomDomainConfig": {
                    "CertificateArn": "arn:aws:acm:us-east-1:444444444444:certificate/2",
                    "SecurityPolicy": "TLS_V1",
                },
            }
        },
        WEB,
        e1,
    )
    fake.on("opensearch", "ListDomainNames", {"DomainNames": [{"DomainName": "search-logs"}]}, WEB, e1)
    fake.on(
        "opensearch",
        "DescribeDomains",
        {
            "DomainStatusList": [
                {
                    "DomainId": "x",
                    "DomainName": "search-logs",
                    "ARN": f"arn:aws:es:{e1}:{WEB}:domain/search-logs",
                    "ClusterConfig": {},
                    "DomainEndpointOptions": {
                        "EnforceHTTPS": True,
                        "TLSSecurityPolicy": "Policy-Min-TLS-1-2-PFS-2023-10",
                    },
                }
            ]
        },
        WEB,
        e1,
    )
    fake.on(
        "acm",
        "ListCertificates",
        {
            "CertificateSummaryList": [
                {
                    "CertificateArn": f"arn:aws:acm:{e1}:{WEB}:certificate/1",
                    "DomainName": "www.example.com",
                    "KeyAlgorithm": "RSA_2048",
                    "InUse": True,
                    "Type": "AMAZON_ISSUED",
                    "Status": "ISSUED",
                },
                {
                    "CertificateArn": f"arn:aws:acm:{e1}:{WEB}:certificate/2",
                    "DomainName": "auth.example.com",
                    "KeyAlgorithm": "EC_prime256v1",
                    "InUse": True,
                    "Type": "AMAZON_ISSUED",
                    "Status": "ISSUED",
                },
            ]
        },
        WEB,
        e1,
    )

    # ---------------- security-tooling --------------------------------------------------------
    fake.on(
        "acm-pca",
        "ListCertificateAuthorities",
        {
            "CertificateAuthorities": [
                {
                    "Arn": f"arn:aws:acm-pca:{e1}:{SECURITY}:certificate-authority/11111111-root",
                    "Type": "ROOT",
                    "Status": "ACTIVE",
                    "CertificateAuthorityConfiguration": {
                        "KeyAlgorithm": "RSA_4096",
                        "SigningAlgorithm": "SHA512WITHRSA",
                        "Subject": {"CommonName": "Example Corp Root CA G1"},
                    },
                },
                {
                    "Arn": f"arn:aws:acm-pca:{e1}:{SECURITY}:certificate-authority/22222222-pq",
                    "Type": "ROOT",
                    "Status": "ACTIVE",
                    "CertificateAuthorityConfiguration": {
                        "KeyAlgorithm": "ML_DSA_65",
                        "SigningAlgorithm": "ML_DSA_65",
                        "Subject": {"CommonName": "Example Corp PQ Root CA G2"},
                    },
                },
            ]
        },
        SECURITY,
        e1,
    )
    fake.on(
        "acm-pca",
        "DescribeCertificateAuthority",
        {
            "CertificateAuthority": {
                "Arn": "x",
                "CertificateAuthorityConfiguration": {
                    "KeyAlgorithm": "RSA_4096",
                    "SigningAlgorithm": "SHA512WITHRSA",
                    "Subject": {},
                },
            }
        },
        SECURITY,
        e1,
    )
    fake.on(
        "rolesanywhere",
        "ListTrustAnchors",
        {
            "trustAnchors": [
                {
                    "trustAnchorId": "ta-1",
                    "trustAnchorArn": f"arn:aws:rolesanywhere:{e1}:{SECURITY}:trust-anchor/ta-1",
                    "name": "onprem-workloads",
                    "enabled": True,
                    "source": {
                        "sourceType": "AWS_ACM_PCA",
                        "sourceData": {
                            "acmPcaArn": f"arn:aws:acm-pca:{e1}:{SECURITY}:certificate-authority/11111111-root"
                        },
                    },
                }
            ]
        },
        SECURITY,
        e1,
    )

    # ---------------- web-dev (eu-west-1) -------------------------------------------------------
    _elb(
        fake,
        WEBDEV,
        w1,
        [
            ("web-dev-alb", "application", [(443, "HTTPS", "ELBSecurityPolicy-TLS13-1-0-PQ-2025-09")]),
        ],
    )
    fake.on(
        "iot",
        "ListDomainConfigurations",
        {
            "domainConfigurations": [
                {
                    "domainConfigurationName": "devices-mqtt",
                    "serviceType": "DATA",
                    "domainConfigurationArn": f"arn:aws:iot:{w1}:{WEBDEV}:domainconfiguration/devices-mqtt/abc",
                }
            ]
        },
        WEBDEV,
        w1,
    )
    fake.on(
        "iot",
        "DescribeDomainConfiguration",
        {
            "domainConfigurationName": "devices-mqtt",
            "domainConfigurationArn": f"arn:aws:iot:{w1}:{WEBDEV}:domainconfiguration/devices-mqtt/abc",
            "domainName": "mqtt.dev.example.com",
            "domainConfigurationStatus": "ENABLED",
            "tlsConfig": {"securityPolicy": "IoTSecurityPolicy_TLS12_1_0_2016_01"},
        },
        WEBDEV,
        w1,
    )
    fake.on(
        "kafka",
        "ListClustersV2",
        {
            "ClusterInfoList": [
                {
                    "ClusterArn": f"arn:aws:kafka:{w1}:{WEBDEV}:cluster/clickstream/1",
                    "ClusterName": "clickstream",
                    "ClusterType": "PROVISIONED",
                    "Provisioned": {
                        "EncryptionInfo": {"EncryptionInTransit": {"ClientBroker": "TLS_PLAINTEXT", "InCluster": True}}
                    },
                }
            ]
        },
        WEBDEV,
        w1,
    )
    fake.on(
        "lightsail",
        "GetLoadBalancers",
        {
            "loadBalancers": [
                {
                    "name": "promo-site-lb",
                    "arn": f"arn:aws:lightsail:{w1}:{WEBDEV}:LoadBalancer/1",
                    "tlsPolicyName": "TLS-2016-08",
                    "tlsCertificateSummaries": [{"name": "promo-cert", "isAttached": True}],
                }
            ]
        },
        WEBDEV,
        w1,
    )
    fake.on(
        "lightsail",
        "GetLoadBalancerTlsPolicies",
        {
            "tlsPolicies": [
                {"name": "TLS-2016-08", "isDefault": True, "protocols": ["TLSv1", "TLSv1.1", "TLSv1.2"]},
                {"name": "TLS-FS-Res-1-2-2019-08", "isDefault": False, "protocols": ["TLSv1.2"]},
            ]
        },
        WEBDEV,
        w1,
    )
    fake.on(
        "ec2",
        "DescribeKeyPairs",
        {
            "KeyPairs": [
                {"KeyName": "dev-bastion", "KeyPairId": "key-0123456789abcdef0", "KeyType": "rsa"},
                {"KeyName": "ci-runner", "KeyPairId": "key-0fedcba987654321f", "KeyType": "ed25519"},
            ]
        },
        WEBDEV,
        w1,
    )

    # ---------------- management -------------------------------------------------------------
    old_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    fake.on(
        "iam",
        "ListServerCertificates",
        {
            "ServerCertificateMetadataList": [
                {
                    "Path": "/cloudfront/",
                    "ServerCertificateName": "legacy-wildcard-2025",
                    "ServerCertificateId": "ASCAEXAMPLE",
                    "Arn": f"arn:aws:iam::{MGMT}:server-certificate/cloudfront/legacy-wildcard-2025",
                    "UploadDate": NOW - timedelta(days=400),
                    "Expiration": NOW + timedelta(days=30),
                }
            ]
        },
        MGMT,
    )
    fake.on(
        "iam",
        "GetServerCertificate",
        {
            "ServerCertificate": {
                "ServerCertificateMetadata": {
                    "Path": "/",
                    "ServerCertificateName": "x",
                    "ServerCertificateId": "x",
                    "Arn": "x",
                },
                "CertificateBody": _self_signed("*.example.com", old_key),
            }
        },
        MGMT,
    )
    return fake
