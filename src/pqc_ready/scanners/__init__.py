"""Registry of all service scanners, in report order."""

from __future__ import annotations

from pqc_ready.scanners.apigateway import ApiGatewayScanner
from pqc_ready.scanners.base import ScanContext, Scanner
from pqc_ready.scanners.cloudfront import CloudFrontScanner
from pqc_ready.scanners.crypto import (
    AcmScanner,
    Ec2KeyPairScanner,
    IamServerCertScanner,
    KmsScanner,
    PrivateCaScanner,
    RolesAnywhereScanner,
)
from pqc_ready.scanners.elb import ClassicElbScanner, Elbv2Scanner
from pqc_ready.scanners.endpoints import (
    CognitoScanner,
    IotScanner,
    LightsailScanner,
    MskScanner,
    OpenSearchScanner,
)
from pqc_ready.scanners.rds import RdsScanner
from pqc_ready.scanners.transfer import TransferScanner
from pqc_ready.scanners.vpn import VpnScanner

ALL_SCANNERS: list[type[Scanner]] = [
    # TLS / SSH / IKE endpoints
    Elbv2Scanner,
    ClassicElbScanner,
    ApiGatewayScanner,
    CloudFrontScanner,
    TransferScanner,
    VpnScanner,
    OpenSearchScanner,
    CognitoScanner,
    IotScanner,
    LightsailScanner,
    MskScanner,
    RdsScanner,
    # crypto asset inventory
    KmsScanner,
    PrivateCaScanner,
    RolesAnywhereScanner,
    AcmScanner,
    IamServerCertScanner,
    Ec2KeyPairScanner,
]

SCANNERS: dict[str, type[Scanner]] = {s.name: s for s in ALL_SCANNERS}

__all__ = ["ALL_SCANNERS", "SCANNERS", "ScanContext", "Scanner"]
