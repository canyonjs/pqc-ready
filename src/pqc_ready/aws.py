"""Credentials, cross-account role assumption and thread-safe client handling."""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import boto3
import botocore.session
from botocore.config import Config
from botocore.credentials import RefreshableCredentials
from botocore.exceptions import BotoCoreError, ClientError

from pqc_ready import __version__

USER_AGENT = f"pqc-ready/{__version__}"

BOTO_CONFIG = Config(
    retries={"mode": "adaptive", "max_attempts": 10},
    user_agent_extra=USER_AGENT,
    connect_timeout=10,
    read_timeout=60,
)

# Region used for global services (IAM, CloudFront, Organizations, STS) per partition.
GLOBAL_REGION = {
    "aws": "us-east-1",
    "aws-us-gov": "us-gov-west-1",
    "aws-cn": "cn-northwest-1",
}

ACCESS_DENIED_CODES = {
    "AccessDenied",
    "AccessDeniedException",
    "UnauthorizedOperation",
    "AuthorizationError",
    "AuthorizationErrorException",
    "Forbidden",
    "ForbiddenException",
}

# Errors meaning "this service/region isn't usable for this account" - skipped silently.
SKIP_CODES = {
    "UnrecognizedClientException",
    "InvalidClientTokenId",
    "OptInRequired",
    "SubscriptionRequiredException",
    "InvalidAction",
    "UnsupportedOperation",
    "UnsupportedOperationException",
    "NotSignedUp",
    "UnknownOperationException",
}

SessionFactory = Callable[..., boto3.Session]


def error_code(exc: BaseException) -> str:
    if isinstance(exc, ClientError):
        return exc.response.get("Error", {}).get("Code", "ClientError")
    return type(exc).__name__


def is_skippable(exc: BaseException) -> bool:
    from botocore.exceptions import EndpointConnectionError, UnknownEndpointError

    if isinstance(exc, (EndpointConnectionError, UnknownEndpointError)):
        return True
    return isinstance(exc, ClientError) and error_code(exc) in SKIP_CODES


class AccountSession:
    """A boto3 session for one account plus a thread-safe client cache.

    boto3 sessions are not thread-safe but the clients they create are, so client
    creation is serialised behind a lock and clients are then shared by workers.
    """

    def __init__(self, account_id: str, session: boto3.Session, partition: str):
        self.account_id = account_id
        self.session = session
        self.partition = partition
        self._clients: dict[tuple[str, str], Any] = {}
        self._lock = threading.Lock()

    @property
    def global_region(self) -> str:
        return GLOBAL_REGION.get(self.partition, "us-east-1")

    def client(self, service: str, region: str | None = None) -> Any:
        region = region or self.global_region
        key = (service, region)
        with self._lock:
            if key not in self._clients:
                self._clients[key] = self.session.client(service, region_name=region, config=BOTO_CONFIG)
            return self._clients[key]

    def available_regions(self, service: str) -> set[str]:
        with self._lock:
            return set(self.session.get_available_regions(service, partition_name=self.partition))


@dataclass
class CallerIdentity:
    account_id: str
    arn: str

    @property
    def partition(self) -> str:
        return self.arn.split(":")[1]


class SessionProvider:
    """Hands out sessions for the caller account and assumed roles in other accounts."""

    def __init__(
        self,
        profile: str | None = None,
        role_name: str = "OrganizationAccountAccessRole",
        external_id: str | None = None,
        session_name: str = "pqc-ready",
        base_session: boto3.Session | None = None,
        session_factory: SessionFactory | None = None,
    ):
        self._session_factory = session_factory or boto3.Session
        self.base_session = base_session or self._session_factory(profile_name=profile)
        self.role_name = role_name
        self.external_id = external_id
        self.session_name = session_name
        self._lock = threading.Lock()
        sts = self.base_session.client("sts", region_name=self._sts_region(), config=BOTO_CONFIG)
        ident = sts.get_caller_identity()
        self.caller = CallerIdentity(account_id=ident["Account"], arn=ident["Arn"])

    def _sts_region(self) -> str:
        return self.base_session.region_name or "us-east-1"

    @property
    def partition(self) -> str:
        return self.caller.partition

    def role_arn(self, account_id: str, role_name: str | None = None) -> str:
        return f"arn:{self.partition}:iam::{account_id}:role/{role_name or self.role_name}"

    def account_session(self, account_id: str) -> AccountSession:
        """Session for `account_id`: caller credentials if it is the caller account, else AssumeRole."""
        if account_id == self.caller.account_id:
            return AccountSession(account_id, self.base_session, self.partition)
        session = self.assume_role(self.role_arn(account_id))
        return AccountSession(account_id, session, self.partition)

    def assume_role(self, role_arn: str) -> boto3.Session:
        """Create a session whose credentials are refreshed automatically (role chaining caps at 1h)."""
        with self._lock:
            sts = self.base_session.client(
                "sts",
                region_name=GLOBAL_REGION.get(self.partition, "us-east-1"),
                config=BOTO_CONFIG,
            )
        kwargs: dict[str, Any] = {"RoleArn": role_arn, "RoleSessionName": self.session_name}
        if self.external_id:
            kwargs["ExternalId"] = self.external_id

        def refresh() -> dict[str, str]:
            creds = sts.assume_role(**kwargs)["Credentials"]
            return {
                "access_key": creds["AccessKeyId"],
                "secret_key": creds["SecretAccessKey"],
                "token": creds["SessionToken"],
                "expiry_time": creds["Expiration"].isoformat(),
            }

        credentials = RefreshableCredentials.create_from_metadata(
            metadata=refresh(), refresh_using=refresh, method="sts-assume-role"
        )
        with self._lock:
            bc_session = botocore.session.get_session()
            bc_session._credentials = credentials
            return self._session_factory(botocore_session=bc_session)


__all__ = [
    "ACCESS_DENIED_CODES",
    "AccountSession",
    "BotoCoreError",
    "ClientError",
    "SessionProvider",
    "error_code",
    "is_skippable",
]
