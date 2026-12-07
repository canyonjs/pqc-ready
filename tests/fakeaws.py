"""Offline fake AWS for tests and the README demo.

The code under test uses real boto3 clients, so request parameters are validated against the
botocore service models. The HTTP call is short-circuited on botocore's `before-call` event
and answered from per-account / per-region fixtures registered with `FakeAWS.on()`.

Each account is identified by its access key (`AK<account-id>`). `sts:AssumeRole` returns
keys for the target account, so cross-account scanning takes the same code path as on AWS.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import boto3
import botocore.session
from botocore.awsrequest import AWSResponse

Response = dict | Callable[[dict], dict]


class FakeError(Exception):
    def __init__(self, code: str, message: str = "", status: int = 400):
        self.code, self.message, self.status = code, message or code, status


class FakeAWS:
    def __init__(self, caller_account: str = "111111111111", caller_arn: str | None = None):
        self.caller_account = caller_account
        self.caller_arn = caller_arn or f"arn:aws:iam::{caller_account}:user/scanner"
        self._routes: dict[tuple[str | None, str | None, str, str], Response] = {}
        self.denied_roles: set[str] = set()
        self.calls: list[tuple[str, str, str, str, dict]] = []
        self._lock = threading.Lock()

    # -- fixture registration --------------------------------------------------------------
    def on(
        self, service: str, operation: str, response: Response, account: str | None = None, region: str | None = None
    ) -> FakeAWS:
        """Answer `service:operation` (e.g. "elbv2", "DescribeLoadBalancers").

        `response` is a dict, or a callable taking the request params; raise FakeError for errors.
        """
        self._routes[(account, region, service, operation)] = response
        return self

    def deny(
        self,
        service: str,
        operation: str,
        account: str | None = None,
        region: str | None = None,
        code: str = "AccessDeniedException",
    ) -> FakeAWS:
        def raiser(_params: dict) -> dict:
            raise FakeError(code, f"User is not authorized to perform {service}:{operation}")

        return self.on(service, operation, raiser, account, region)

    # -- session factory -------------------------------------------------------------------
    def session(self, **kwargs: Any) -> boto3.Session:
        bs: botocore.session.Session = kwargs.get("botocore_session") or botocore.session.get_session()
        if kwargs.get("botocore_session") is None:
            bs.set_credentials(f"AK{self.caller_account}", "fake-secret", "fake-token")
        bs.register("before-parameter-build", self._capture)
        bs.register("before-call", self._route)
        return boto3.Session(botocore_session=bs, region_name="us-east-1")

    __call__ = session  # usable directly as a SessionFactory

    @staticmethod
    def _capture(params: dict, context: dict, **_: Any) -> None:
        context["fake_params"] = dict(params)

    def _route(self, model: Any, params: dict, request_signer: Any, context: dict, **_: Any):
        service = model.service_model.service_name
        op = model.name
        region = context.get("client_region") or "us-east-1"
        account = request_signer._credentials.access_key[2:]  # noqa: SLF001
        req = context.get("fake_params", {})
        with self._lock:
            self.calls.append((account, region, service, op, req))
        try:
            body = self._dispatch(account, region, service, op, req)
            body.setdefault("ResponseMetadata", {"HTTPStatusCode": 200, "RequestId": "fake"})
            return AWSResponse("https://fake", 200, {}, None), body
        except FakeError as err:
            body = {
                "Error": {"Code": err.code, "Message": err.message},
                "ResponseMetadata": {"HTTPStatusCode": err.status, "RequestId": "fake"},
            }
            return AWSResponse("https://fake", err.status, {}, None), body

    def _dispatch(self, account: str, region: str, service: str, op: str, req: dict) -> dict:
        if service == "sts" and op == "GetCallerIdentity":
            arn = (
                self.caller_arn
                if account == self.caller_account
                else (f"arn:aws:sts::{account}:assumed-role/role/pqc-ready")
            )
            return {"Account": account, "Arn": arn, "UserId": "AIDFAKE"}
        if service == "sts" and op == "AssumeRole":
            role = req["RoleArn"]
            if role in self.denied_roles:
                raise FakeError("AccessDenied", f"User is not authorized to perform: sts:AssumeRole on {role}", 403)
            target = role.split(":")[4]
            return {
                "Credentials": {
                    "AccessKeyId": f"AK{target}",
                    "SecretAccessKey": "fake",
                    "SessionToken": "fake",
                    "Expiration": datetime.now(UTC) + timedelta(hours=1),
                },
                "AssumedRoleUser": {"Arn": f"arn:aws:sts::{target}:assumed-role/x/pqc-ready", "AssumedRoleId": "X"},
            }
        for key in (
            (account, region, service, op),
            (account, None, service, op),
            (None, region, service, op),
            (None, None, service, op),
        ):
            if key in self._routes:
                r = self._routes[key]
                return dict(r(req)) if callable(r) else dict(r)
        if service == "ec2" and op == "DescribeRegions":
            return {"Regions": [{"RegionName": "us-east-1"}]}
        return {}

    def calls_for(self, service: str, op: str) -> list[tuple[str, str, dict]]:
        return [(a, r, p) for a, r, s, o, p in self.calls if s == service and o == op]
