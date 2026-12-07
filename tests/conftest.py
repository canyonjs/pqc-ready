from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pqc_ready.aws import SessionProvider  # noqa: E402
from pqc_ready.models import Account  # noqa: E402
from pqc_ready.scanners import SCANNERS, ScanContext  # noqa: E402
from tests.fakeaws import FakeAWS  # noqa: E402

ACCOUNT = "111111111111"


@pytest.fixture
def fake() -> FakeAWS:
    return FakeAWS(caller_account=ACCOUNT)


def run_scanner(fake: FakeAWS, name: str, region: str = "us-east-1", account: str = ACCOUNT):
    """Run one scanner against the fake and return its findings."""
    provider = SessionProvider(session_factory=fake)
    aws = provider.account_session(account)
    ctx = ScanContext(
        Account(id=account, name="test"), region if not SCANNERS[name].global_service else aws.global_region, aws
    )
    return list(SCANNERS[name]().scan(ctx))


def by_check(findings):
    return {(f.resource_name, f.check.value): f for f in findings}
