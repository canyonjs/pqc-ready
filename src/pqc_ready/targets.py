"""Resolve what to scan: the caller account, explicit accounts, OUs or the whole organization."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from botocore.exceptions import ClientError

from pqc_ready.aws import BOTO_CONFIG, GLOBAL_REGION, SessionProvider
from pqc_ready.models import Account

ACCOUNT_RE = re.compile(r"^\d{12}$")
OU_RE = re.compile(r"^(ou-[0-9a-z]{4,32}-[a-z0-9]{8,32}|r-[0-9a-z]{4,32})$")


class TargetError(Exception):
    """Raised when targets cannot be resolved (bad IDs, no Organizations access...)."""


@dataclass
class TargetSpec:
    accounts: list[str] = field(default_factory=list)
    ous: list[str] = field(default_factory=list)
    org: bool = False
    exclude: list[str] = field(default_factory=list)
    recursive: bool = True
    org_role_arn: str | None = None

    def validate(self) -> None:
        for a in self.accounts + self.exclude:
            if not ACCOUNT_RE.match(a):
                raise TargetError(f"Invalid AWS account ID: {a!r} (expected 12 digits)")
        for ou in self.ous:
            if not OU_RE.match(ou):
                raise TargetError(f"Invalid OU or root ID: {ou!r} (expected ou-xxxx-xxxxxxxx or r-xxxx)")

    @property
    def mode(self) -> str:
        if self.org:
            return "organization"
        if self.ous:
            return "organizational-units"
        if self.accounts:
            return "accounts"
        return "current-account"


def _is_active(acct: dict) -> bool:
    # Organizations replaced `Status` with `State` in 2025; accept either.
    state = acct.get("State") or acct.get("Status")
    return state in (None, "ACTIVE")


class OrgClient:
    def __init__(self, provider: SessionProvider, org_role_arn: str | None = None):
        session = provider.assume_role(org_role_arn) if org_role_arn else provider.base_session
        self.client = session.client(
            "organizations",
            region_name=GLOBAL_REGION.get(provider.partition, "us-east-1"),
            config=BOTO_CONFIG,
        )

    def all_accounts(self) -> list[Account]:
        """Every active account; OU paths are filled in by walking the tree from the root."""
        out = []
        for page in self.client.get_paginator("list_accounts").paginate():
            for a in page["Accounts"]:
                if _is_active(a):
                    out.append(Account(id=a["Id"], name=a.get("Name"), email=a.get("Email")))
        try:
            paths: dict[str, str] = {}
            for root in self.client.list_roots().get("Roots", []):
                for a in self.accounts_in_ou(root["Id"], True, "Root"):
                    paths[a.id] = a.ou or ""
            for a in out:
                a.ou = paths.get(a.id)
        except ClientError:
            pass  # OU paths are cosmetic
        return out

    def ou_name(self, ou_id: str) -> str:
        if ou_id.startswith("r-"):
            return "Root"
        try:
            return self.client.describe_organizational_unit(OrganizationalUnitId=ou_id)["OrganizationalUnit"]["Name"]
        except ClientError:
            return ou_id

    def accounts_in_ou(self, ou_id: str, recursive: bool = True, _path: str | None = None) -> list[Account]:
        path = _path or self.ou_name(ou_id)
        out: list[Account] = []
        for page in self.client.get_paginator("list_accounts_for_parent").paginate(ParentId=ou_id):
            for a in page["Accounts"]:
                if _is_active(a):
                    out.append(Account(id=a["Id"], name=a.get("Name"), email=a.get("Email"), ou=path))
        if recursive:
            pager = self.client.get_paginator("list_organizational_units_for_parent")
            for page in pager.paginate(ParentId=ou_id):
                for child in page["OrganizationalUnits"]:
                    child_path = child["Name"] if path == "Root" else f"{path}/{child['Name']}"
                    out.extend(self.accounts_in_ou(child["Id"], True, child_path))
        return out

    def describe_account(self, account_id: str) -> Account | None:
        try:
            a = self.client.describe_account(AccountId=account_id)["Account"]
            return Account(id=a["Id"], name=a.get("Name"), email=a.get("Email"))
        except ClientError:
            return None


def _account_alias(provider: SessionProvider) -> str | None:
    try:
        iam = provider.base_session.client("iam", config=BOTO_CONFIG)
        aliases = iam.list_account_aliases().get("AccountAliases", [])
        return aliases[0] if aliases else None
    except Exception:  # noqa: BLE001 - alias is cosmetic
        return None


def resolve_targets(provider: SessionProvider, spec: TargetSpec) -> list[Account]:
    """Turn a TargetSpec into a de-duplicated, ordered list of accounts."""
    spec.validate()
    accounts: dict[str, Account] = {}

    if spec.mode == "current-account":
        accounts[provider.caller.account_id] = Account(id=provider.caller.account_id, name=_account_alias(provider))
    else:
        org: OrgClient | None = None

        def org_client() -> OrgClient:
            nonlocal org
            if org is None:
                org = OrgClient(provider, spec.org_role_arn)
            return org

        try:
            if spec.org:
                for a in org_client().all_accounts():
                    accounts.setdefault(a.id, a)
            for ou in spec.ous:
                for a in org_client().accounts_in_ou(ou, spec.recursive):
                    accounts.setdefault(a.id, a)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            raise TargetError(
                f"Could not list accounts from AWS Organizations ({code}). Run from the management "
                "account or a delegated administrator, or pass --org-role-arn. "
                f"Details: {exc.response['Error'].get('Message', '')}"
            ) from exc

        for acct_id in spec.accounts:
            if acct_id not in accounts:
                named = None
                if spec.org or spec.ous or spec.org_role_arn:
                    named = org_client().describe_account(acct_id)
                accounts[acct_id] = named or Account(id=acct_id)

    for ex in spec.exclude:
        accounts.pop(ex, None)
    if not accounts:
        raise TargetError("No active accounts matched the requested targets.")
    return sorted(accounts.values(), key=lambda a: (a.ou or "", a.name or "", a.id))
