"""Target resolution (account / OU / org), cross-account role assumption and the CLI end to end."""

import json

import pytest
from typer.testing import CliRunner

from pqc_ready import cli
from pqc_ready.aws import SessionProvider
from pqc_ready.engine import ScanOptions, run_scan
from pqc_ready.targets import TargetError, TargetSpec, resolve_targets
from scripts.demo_org import MGMT, PAYMENTS, SANDBOX, SECURITY, WEB, WEBDEV, build_demo


@pytest.fixture
def demo():
    return build_demo()


def provider(fake, **kw):
    return SessionProvider(session_factory=fake, **kw)


def test_current_account(demo):
    accts = resolve_targets(provider(demo), TargetSpec())
    assert [(a.id, a.name) for a in accts] == [(MGMT, "example-management")]


def test_org_lists_active_accounts_with_ou_paths(demo):
    accts = {a.id: a for a in resolve_targets(provider(demo), TargetSpec(org=True, exclude=[SECURITY]))}
    assert set(accts) == {MGMT, PAYMENTS, WEB, WEBDEV, SANDBOX}
    assert accts[PAYMENTS].ou == "Workloads/Prod" and accts[MGMT].ou == "Root"


def test_ou_recursion(demo):
    ids = {a.id for a in resolve_targets(provider(demo), TargetSpec(ous=["ou-ex12-workload1"]))}
    assert ids == {PAYMENTS, WEB, WEBDEV}
    prod = resolve_targets(provider(demo), TargetSpec(ous=["ou-ex12-prod00001"], recursive=False))
    assert {a.id for a in prod} == {PAYMENTS, WEB}


def test_ou_no_recursion_empty_raises(demo):
    with pytest.raises(TargetError):
        resolve_targets(provider(demo), TargetSpec(ous=["ou-ex12-workload1"], recursive=False))


def test_invalid_ids(demo):
    with pytest.raises(TargetError):
        resolve_targets(provider(demo), TargetSpec(accounts=["12345"]))
    with pytest.raises(TargetError):
        resolve_targets(provider(demo), TargetSpec(ous=["ou-bad"]))


def test_org_listing_denied_gives_actionable_error(demo):
    demo.deny("organizations", "ListAccounts", account=MGMT, code="AWSOrganizationsNotInUseException")
    with pytest.raises(TargetError, match="management account"):
        resolve_targets(provider(demo), TargetSpec(org=True))


def test_assume_role_uses_partition_role_and_external_id(demo):
    p = provider(demo, role_name="PQCReadyScannerRole", external_id="ext-123")
    accts = resolve_targets(p, TargetSpec(accounts=[PAYMENTS, MGMT]))
    result = run_scan(p, accts, ScanOptions(services=["kms"], regions=["us-east-1"]))
    calls = demo.calls_for("sts", "AssumeRole")
    assert {c[2]["RoleArn"] for c in calls} == {f"arn:aws:iam::{PAYMENTS}:role/PQCReadyScannerRole"}
    assert all(c[2]["ExternalId"] == "ext-123" for c in calls)
    # KMS calls for PAYMENTS were made with PAYMENTS credentials; MGMT used caller creds directly
    assert {c[0] for c in demo.calls_for("kms", "ListKeys")} == {PAYMENTS, MGMT}
    assert sorted(result.scanned_accounts) == sorted([MGMT, PAYMENTS])


def test_engine_reports_inaccessible_accounts_and_service_errors(demo):
    demo.deny("rds", "DescribeDBClusters", account=PAYMENTS)
    p = provider(demo)
    accts = resolve_targets(p, TargetSpec(org=True))
    result = run_scan(p, accts, ScanOptions(services=["rds", "cloudfront"]))
    codes = {(e.account_id, e.service, e.code) for e in result.errors}
    assert (SANDBOX, "sts", "AccessDenied") in codes
    assert (PAYMENTS, "rds", "AccessDeniedException") in {(a, s, c) for a, s, c in codes}
    assert SANDBOX not in result.scanned_accounts
    assert all(f.region == "global" for f in result.findings if f.service == "cloudfront")
    assert result.regions == ["eu-west-1", "us-east-1"]


runner = CliRunner()


def invoke(demo, *args):
    cli.SESSION_FACTORY = demo
    try:
        return runner.invoke(cli.app, list(args))
    finally:
        cli.SESSION_FACTORY = None


def test_cli_json_output_and_files(demo, tmp_path):
    out_html, out_csv, out_md = tmp_path / "r.html", tmp_path / "r.csv", tmp_path / "r.md"
    res = invoke(demo, "scan", "--org", "-q", "-f", "json", "-o", str(out_html), "-o", str(out_csv), "-o", str(out_md))
    assert res.exit_code == 0, res.output
    data = json.loads(res.stdout[res.stdout.index("{") : res.stdout.rindex("}") + 1])
    assert data["summary"]["FAIL"] > 0 and data["summary"]["errors"] == 1
    services = {f["service"] for f in data["findings"]}
    assert {
        "elbv2",
        "elb",
        "apigateway",
        "cloudfront",
        "transfer",
        "vpn",
        "rds",
        "kms",
        "acm-pca",
        "msk",
        "iot",
        "lightsail",
        "cognito",
        "opensearch",
        "rolesanywhere",
        "acm",
        "iam",
        "ec2",
    } <= services
    assert '<script id="data"' in out_html.read_text()
    assert out_csv.read_text().startswith("account_id,")
    assert "| Status |" in out_md.read_text()


def test_cli_fail_on_and_filters(demo):
    res = invoke(demo, "scan", "-a", PAYMENTS, "-s", "elbv2", "-r", "us-east-1", "-q", "--fail-on", "fail")
    assert res.exit_code == 1  # payments-mtls-nlb is not PQ-ready
    res = invoke(demo, "scan", "-a", PAYMENTS, "-s", "kms", "-r", "us-east-1", "-q", "--fail-on", "fail")
    assert res.exit_code == 0  # KMS only produces WARN
    res = invoke(demo, "scan", "-a", PAYMENTS, "-s", "kms", "-r", "us-east-1", "-q", "--fail-on", "warn")
    assert res.exit_code == 1
    res = invoke(demo, "scan", "-a", PAYMENTS, "-s", "elbv2", "-c", "legacy-tls", "-q", "-f", "json")
    data = json.loads(res.stdout[res.stdout.index("{") : res.stdout.rindex("}") + 1])
    assert {f["check"] for f in data["findings"]} == {"legacy-tls"}


def test_cli_usage_errors(demo):
    assert invoke(demo, "scan", "-s", "nope").exit_code == 2
    assert invoke(demo, "scan", "-o", "report.txt").exit_code == 2
    assert invoke(demo, "scan", "--ou", "ou-bad").exit_code == 2


def test_cli_table_output(demo):
    res = invoke(demo, "scan", "--ou", "ou-ex12-prod00001", "-q", "--no-color")
    assert res.exit_code == 0, res.output
    assert "Post-Quantum Readiness Report" in res.stdout
    assert "Readiness by account" in res.stdout


def test_cli_misc_commands():
    assert runner.invoke(cli.app, ["checks"]).exit_code == 0
    assert (
        "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
        in runner.invoke(cli.app, ["policies", "elbv2"], env={"COLUMNS": "220"}).stdout
    )
    policy = json.loads(runner.invoke(cli.app, ["iam-policy", "--org"]).stdout)
    actions = policy["Statement"][0]["Action"]
    assert "elasticloadbalancing:DescribeSSLPolicies" in actions and "es:DescribeDomains" in actions
    assert runner.invoke(cli.app, ["--version"]).stdout.startswith("pqc-ready ")


def test_member_role_template_is_current_and_permissions_complete():
    from pathlib import Path

    from pqc_ready.permissions import SCANNER_ACTIONS, member_role_template
    from pqc_ready.scanners import SCANNERS

    assert set(SCANNER_ACTIONS) == set(SCANNERS)
    committed = (Path(__file__).parents[1] / "deploy" / "pqc-ready-member-role.yaml").read_text()
    assert committed == member_role_template(list(SCANNERS)), "run: pqc-ready iam-policy --cloudformation > deploy/..."
    policy = json.loads(runner.invoke(cli.app, ["iam-policy", "--assume-role", "PQCReadyScannerRole"]).stdout)
    assert policy["Statement"][-1]["Resource"] == "arn:*:iam::*:role/PQCReadyScannerRole"
