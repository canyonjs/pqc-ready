# pqc-ready

Post-quantum cryptography (PQC) readiness scanner for AWS. It scans one account, a list of accounts, OUs or the whole AWS Organization with one command.

`pqc-ready` is a command-line port of AWS's [PQC Readiness using AWS Config](https://github.com/aws-samples/sample-PQC-Readiness-using-AWS-Config) sample. It needs no AWS Config, Lambda, SAM or conformance packs. It makes read-only API calls, prints a report, and can write JSON, CSV, Markdown or a self-contained HTML report.

The upstream sample checks ALB/NLB and API Gateway for two things: whether PQ key exchange is enabled, and whether legacy TLS 1.0/1.1 is allowed. pqc-ready runs the same checks on 18 resource families, including every AWS resource where a customer setting decides PQ readiness as of December 2026. It also inventories quantum-vulnerable keys and certificates.

![pqc-ready scanning a whole organization](docs/images/scan-org.png)

> Screenshots in this README come from a synthetic demo organization (`scripts/demo_org.py`). The account IDs, names and domains are made up, and the real CLI renders them against an offline fake AWS. See [Development](#development).

## Contents

1. [Quick start](#quick-start)
2. [Choosing what to scan](#choosing-what-to-scan): single account, multiple accounts, OUs, the whole org
3. [Multi-account setup](#multi-account-setup): IAM role and StackSet
4. [Reports and CI](#reports-and-ci)
5. [What is checked](#what-is-checked): checks, statuses, tiers
6. [Coverage](#coverage): every scanner and how it decides
7. [Policy reference](#policy-reference)
8. [Differences from the AWS Config sample](#differences-from-the-aws-config-sample)
9. [Not covered and caveats](#not-covered-and-caveats)
10. [How it works](#how-it-works)
11. [Development](#development)
12. [References](#references)

## Quick start

Requirements: Python 3.12+, [uv](https://docs.astral.sh/uv/), and AWS credentials. `aws login`, `aws sso login`, profiles, environment variables and instance roles all work.

```bash
git clone https://github.com/canyonjs/pqc-ready.git && cd pqc-ready
uv sync

uv run pqc-ready scan                     # the account your credentials belong to, all enabled regions
uv run pqc-ready scan --profile prod      # a specific AWS CLI profile
```

To install it as a standalone tool on your `PATH`:

```bash
uv tool install .        # from the repo checkout
pqc-ready --help
```

Other commands:

| Command | What it does |
|---|---|
| `pqc-ready scan` | Run the scan (all options below) |
| `pqc-ready checks` | List scanners, the resource types they cover, and their checks |
| `pqc-ready policies [service]` | Show the built-in TLS policy catalog: PQ support, tier, TLS versions |
| `pqc-ready iam-policy` | Print the least-privilege IAM policy, or a member-account role template (`--cloudformation`) |

## Choosing what to scan

| Scope | Command | How accounts are reached |
|---|---|---|
| Current account | `pqc-ready scan` | Your current credentials |
| Specific accounts | `pqc-ready scan -a 111111111111 -a 222222222222` (or `-a 111…,222…`) | `sts:AssumeRole` into `--role-name` in each account |
| One or more OUs | `pqc-ready scan --ou ou-ab12-cdef3456 [--ou …]` | Every active account under the OU, recursively. Add `--no-recurse` for direct children only. A root ID (`r-xxxx`) also works |
| Whole organization | `pqc-ready scan --org` | Every active account in AWS Organizations |

Options that apply to every scope:

```bash
--exclude-account 333333333333          # skip accounts (repeatable)
--role-name PQCReadyScannerRole         # role assumed in target accounts (default: OrganizationAccountAccessRole)
--external-id <id>                      # if the role's trust policy requires one
--org-role-arn arn:aws:iam::<mgmt>:role/OrgReader   # run from a non-management account; list the org via this role
--region us-east-1,eu-west-1            # default: every region enabled in each account
--service elbv2,apigateway              # only some scanners (see `pqc-ready checks`)
--exclude-service ec2,acm               # ... or skip some
--check pqc-kex                         # only some checks: pqc-kex, legacy-tls, weak-crypto, qv-key
--max-workers 32                        # parallel API workers (default 16)
```

How each scope behaves:

- The caller's own account is scanned with your existing credentials, without assuming a role, so `--org` from the management account also scans the management account.
- `--org` and `--ou` call AWS Organizations. Run them from the management account or a delegated administrator, or pass `--org-role-arn`. OU paths such as `Workloads/Prod` appear in the report.
- An account whose role is missing or denied is reported under "Scan errors" and the scan continues. A service that isn't available in a region is skipped silently.
- Assumed-role credentials refresh automatically. Role chaining caps sessions at one hour, so long organization scans would otherwise stop part-way.

![scan help](docs/images/scan-help.png)

## Multi-account setup

`--account`, `--ou` and `--org` need a read-only role in every member account and permissions for the identity that runs the scan.

### Member-account role

`deploy/pqc-ready-member-role.yaml` is a CloudFormation template generated from the same permission map the scanners use. Deploy it to the whole organization with a service-managed StackSet:

```bash
aws cloudformation create-stack-set \
  --stack-set-name pqc-ready-scanner-role \
  --template-body file://deploy/pqc-ready-member-role.yaml \
  --parameters ParameterKey=ScannerAccountId,ParameterValue=<account-that-runs-pqc-ready> \
               ParameterKey=ScannerPrincipalName,ParameterValue=<role-name-that-runs-pqc-ready> \
  --capabilities CAPABILITY_NAMED_IAM \
  --permission-model SERVICE_MANAGED \
  --auto-deployment Enabled=true,RetainStacksOnAccountRemoval=false

aws cloudformation create-stack-instances \
  --stack-set-name pqc-ready-scanner-role \
  --deployment-targets OrganizationalUnitIds=<root-or-ou-id> \
  --regions us-east-1
```

Service-managed StackSets skip the management account. Deploy the template there as a normal stack if you want to scan it through the role, or run pqc-ready from it. You can also skip the template and use `--role-name OrganizationAccountAccessRole`. That role already exists in accounts created by Organizations, but it has administrator access.

### Scanner permissions

Generate the policy for the identity that runs the scan:

```bash
pqc-ready iam-policy --org --assume-role PQCReadyScannerRole > scanner-policy.json
```

This combines the read-only actions for the caller's own account, the Organizations listing calls, and `sts:AssumeRole` on the member role. Drop `--org` if you only use `--account`.

Then run the scan:

```bash
pqc-ready scan --org --role-name PQCReadyScannerRole -o pqc-report.html
```

## Reports and CI

| Flag | Effect |
|---|---|
| `-f table` (default) | Rich terminal report: headline, per-service and per-account roll-ups, findings with recommendations. Below 120 columns it switches to a compact layout |
| `-f json` / `csv` / `markdown` / `html` | Print that format to stdout instead |
| `-o report.html -o report.json …` | Also write files; the format comes from the extension (`.json .csv .md .html`). Repeatable |
| `--show issues\|fail\|all\|none` | Which rows the terminal table shows (default FAIL+WARN) |
| `--limit N` | Cap the terminal table (default 200; `0` = no cap). Files always contain everything |
| `--fail-on fail\|warn\|never` | Exit with status 1 when any finding reaches this status. Use it in CI pipelines |

Exit codes: `0` success, `1` the `--fail-on` threshold was met, `2` usage or target error, `3` no usable AWS credentials.

A single account, failures only:

![single account findings](docs/images/scan-account.png)

Only the PQ key-exchange check, across an OU:

![OU scan filtered to pqc-kex](docs/images/scan-ou-pqc.png)

The HTML report is a self-contained file with no external assets. It follows light/dark mode and has status chips, a check filter and free-text search:

![HTML report summary](docs/images/html-report.png)

![HTML report findings](docs/images/html-report-findings.png)

The JSON output (abridged here) is stable and suited to dashboards, Security Lake or ticketing:

```json
{
  "tool": "pqc-ready", "version": "0.1.0",
  "accounts": [{"id": "333333333333", "name": "payments-prod", "ou": "Workloads/Prod", "scanned": true}],
  "summary": {"resources": 39, "findings": 67, "FAIL": 23, "WARN": 9, "PASS": 25, "INFO": 8, "N/A": 2, "errors": 1},
  "findings": [{
    "account_id": "333333333333", "region": "us-east-1", "service": "elbv2",
    "resource_type": "AWS::ElasticLoadBalancingV2::LoadBalancer",
    "resource_id": "arn:aws:elasticloadbalancing:us-east-1:333333333333:loadbalancer/net/payments-mtls-nlb/…",
    "check": "pqc-kex", "status": "FAIL", "severity": "HIGH", "tier": 3,
    "setting": "ELBSecurityPolicy-TLS13-1-2-2021-06",
    "message": "1 of 1 NLB listener(s) are Tier 3 (not PQ-ready) on 8443/TLS: ELBSecurityPolicy-TLS13-1-2-2021-06",
    "recommendation": "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09",
    "details": {"lb_type": "NLB", "listeners": [{"port": 8443, "protocol": "TLS", "tier": 3, "tls_versions": "TLS 1.2-1.3"}]}
  }],
  "errors": [{"account_id": "666666666666", "region": "-", "service": "sts", "code": "AccessDenied", "message": "…"}]
}
```

To run it on a schedule, use cron, EventBridge Scheduler with CodeBuild, or a GitHub Actions job with OIDC credentials:

```bash
pqc-ready scan --org --role-name PQCReadyScannerRole -q -o pqc-report.json -o pqc-report.html --fail-on fail
```

## What is checked

### Checks

| Check | Question | Why it matters |
|---|---|---|
| `pqc-kex` | Does the endpoint negotiate a hybrid post-quantum key exchange (ML-KEM) for TLS, SSH or IKE? | Without it, traffic recorded today can be decrypted later by a quantum computer ("harvest now, decrypt later"). This is the most urgent part of a PQ migration |
| `legacy-tls` | Does the endpoint accept SSLv3, TLS 1.0, TLS 1.1 or plaintext? | These protocols can't carry PQ key exchange and are deprecated (RFC 8996). Same check as upstream's `LEGACY_TLS` rule |
| `weak-crypto` | Are legacy parameters still allowed: IKEv1, 1024/1536-bit MODP groups, SHA-1, non-forward-secret ciphers? | Remove them before or alongside the PQ migration |
| `qv-key` | Which keys and certificates are quantum-vulnerable (RSA, ECC, EdDSA), and does the service offer an ML-DSA or ML-KEM replacement? | This is an inventory. Forging a signature needs a quantum computer at the time of the attack, so signing keys are less urgent. RSA encryption keys and ECDH keys are the exception, because data protected with them can be recorded now and decrypted later |

### Statuses

| Status | Meaning |
|---|---|
| FAIL | Can be fixed now: AWS offers a PQ policy or setting, or a direct migration path (for example Classic ELB to ALB), and it isn't in use. Also used when legacy TLS or plaintext is accepted |
| WARN | Not PQ-ready, and AWS offers no PQ option for this resource yet (IoT Core, MSK, Lightsail LBs, Transfer connectors). Also used for a quantum-vulnerable key where a PQ replacement exists (KMS, Private CA, Roles Anywhere) |
| PASS | PQ-ready, or no legacy protocols |
| INFO | Inventory with nothing actionable yet (ACM certificates, EC2 key pairs, IAM server certificates, CloudFront signing keys) |
| N/A | The resource exists but the check doesn't apply: no TLS listener, or the default endpoint is disabled |

Every finding also has a severity (HIGH / MEDIUM / LOW / INFO), the setting that was evaluated, and a recommendation.

### Tiers (from the upstream sample)

| Tier | Meaning | Example |
|---|---|---|
| 1 | PQ key exchange, TLS 1.3 only | `ELBSecurityPolicy-TLS13-1-3-PQ-2025-09`, CloudFront `TLSv1.3_2025`, VPN with a required ML-KEM round |
| 2 | PQ key exchange, backward compatible (TLS 1.2 clients fall back to classical) | `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`, `SecurityPolicy_TLS13_1_2_PQ_2025_09` |
| 3 | Not PQ-ready | `ELBSecurityPolicy-2016-08`, `TLS_1_2`, `SecurityPolicy_TLS13_1_3_2025_09` (TLS 1.3 but no ML-KEM) |

A policy can be PQ-ready and still fail `legacy-tls`. For example, `ELBSecurityPolicy-TLS13-1-0-PQ-2025-09` is Tier 2 for PQ but still accepts TLS 1.0. Upstream reports it the same way.

## Coverage

`pqc-ready checks` prints the scanners and their checks. The last column gives the PQ option pqc-ready recommends, or "None yet" where AWS has no PQ option for the resource.

| `--service` | Resources | Checks | How it decides | PQ option |
|---|---|---|---|---|
| `elbv2` | ALB & NLB HTTPS/TLS listeners | pqc-kex, legacy-tls | Listener `SslPolicy` against the catalog, refined by live `DescribeSSLPolicies` protocol data so new policies are handled | `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` (13 hybrid policies + 2 CNSA 2.0) |
| `elb` | Classic Load Balancer HTTPS/SSL listeners | pqc-kex, legacy-tls | CLB cannot do PQ, and AWS has no plan to add it. Legacy TLS is read from the negotiation policy's `Protocol-*` attributes, so custom policies work | Migrate to ALB/NLB |
| `apigateway` | REST APIs (regional/private/edge), custom domain names (v1 + v2), HTTP & WebSocket APIs | pqc-kex, legacy-tls | `securityPolicy` + endpoint type. Edge-optimized endpoints inherit CloudFront PQ. Uses AWS defaults when the policy isn't returned (`TLS_1_0` for regional/edge APIs, `TLS_1_2` for private APIs and domains) | `SecurityPolicy_TLS13_1_2_PQ_2025_09`. None yet for HTTP/WebSocket |
| `cloudfront` | Distributions (viewer + origin), signed-URL public keys | pqc-kex, legacy-tls, qv-key | Viewer PQ is on by default. `MinimumProtocolVersion`, the default `*.cloudfront.net` certificate (forces `TLSv1`), `OriginSslProtocols` | Automatic for viewers. None yet for origins |
| `transfer` | SFTP/FTPS servers, SFTP connectors, server host keys | pqc-kex, legacy-tls, weak-crypto, qv-key | Whether `DescribeSecurityPolicy` lists any `mlkem*` KEX. Plaintext FTP; SHA-1/CBC/UMAC-64 algorithms | `TransferSecurityPolicy-2025-03`. None yet for connectors |
| `vpn` | Site-to-Site VPN tunnels | pqc-kex, weak-crypto | `Phase1AdditionalKeyExchanges` with ML-KEM methods 35/36/37 over IKEv2 (RFC 9370). Required = Tier 1, optional = Tier 2. Empty tunnel options = AWS defaults (IKEv1, DH 2, SHA1) | ML-KEM additional key exchange (since Nov 2026) |
| `opensearch` | OpenSearch Service domains | pqc-kex, legacy-tls | `TLSSecurityPolicy`, `EnforceHTTPS` | `Policy-Min-TLS-1-2-FIPS-PQ-2026-10` |
| `cognito` | User pool custom domains | pqc-kex, legacy-tls | `CustomDomainConfig.SecurityPolicy` | `TLS_V1_2_2021` / `TLS_V1_3_2025` |
| `rds` | RDS instances; Aurora, DocumentDB and Neptune clusters | pqc-kex, legacy-tls | Engine version + parameter groups: `ssl_groups`, `rds.force_ssl`, `ssl_min_protocol_version`, `require_secure_transport`, `tls_version`, `rds.tls10/11`, `tls` | PostgreSQL ≥ 18 + `ssl_groups`, RDS MySQL ≥ 8.4.11, Aurora MySQL ≥ 8.4.8, MariaDB ≥ 12.3.3, DocumentDB ≥ 8.0.3 |
| `iot` | IoT Core domain configurations | pqc-kex, legacy-tls, weak-crypto | `tlsConfig.securityPolicy`. AWS-managed default endpoints (`iot:Data-ATS`, …) are only reported where IoT is in use | None yet |
| `lightsail` | Lightsail load balancers & distributions | pqc-kex, legacy-tls | `tlsPolicyName` + `GetLoadBalancerTlsPolicies`; distribution minimum TLS version | None yet |
| `msk` | MSK provisioned & serverless clusters | pqc-kex, legacy-tls | `EncryptionInTransit.ClientBroker` / `InCluster` | None yet |
| `kms` | Customer-managed asymmetric KMS keys | qv-key | `KeySpec` and `KeyUsage`: RSA encryption and ECDH keys are HIGH (harvest now, decrypt later), signing keys MEDIUM, disabled keys LOW. Symmetric/HMAC keys are quantum-safe and not listed | `ML_KEM_768`, `ML_DSA_65` |
| `acm-pca` | Private CAs | qv-key | CA `KeyAlgorithm` (roots are HIGH) | `ML_DSA_*` |
| `rolesanywhere` | IAM Roles Anywhere trust anchors | qv-key | Key algorithm of the anchor (Private CA or certificate bundle) | ML-DSA anchors |
| `acm` | ACM certificates (all key types; the default listing returns only RSA-2048) | qv-key | `KeyAlgorithm`; RSA-1024 is weak even classically | None yet. ACM issues and imports RSA and ECDSA only |
| `iam` | IAM server certificates | qv-key | Parses the certificate | None yet |
| `ec2` | EC2 key pairs | qv-key | `KeyType` (`rsa`, `ed25519`) | None yet |

Elastic Beanstalk environments use ALB/NLB/CLB, so the `elbv2`/`elb` scanners cover them.

## Policy reference

`pqc-ready policies` prints the catalogs used for classification. These were verified against AWS documentation and the botocore service models in December 2026, and unit tests check the catalog against the botocore enums.

![API Gateway policy catalog](docs/images/policies-apigateway.png)

Recommended targets:

| Service | Balanced (recommended) | TLS 1.3 only | FIPS |
|---|---|---|---|
| ALB / NLB | `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` | `ELBSecurityPolicy-TLS13-1-3-PQ-2025-09` | `ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09`; CNSA 2.0 (ALB): `ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07` |
| API Gateway (regional/private) | `SecurityPolicy_TLS13_1_2_PQ_2025_09` | (no PQ TLS 1.3-only policy yet) | `SecurityPolicy_TLS13_1_2_FIPS_PQ_2025_09` |
| API Gateway (edge) | `SecurityPolicy_TLS13_2025_EDGE` (PQ via CloudFront) | same | |
| CloudFront | `TLSv1.2_2021` | `TLSv1.3_2025` | |
| Transfer Family | `TransferSecurityPolicy-2025-03` | | `TransferSecurityPolicy-FIPS-2025-03` |
| OpenSearch | `Policy-Min-TLS-1-2-FIPS-PQ-2026-10` | | same |
| Cognito | `TLS_V1_2_2021` | `TLS_V1_3_2025` | |
| Site-to-Site VPN | IKEv2 + `Phase1AdditionalKeyExchanges` round 1 = 36 (ML-KEM-768), `required` | | |
| RDS / Aurora PostgreSQL 18 | `ssl_groups = X25519MLKEM768:X25519:prime256v1` | | |

Check the defaults. The ALB/NLB console now defaults to a PQ policy, but the CLI, CloudFormation and CDK still default to `ELBSecurityPolicy-2016-08`, which allows TLS 1.0 and is not PQ. Regional and edge REST APIs default to `TLS_1_0`. An API on `TLS_1_0` can't be switched to `TLS_1_2`; move it straight to a `SecurityPolicy_*` policy.

## Differences from the AWS Config sample

| | AWS Config sample | pqc-ready |
|---|---|---|
| Deployment | SAM-deployed Lambdas, Config custom rules and conformance packs, one StackSet per region | None required. Optionally, one read-only IAM role per member account |
| Prerequisite | AWS Config recording the resource types in every account and region | None |
| Evaluation | Continuous, on configuration change | Point in time: run on demand, in CI, or on a schedule |
| Scope | Per account and region where deployed | `--account`, `--ou`, `--org` and any regions, in one run |
| Coverage | ALB/NLB, API Gateway (REST, HTTP, WebSocket) | The 18 scanners listed in [Coverage](#coverage) |
| Output | Config console / Config API | Terminal, JSON, CSV, Markdown, HTML; CI exit codes |

Kept from upstream: the pass/fail PQC and Legacy TLS checks, the Tier 1/2/3 model, the per-listener aggregation for load balancers (a load balancer fails if any listener fails), the FIPS-aware recommendations, and annotation-style messages.

Changed in the ported checks:

- ALB/NLB:
  - Upstream lists 10 PQ policies. AWS documents 13 hybrid PQ policies; the three missing ones are the `Ext0/Ext1/Ext2-FIPS-PQ-2025-09` variants.
  - There are also 2 CNSA 2.0 policies (ALB, Nov 2026). These use pure ML-KEM-1024 with no classical hybrid.
  - TLS versions now come from `DescribeSSLPolicies` at scan time, so future policies are classified correctly without a release.
- API Gateway:
  - All 14 values of the current `SecurityPolicy` enum are catalogued.
  - Custom domain names are evaluated as separate resources on their own policy. Upstream used them only as a fallback for the REST API they map to.
  - Edge-optimized endpoints are reported as PQ-ready via CloudFront, where upstream marked them NOT_APPLICABLE. They are still checked for TLS 1.0/1.1.
  - APIs with the execute-api endpoint disabled are NOT_APPLICABLE.
  - HTTP and WebSocket APIs are still Tier 3, as in upstream.

## Not covered and caveats

- AWS service API endpoints are not checked. KMS, ACM, Secrets Manager, S3, STS and others already negotiate hybrid ML-KEM, but only with a PQ-capable client. That depends on your SDK, CLI and OpenSSL version (for example, boto3 and the AWS CLI need OpenSSL ≥ 3.5) and not on account configuration, so pqc-ready cannot see it. See [AWS SDK PQ TLS support](https://docs.aws.amazon.com/sdkref/latest/guide/pqtls-details.html).
- Services with no customer-controllable TLS setting are not scanned: VPC Lattice, AppSync, ElastiCache, Global Accelerator (TCP/UDP passthrough), App Runner, Client VPN, Amazon MQ. None of them currently offers a PQ option.
- CloudFront-to-origin connections are classical until AWS ships origin PQ. Each distribution carries a note about this, and it does not count as a failure.
- Aurora MySQL version strings (`8.4.mysql_aurora.x`) don't expose the MySQL patch level, so 8.4-compatible clusters are reported as WARN "verify ≥ 8.4.8".
- When an API omits a setting (API Gateway `securityPolicy`, OpenSearch `TLSSecurityPolicy`, empty VPN tunnel options), the documented AWS default is assumed and the finding says so.
- pqc-ready is a point-in-time scanner. Schedule it if you need ongoing monitoring.
- Only read-only API calls are made. A few services charge for API requests above their free tier (for example KMS `DescribeKey`).
- This is a best-effort sample with no warranty. Validate changes in non-production first, and review client compatibility (ELB access logs, `CloudFront-Viewer-TLS-Details`) before removing TLS 1.2 or legacy ciphers.

## How it works

```mermaid
flowchart LR
    A[credentials<br/>profile / aws login / SSO] --> B{targets}
    B -->|current| C[caller account]
    B -->|--account / --ou / --org| D[AWS Organizations<br/>list accounts + OU paths]
    D --> E[sts:AssumeRole per account<br/>auto-refreshing credentials]
    C --> F[ec2:DescribeRegions<br/>enabled regions]
    E --> F
    F --> G[thread pool: account × region × scanner]
    G --> H[18 scanners<br/>read-only Describe/List/Get]
    H --> I[findings + errors]
    I --> J[terminal report]
    I --> K[JSON / CSV / Markdown / HTML]
```

```
src/pqc_ready/
  cli.py            Typer CLI (scan, checks, policies, iam-policy)
  targets.py        account / OU / org resolution
  aws.py            sessions, AssumeRole with refresh, thread-safe client cache
  engine.py         orchestration and error handling
  policies.py       TLS policy catalogs (sources linked in the module docstring)
  keys.py           certificate / public-key algorithm detection (incl. ML-DSA OIDs)
  permissions.py    per-scanner IAM actions -> policy and CloudFormation template
  scanners/         one module per service family
  report/           console, JSON, CSV, Markdown, HTML
```

To add a scanner, subclass `Scanner`, yield `Finding`s, register the class in `scanners/__init__.py`, and list its IAM actions in `permissions.py`. A test fails if a scanner has no permissions entry or if the committed CloudFormation template is out of date.

## Development

```bash
uv sync
uv run pytest -q                        # offline test suite
uv run ruff check src tests scripts && uv run ruff format --check src tests scripts
```

The tests and the demo don't need AWS credentials. `tests/fakeaws.py` short-circuits real boto3 clients at botocore's `before-call` hook, so every request is still validated against the botocore service model: wrong parameter names, types or lengths fail the test. Responses come from per-account and per-region fixtures. `sts:AssumeRole` issues account-specific fake credentials, so the tests also cover cross-account routing.

Try the CLI against the synthetic six-account organization in `scripts/demo_org.py`:

```bash
uv run python scripts/demo.py scan --org
uv run python scripts/demo.py scan --ou ou-ex12-prod00001 -o /tmp/report.html
```

Regenerate the README screenshots:

```bash
uv run --group docs playwright install chromium   # once
uv run --group docs python scripts/screenshots.py
```

After changing scanner permissions, regenerate the member-role template:

```bash
uv run pqc-ready iam-policy --cloudformation > deploy/pqc-ready-member-role.yaml
```

## References

- Upstream: [aws-samples/sample-PQC-Readiness-using-AWS-Config](https://github.com/aws-samples/sample-PQC-Readiness-using-AWS-Config) and the [blog post](https://aws.amazon.com/blogs/security/automating-post-quantum-cryptography-readiness-using-aws-config/)
- [AWS post-quantum cryptography](https://aws.amazon.com/security/post-quantum-cryptography/), [PQ readiness by service](https://aws.amazon.com/security/post-quantum-cryptography/aws-pq-readiness-confidentiality/), [AWS PQC migration plan](https://aws.amazon.com/blogs/security/aws-post-quantum-cryptography-migration-plan/)
- [ALB security policies](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html), [NLB security policies](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/describe-ssl-policies.html), [Classic LB policies](https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/elb-security-policy-table.html)
- [API Gateway security policies](https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-security-policies-list.html), [CloudFront viewer protocols & ciphers](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-viewer-protocols-ciphers.html)
- [Transfer Family security policies](https://docs.aws.amazon.com/transfer/latest/userguide/security-policies.html), [Site-to-Site VPN tunnel options](https://docs.aws.amazon.com/vpn/latest/s2svpn/tunnel-configure.html), [IoT Core TLS policies](https://docs.aws.amazon.com/iot/latest/developerguide/transport-security.html)
- [KMS ML-DSA](https://aws.amazon.com/about-aws/whats-new/2025/06/aws-kms-post-quantum-ml-dsa-digital-signatures/), [KMS ML-KEM](https://aws.amazon.com/about-aws/whats-new/2026/10/kms-ml-kem-post-quantum/), [Private CA ML-DSA](https://aws.amazon.com/about-aws/whats-new/2025/11/aws-private-ca-post-quantum-digital-certificates/)
- [RDS PostgreSQL PQ TLS](https://aws.amazon.com/about-aws/whats-new/2026/09/postgresql-post-quantum-tls-key-exchange/), [Cognito custom domain security policies](https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_CustomDomainConfigType.html)

## License

MIT-0, the same as the upstream sample. See [LICENSE](LICENSE).
