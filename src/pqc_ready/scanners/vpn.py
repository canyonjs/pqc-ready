"""Site-to-Site VPN tunnels: IKEv2 ML-KEM additional key exchanges (RFC 9370) and weak IKE options."""

from __future__ import annotations

from collections.abc import Iterable

from pqc_ready.models import Check, Finding, Severity, Status
from pqc_ready.policies import IKE_MLKEM_METHODS, IKE_WEAK_DH_GROUPS, VPN_DEFAULTS
from pqc_ready.scanners.base import ScanContext, Scanner

VPN_TYPE = "AWS::EC2::VPNConnection"
PQ_RECOMMENDATION = (
    "modify-vpn-tunnel-options with Phase1AdditionalKeyExchanges=[{AdditionalKeyExchangeRound=1,"
    "KeyExchangeMethods=[{Value=36}],Requirement=required}] (ML-KEM-768) and IkeVersions=ikev2"
)
WEAK_RECOMMENDATION = "Restrict to IkeVersions=ikev2, DH groups 19-21/14+, SHA2-256+ integrity"


def _values(tunnel: dict, key: str) -> tuple[list, bool]:
    """Return (values, is_default). An empty list in TunnelOptions means AWS defaults apply."""
    vals = [v.get("Value") for v in tunnel.get(key) or []]
    return (vals, False) if vals else (list(VPN_DEFAULTS.get(key, [])), True)


def evaluate_tunnel(t: dict) -> dict:
    ike, ike_default = _values(t, "IkeVersions")
    rounds = t.get("Phase1AdditionalKeyExchanges") or []
    mlkem = []
    for r in rounds:
        methods = [m.get("Value") for m in r.get("KeyExchangeMethods") or []]
        names = [IKE_MLKEM_METHODS[m] for m in methods if m in IKE_MLKEM_METHODS]
        if names:
            mlkem.append(
                {
                    "round": r.get("AdditionalKeyExchangeRound"),
                    "methods": names,
                    "required": (r.get("Requirement") or "required") == "required",
                    "classical_alternatives": [m for m in methods if m not in IKE_MLKEM_METHODS],
                }
            )
    p2 = [
        IKE_MLKEM_METHODS[m.get("Value")]
        for r in t.get("Phase2AdditionalKeyExchanges") or []
        for m in r.get("KeyExchangeMethods") or []
        if m.get("Value") in IKE_MLKEM_METHODS
    ]
    if mlkem and "ikev2" in ike:
        strict = any(r["required"] and not r["classical_alternatives"] for r in mlkem)
        tier = 1 if strict else 2
    else:
        tier = 3

    weak: list[str] = []
    defaults_used = False
    if "ikev1" in ike:
        weak.append("IKEv1")
        defaults_used |= ike_default
    bad_groups: set[int] = set()
    sha1 = False
    for phase in ("Phase1", "Phase2"):
        groups, d = _values(t, f"{phase}DHGroupNumbers")
        found = {g for g in groups if g in IKE_WEAK_DH_GROUPS}
        bad_groups |= found
        defaults_used |= d and bool(found)
        integ, d = _values(t, f"{phase}IntegrityAlgorithms")
        if "SHA1" in integ:
            sha1 = True
            defaults_used |= d
    if bad_groups:
        weak.append("DH group " + "/".join(str(g) for g in sorted(bad_groups)))
    if sha1:
        weak.append("SHA1")
    return {
        "outside_ip": t.get("OutsideIpAddress"),
        "ike_versions": ike,
        "mlkem_rounds": mlkem,
        "phase2_mlkem": p2,
        "tier": tier,
        "weak": weak,
        "defaults": defaults_used,
    }


class VpnScanner(Scanner):
    name = "vpn"
    title = "Site-to-Site VPN tunnels"
    short = "Site-to-Site VPN"
    boto_service = "ec2"
    resource_types = (VPN_TYPE,)
    checks = (Check.PQC_KEX, Check.WEAK_CRYPTO)

    def scan(self, ctx: ScanContext) -> Iterable[Finding]:
        client = ctx.client("ec2")
        conns = client.describe_vpn_connections(Filters=[{"Name": "state", "Values": ["pending", "available"]}]).get(
            "VpnConnections", []
        )
        for v in conns:
            vid = v["VpnConnectionId"]
            name = next((t["Value"] for t in v.get("Tags", []) if t["Key"] == "Name"), vid)
            arn = f"arn:{ctx.partition}:ec2:{ctx.region}:{ctx.account_id}:vpn-connection/{vid}"
            tunnels = [evaluate_tunnel(t) for t in (v.get("Options") or {}).get("TunnelOptions", [])]
            common = dict(resource_type=VPN_TYPE, resource_id=arn, name=f"{name}" if name == vid else f"{name} ({vid})")
            if not tunnels:
                yield from self.not_applicable(ctx, self.checks, **common, message="No tunnel options reported")
                continue
            tier = max(t["tier"] for t in tunnels)
            per_tunnel = "; ".join(
                f"{t['outside_ip']}: "
                + (
                    ", ".join(
                        f"round {r['round']} {'/'.join(r['methods'])}{'' if r['required'] else ' (optional)'}"
                        for r in t["mlkem_rounds"]
                    )
                    or "no ML-KEM"
                )
                for t in tunnels
            )
            if tier == 3:
                yield self.finding(
                    ctx,
                    **common,
                    check=Check.PQC_KEX,
                    status=Status.FAIL,
                    severity=Severity.HIGH,
                    tier=3,
                    setting=per_tunnel,
                    recommendation=PQ_RECOMMENDATION,
                    tunnels=tunnels,
                    message="Tier 3: tunnel(s) negotiate classical IKE only (no ML-KEM additional key exchange)",
                )
            else:
                kind = "required" if tier == 1 else "optional / with classical alternative"
                yield self.finding(
                    ctx,
                    **common,
                    check=Check.PQC_KEX,
                    status=Status.PASS,
                    severity=Severity.INFO,
                    tier=tier,
                    setting=per_tunnel,
                    tunnels=tunnels,
                    message=f"Tier {tier}: all tunnels use an ML-KEM additional key exchange ({kind})",
                )
            weak = sorted({w for t in tunnels for w in t["weak"]}, key=lambda w: (not w.startswith("IKE"), w))
            if weak:
                why = " (AWS defaults: tunnel options not set)" if any(t["defaults"] for t in tunnels) else ""
                yield self.finding(
                    ctx,
                    **common,
                    check=Check.WEAK_CRYPTO,
                    status=Status.FAIL,
                    severity=Severity.MEDIUM,
                    setting=", ".join(weak),
                    recommendation=WEAK_RECOMMENDATION,
                    tunnels=tunnels,
                    message=f"Tunnels permit legacy IKE options: {', '.join(weak)}{why}",
                )
            else:
                yield self.finding(
                    ctx,
                    **common,
                    check=Check.WEAK_CRYPTO,
                    status=Status.PASS,
                    severity=Severity.INFO,
                    setting="IKEv2, strong DH, SHA2",
                    message="No IKEv1 / weak DH groups / SHA1 permitted",
                )
