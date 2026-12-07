"""Self-contained HTML report (no external assets) with client-side filtering."""

from __future__ import annotations

import html
import json

from pqc_ready.models import ScanResult, Status
from pqc_ready.report import stats

_CSS = """
:root{--bg:#f7f8fa;--card:#fff;--ink:#1d2330;--mute:#667085;--line:#e4e7ec;--fail:#d92d20;--warn:#dc6803;
--pass:#079455;--info:#1570ef;--na:#98a2b3;--accent:#0e7490}
@media (prefers-color-scheme:dark){:root{--bg:#0f1218;--card:#171b23;--ink:#e6e8ec;--mute:#98a2b3;--line:#2a303c}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:14px/1.45 ui-sans-serif,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:1280px;margin:0 auto;padding:28px 24px 64px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:32px 0 10px}
.sub{color:var(--mute);font-size:13px}.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-top:20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.card .k{color:var(--mute);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.card .v{font-size:26px;font-weight:650;margin-top:2px}.card .d{color:var(--mute);font-size:12px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{padding:8px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:middle}
table.findings td{vertical-align:top}\n.nw{white-space:nowrap}
th{font-size:12px;color:var(--mute);font-weight:600;background:color-mix(in srgb,var(--card),var(--line) 35%)}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
tr:last-child td{border-bottom:0}
.b{display:inline-block;min-width:44px;text-align:center;padding:1px 6px;border-radius:5px;font-size:11px;font-weight:700;color:#fff}
.FAIL{background:var(--fail)}.WARN{background:var(--warn)}.PASS{background:var(--pass)}.INFO{background:var(--info)}.NA{background:var(--na)}
.sev{font-size:11px;font-weight:600;color:var(--mute)}.sev.HIGH,.sev.CRITICAL{color:var(--fail)}.sev.MEDIUM{color:var(--warn)}
.bar{display:inline-block;width:90px;height:8px;border-radius:4px;background:var(--line);vertical-align:middle;margin-right:8px;overflow:hidden}
.bar i{display:block;height:100%}
.rec{color:var(--mute);font-size:12px;margin-top:3px}.rec:before{content:"→ "}
.filters{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:0 0 10px}
.filters button{border:1px solid var(--line);background:var(--card);color:var(--ink);border-radius:999px;padding:4px 12px;cursor:pointer;font-size:12px}
.filters button.on{background:var(--ink);color:var(--card)}
.filters input,.filters select{border:1px solid var(--line);background:var(--card);color:var(--ink);border-radius:8px;padding:5px 10px;font-size:13px}
.filters input{flex:1;min-width:220px}
.res b{font-weight:600}.res div{color:var(--mute);word-break:break-all;font-size:11px}
footer{margin-top:28px;color:var(--mute);font-size:12px}
"""

_JS = """
const data = JSON.parse(document.getElementById('data').textContent);
const state = {status: new Set(['FAIL','WARN']), q: '', check: ''};
const esc = s => String(s ?? '').replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
function draw(){
  const rows = data.findings.filter(f => state.status.has(f.status)
    && (!state.check || f.check === state.check)
    && (!state.q || JSON.stringify(f).toLowerCase().includes(state.q)));
  document.getElementById('count').textContent = rows.length + ' of ' + data.findings.length;
  document.getElementById('rows').innerHTML = rows.slice(0, 3000).map(f => `<tr>
    <td><span class="b ${f.status === 'N/A' ? 'NA' : f.status}">${esc(f.status)}</span></td>
    <td><span class="sev ${f.severity}">${esc(f.severity)}</span></td>
    <td class="nw">${esc(f.account_name || f.account_id)}<div class="sub mono">${esc(f.account_id)}</div></td>
    <td class="mono nw">${esc(f.region)}</td>
    <td class="res"><b>${esc(f.service)}</b> ${esc(f.resource_name)}<div>${esc(f.resource_id)}</div></td>
    <td class="nw">${esc(f.check)}${f.tier ? ` <span class="sub">T${f.tier}</span>` : ''}</td>
    <td class="mono">${esc(f.setting)}</td>
    <td>${esc(f.message)}${f.recommendation ? `<div class="rec">${esc(f.recommendation)}</div>` : ''}</td></tr>`).join('');
}
document.querySelectorAll('[data-status]').forEach(b => b.onclick = () => {
  const s = b.dataset.status; state.status.has(s) ? state.status.delete(s) : state.status.add(s);
  b.classList.toggle('on'); draw();
});
document.getElementById('q').oninput = e => { state.q = e.target.value.toLowerCase(); draw(); };
document.getElementById('check').onchange = e => { state.check = e.target.value; draw(); };
draw();
"""


def _bar(ratio: float | None) -> str:
    if ratio is None:
        return '<span class="sub">—</span>'
    colour = "var(--pass)" if ratio >= 0.8 else "var(--warn)" if ratio >= 0.4 else "var(--fail)"
    return f'<span class="bar"><i style="width:{ratio * 100:.0f}%;background:{colour}"></i></span>{ratio:.0%}'


def to_html(result: ScanResult) -> str:
    e = html.escape
    o = stats.overall(result)
    c = result.counts_by_status()
    legacy = o.legacy_fail
    qv_warn = sum(1 for f in result.findings if f.check.value == "qv-key" and f.status == Status.WARN)
    pq = f"{o.pq_ratio:.0%}" if o.pq_ratio is not None else "n/a"

    cards = [
        ("PQ-ready endpoints", pq, f"{o.pq_pass} of {o.pq_total} negotiate ML-KEM"),
        ("Legacy TLS / plaintext", str(legacy), "endpoints accept TLS 1.0/1.1"),
        ("Vulnerable keys", str(qv_warn), "RSA/ECC with PQ replacement available"),
        ("Failures", str(c[Status.FAIL]), f"{c[Status.WARN]} warnings"),
        (
            "Resources",
            str(result.resource_count()),
            f"{len(result.scanned_accounts)} accounts · {len(result.regions)} regions",
        ),
    ]
    card_html = "".join(
        f'<div class="card"><div class="k">{e(k)}</div><div class="v">{e(v)}</div><div class="d">{e(d)}</div></div>'
        for k, v, d in cards
    )

    svc_rows = "".join(
        f"<tr><td>{e(r.label)}</td><td class=n>{len(r.resources)}</td><td>{_bar(r.pq_ratio)}"
        f"{f' <span class=sub>{r.pq_pass}/{r.pq_total}</span>' if r.pq_total else ''}</td><td class=n>{r.legacy_fail}</td>"
        f"<td class=n>{r.weak}</td><td class=n>{r.qv}</td><td class=n>{r.status[Status.FAIL]}</td>"
        f"<td class=n>{r.status[Status.WARN]}</td></tr>"
        for r in stats.by_service(result)
    )
    acct_html = ""
    if len(result.scanned_accounts) > 1:
        ous = {a.id: a.ou or "" for a in result.accounts}
        acct_rows = "".join(
            f"<tr><td class=mono>{e(r.key)}</td><td>{e(r.label)}</td><td class=sub>{e(ous.get(r.key, ''))}</td>"
            f"<td class=n>{len(r.resources)}</td><td>{_bar(r.pq_ratio)}</td><td class=n>{r.legacy_fail}</td>"
            f"<td class=n>{r.status[Status.FAIL]}</td><td class=n>{r.status[Status.WARN]}</td></tr>"
            for r in stats.by_account(result)
        )
        acct_html = (
            "<h2>Readiness by account</h2><table><thead><tr><th>Account</th><th>Name</th><th>OU</th>"
            "<th class=n>Resources</th><th>PQ key exchange</th><th class=n>Legacy TLS</th><th class=n>FAIL</th>"
            f"<th class=n>WARN</th></tr></thead><tbody>{acct_rows}</tbody></table>"
        )
    err_html = ""
    if result.errors:
        err_rows = "".join(
            f"<tr><td>{e(s)}</td><td class=mono>{e(code)}</td><td class=n>{n}</td><td class=sub>{e(ex)}</td></tr>"
            for s, code, n, ex in stats.error_groups(result)
        )
        err_html = (
            f"<h2>Scan errors ({len(result.errors)})</h2><table><thead><tr><th>Service</th><th>Error</th>"
            f"<th class=n>Count</th><th>Example</th></tr></thead><tbody>{err_rows}</tbody></table>"
        )
    buttons = "".join(
        f'<button data-status="{s.value}" class="{"on" if s in (Status.FAIL, Status.WARN) else ""}">'
        f"{s.value} · {c[s]}</button>"
        for s in Status
    )
    payload = json.dumps(result.to_dict(), default=str).replace("</", "<\\/")
    dur = (result.finished_at - result.started_at).total_seconds() if result.finished_at else 0
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>pqc-ready report · {result.started_at:%Y-%m-%d}</title><style>{_CSS}</style></head>
<body><main>
<h1>Post-Quantum Readiness Report</h1>
<div class="sub">pqc-ready · scanned {result.started_at:%Y-%m-%d %H:%M UTC} in {dur:.1f}s ·
caller <span class="mono">{e(result.caller_arn)}</span></div>
<div class="cards">{card_html}</div>
<h2>Readiness by service</h2>
<table><thead><tr><th>Service</th><th class=n>Resources</th><th>PQ key exchange</th><th class=n>Legacy TLS</th>
<th class=n>Weak crypto</th><th class=n>QV keys</th><th class=n>FAIL</th><th class=n>WARN</th></tr></thead>
<tbody>{svc_rows}</tbody></table>
{acct_html}
<section id="findings"><h2>Findings <span class="sub" id="count"></span></h2>
<div class="filters">{buttons}
<select id="check"><option value="">All checks</option><option value="pqc-kex">PQ key exchange</option>
<option value="legacy-tls">Legacy TLS</option><option value="weak-crypto">Weak crypto</option>
<option value="qv-key">Quantum-vulnerable keys</option></select>
<input id="q" placeholder="Filter by account, resource, policy, message…"></div>
<table class="findings"><thead><tr><th>Status</th><th>Sev</th><th>Account</th><th>Region</th><th>Resource</th><th>Check</th>
<th>Setting</th><th>Finding</th></tr></thead><tbody id="rows"></tbody></table></section>
{err_html}
<footer>Generated by pqc-ready. Tier 1 = PQ key exchange with TLS 1.3 only · Tier 2 = PQ with TLS 1.2
fallback · Tier 3 = not PQ-ready.</footer>
</main>
<script id="data" type="application/json">{payload}</script>
<script>{_JS}</script>
</body></html>
"""
