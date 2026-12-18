# Module: console, JSON and HTML reports
# Author: cagri-yalcin
#
# Event data is attacker-controlled (a user name or a PowerShell script can
# contain HTML). Everything is escaped and the HTML report forbids scripts
# with a Content-Security-Policy.

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from html import escape
from pathlib import Path

from winhunt import __version__
from winhunt.rules import RULES, SEVERITIES

COLOR = {"critical": "#b42318", "high": "#d9480f", "medium": "#b7791f", "low": "#2b6cb0", "info": "#64748b"}


def build_report(events, findings, sources, collection=None) -> dict:
    times = [e.time for e in events]
    return {
        "schema_version": "1.0",
        "tool": {"name": "winhunt", "version": __version__},
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sources": sources,
        "collection": collection or {},
        "events": {
            "total": len(events),
            "first": min(times).isoformat() if times else None,
            "last": max(times).isoformat() if times else None,
            "by_id": dict(Counter(e.event_id for e in events).most_common()),
            "hosts": sorted({e.computer for e in events if e.computer}),
        },
        "summary": {s: sum(1 for f in findings if f.level == s) for s in SEVERITIES},
        "findings": [f.to_dict() for f in findings],
        "rules": [{"id": r.id, "title": r.title, "severity": r.severity, "mitre": r.mitre, "needs": r.needs}
                  for r, _ in RULES],
    }


def format_console(report: dict) -> str:
    ev = report["events"]
    lines = [f"winhunt {report['tool']['version']} - {ev['total']} events"
             + (f" from {ev['first'][:16]} to {ev['last'][:16]} UTC" if ev["first"] else "")
             + (f" - hosts: {', '.join(ev['hosts'])}" if ev["hosts"] else ""), ""]
    for ch, st in report["collection"].items():
        lines.append(f"[collect] {ch}: {st}")
    if report["collection"]:
        lines.append("")
    if not report["findings"]:
        lines.append("No findings. (That means none of the rules matched - check that the needed audit "
                     "policies are on; see README.)")
    for f in report["findings"]:
        lines.append(f"[{f['severity'].upper():<8}] {f['rule']}  {f['title']}  ({f['mitre']})")
        lines.append(f"{'':12}{f['summary']}")
        lines.append(f"{'':12}{f['first_seen'][:19]} -> {f['last_seen'][:19]} UTC, "
                     f"evidence: {', '.join(f['evidence'][:3])}{' ...' if len(f['evidence']) > 3 else ''}")
    s = report["summary"]
    lines += ["", "Findings: " + ", ".join(f"{s[k]} {k}" for k in SEVERITIES if s[k]) if report["findings"]
              else "Findings: none"]
    return "\n".join(lines)


def write_json(report: dict, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


CSS = """
:root{--ink:#0f172a;--mute:#64748b;--line:#e2e8f0;--bg:#f8fafc}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
header{background:#0b1220;color:#e2e8f0;padding:26px 36px}header h1{margin:0;font-size:22px}header p{margin:4px 0 0;color:#94a3b8}
main{max-width:1150px;margin:auto;padding:24px 36px}
.cards{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin-bottom:18px}
.card{background:#fff;border:1px solid var(--line);border-radius:12px;padding:14px}.card b{display:block;font-size:28px}.card small{color:var(--mute)}
h2{font-size:14px;text-transform:uppercase;letter-spacing:.06em;color:var(--mute);margin:26px 0 10px}
.f{background:#fff;border:1px solid var(--line);border-left:5px solid var(--c);border-radius:8px;padding:12px 16px;margin:10px 0}
.f h3{margin:0 0 4px;font-size:15px}.tag{font-size:11px;font-weight:700;text-transform:uppercase;color:#fff;background:var(--c);padding:2px 8px;border-radius:99px;margin-right:6px}
.k{color:var(--mute);font-size:12px;text-transform:uppercase;letter-spacing:.05em;margin-top:8px}
code,pre{font:12px/1.5 ui-monospace,Consolas,monospace}pre{background:#0b1220;color:#e2e8f0;padding:10px;border-radius:8px;white-space:pre-wrap;word-break:break-all}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid var(--line);border-radius:8px}td,th{text-align:left;padding:6px 10px;border-top:1px solid var(--line);font-size:13px}
.mute{color:var(--mute)}
"""


def render_html(report: dict) -> str:
    e = escape
    s = report["summary"]
    ev = report["events"]
    cards = "".join(f'<div class="card"><b style="color:{COLOR[k]}">{s[k]}</b><small>{k}</small></div>'
                    for k in ("critical", "high", "medium", "low", "info"))
    fs = []
    for f in report["findings"]:
        c = COLOR[f["severity"]]
        det = f'<div class="k">Details</div><pre>{e(chr(10).join(f["details"]))}</pre>' if f["details"] else ""
        fs.append(f'<div class="f" style="--c:{c}"><h3><span class="tag">{e(f["severity"])}</span>'
                  f'<code>{e(f["rule"])}</code> {e(f["title"])} <span class="mute">· {e(f["mitre"])}</span></h3>'
                  f'<div>{e(f["summary"])}</div>'
                  f'<div class="k">When</div><div>{e(str(f["first_seen"]))} → {e(str(f["last_seen"]))} '
                  f'({f["event_count"]} events{", " + e(", ".join(f["hosts"])) if f["hosts"] else ""})</div>'
                  f'<div class="k">Evidence (open in Event Viewer)</div><div><code>{e(", ".join(f["evidence"]))}</code></div>'
                  f'{det}<div class="k">What to do</div><div>{e(f["advice"])}</div></div>')
    rules = "".join(f"<tr><td><code>{e(r['id'])}</code></td><td>{e(r['title'])}</td><td>{e(r['mitre'])}</td>"
                    f"<td class='mute'>{e(r['needs'])}</td></tr>" for r in report["rules"])
    coll = "".join(f"<tr><td>{e(k)}</td><td>{e(v)}</td></tr>" for k, v in report["collection"].items())
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>WinHunt report</title><style>{CSS}</style></head><body>
<header><h1>WinHunt – Windows event log threat hunt</h1>
<p>{ev['total']} events · {e(str(ev['first']))} → {e(str(ev['last']))} · hosts: {e(', '.join(ev['hosts']) or '-')} · winhunt {e(report['tool']['version'])}</p></header>
<main><div class="cards">{cards}</div>
<h2>Findings ({len(report['findings'])})</h2>{''.join(fs) or '<p>No rule matched.</p>'}
{'<h2>Collection</h2><table>' + coll + '</table>' if coll else ''}
<h2>Rules and the logging they need</h2><table><tr><th>ID</th><th>Rule</th><th>ATT&amp;CK</th><th>Needs</th></tr>{rules}</table>
<p class="mute">Read-only analysis. Findings are leads for an analyst, not verdicts.</p></main></body></html>
"""


def write_html(report: dict, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_html(report), encoding="utf-8")
    return path
