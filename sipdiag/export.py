"""Batch output: one CSV row per call, and a self-contained HTML page for many calls.

Both read only verdicts (and the summary from report.py), so they work for any adapter.
"""
from __future__ import annotations

import csv
import html
import io
from datetime import datetime, timezone

from .report import summarize
from .rules import Verdict

CSV_FIELDS = ["call_id", "channel", "cause", "sub_reason", "confidence", "leg", "direction", "duration_s",
              "summary", "fix", "also", "warnings", "expected", "matches_expected", "tags"]


def _label(cause: str, sub: str | None) -> str:
    return cause + (f" / {sub}" if sub else "")


def _also(v: Verdict) -> list[str]:
    first = (v.cause, v.sub_reason, v.leg, v.direction)
    return [f"{s.leg} {s.direction}: {_label(s.cause, s.sub_reason)}" for s in v.streams
            if (s.cause, s.sub_reason, s.leg, s.direction) != first]


def _matches(v: Verdict, exp: dict | None):
    if not exp:
        return ""
    return "yes" if v.cause == exp["cause"] and exp.get("sub_reason") in (None, v.sub_reason) else "no"


def to_csv(pairs: list[tuple[Verdict, dict | None]]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_FIELDS)
    w.writeheader()
    for v, exp in pairs:
        w.writerow({
            "call_id": v.call_id, "channel": v.channel, "cause": v.cause, "sub_reason": v.sub_reason or "",
            "confidence": v.confidence, "leg": v.leg or "", "direction": v.direction or "",
            "duration_s": "" if v.duration_s is None else round(v.duration_s, 1),
            "summary": v.summary, "fix": v.fix or "", "also": " | ".join(_also(v)),
            "warnings": " | ".join(v.warnings),
            "expected": _label(exp["cause"], exp.get("sub_reason")) if exp else "",
            "matches_expected": _matches(v, exp),
            "tags": ";".join(f"{k}={val}" for k, val in sorted(v.tags.items())),
        })
    return buf.getvalue()


_CSS = """
:root{--fg:#1d1d1f;--muted:#6e6e73;--line:#e3e3e8;--bg:#fff;--card:#f7f7f9;--bar:#4a6fa5;--ok:#2e7d32;--bad:#c62828;--warn:#b26a00}
@media (prefers-color-scheme:dark){:root{--fg:#ececf0;--muted:#a0a0a8;--line:#33333a;--bg:#151518;--card:#1e1e23;--bar:#7a9cd1;--ok:#81c784;--bad:#ef9a9a;--warn:#ffb74d}}
body{font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;color:var(--fg);background:var(--bg);margin:0 auto;max-width:1100px;padding:24px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 8px}.muted{color:var(--muted)}
.kpis{display:flex;gap:12px;flex-wrap:wrap;margin:16px 0}.kpi{background:var(--card);border-radius:8px;padding:10px 16px;min-width:130px}
.kpi b{display:block;font-size:22px}table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-weight:600;color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.03em}
.bar{height:10px;background:var(--bar);border-radius:2px}.num{text-align:right;font-variant-numeric:tabular-nums}
.healthy{color:var(--ok)}.fault{color:var(--bad)}.unknown{color:var(--warn)}details summary{cursor:pointer}
ul{margin:4px 0 4px 18px;padding:0}input{padding:6px 8px;width:280px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg)}
"""

_JS = """
document.getElementById('q').addEventListener('input',e=>{const q=e.target.value.toLowerCase();
document.querySelectorAll('#calls tbody tr').forEach(r=>{r.style.display=r.textContent.toLowerCase().includes(q)?'':'none'})});
"""


def _cls(cause: str) -> str:
    return "healthy" if cause == "healthy" else ("unknown" if cause in ("insufficient_data", "outside_net01") else "fault")


def to_html(pairs: list[tuple[Verdict, dict | None]], cfg: dict, title: str = "NET-01 call diagnostics") -> str:
    e = html.escape
    verdicts = [v for v, _ in pairs]
    s = summarize(verdicts, cfg)
    n = s["calls"] or 1
    unknown = sum(v.cause == "insufficient_data" for v in verdicts)
    out = [f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>{e(title)}</title>",
           "<meta name='viewport' content='width=device-width,initial-scale=1'>", f"<style>{_CSS}</style></head><body>",
           f"<h1>{e(title)}</h1><div class='muted'>Generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC by sipdiag</div>",
           "<div class='kpis'>",
           f"<div class='kpi'><span class='muted'>Calls</span><b>{s['calls']}</b></div>",
           f"<div class='kpi'><span class='muted'>With a media fault</span><b>{s['faulty']} ({100 * s['faulty'] / n:.0f}%)</b></div>",
           f"<div class='kpi'><span class='muted'>Not enough data</span><b>{unknown}</b></div>"]
    checked = [p for p in pairs if p[1]]
    if checked:
        ok = sum(_matches(v, x) == "yes" for v, x in checked)
        out.append(f"<div class='kpi'><span class='muted'>Match known cause</span><b>{ok} / {len(checked)}</b></div>")
    out.append("</div><h2>Causes</h2><table><thead><tr><th>Cause</th><th class='num'>Calls</th><th class='num'>Share</th><th style='width:40%'></th></tr></thead><tbody>")
    top = max((r["calls"] for r in s["by_cause"]), default=1)
    for r in s["by_cause"]:
        out.append(f"<tr><td class='{_cls(r['cause'])}'>{e(_label(r['cause'], r['sub_reason']))}</td><td class='num'>{r['calls']}</td>"
                   f"<td class='num'>{r['pct']:.1f}%</td><td><div class='bar' style='width:{100 * r['calls'] / top:.0f}%'></div></td></tr>")
    out.append("</tbody></table>")
    out.append("<h2>Hot spots</h2>")
    if s["hot_spots"]:
        out.append("<table><thead><tr><th>Group</th><th>Cause</th><th class='num'>Calls</th><th class='num'>Rate</th><th class='num'>Overall</th></tr></thead><tbody>")
        for g in s["hot_spots"]:
            out.append(f"<tr><td>{e(g['tag'])}={e(str(g['value']))}</td><td>{e(g['cause'])}</td><td class='num'>{g['calls']}</td>"
                       f"<td class='num'>{g['rate']:.0%}</td><td class='num'>{g['overall_rate']:.0%}</td></tr>")
        out.append("</tbody></table>")
    else:
        out.append(f"<p class='muted'>No tag value has a cause at {cfg['group_rate_factor']}x its overall rate "
                   f"(groups need at least {cfg['group_min_calls']} calls).</p>")
    out.append("<h2>Duration spikes</h2><ul>" + "".join(f"<li>{e(k)}: {v} calls</li>" for k, v in s["duration_spikes"].items()) + "</ul>")
    out.append("<h2>Calls</h2><input id='q' placeholder='Filter calls (cause, id, tag...)'>"
               "<table id='calls'><thead><tr><th>Call</th><th>Cause</th><th>Conf.</th><th>Where</th><th>Evidence and fix</th></tr></thead><tbody>")
    for v, exp in pairs:
        where = " ".join(x for x in (v.leg, v.direction) if x)
        m = _matches(v, exp)
        badge = "" if not m else (" <span class='healthy'>matches</span>" if m == "yes"
                                  else f" <span class='fault'>expected {e(_label(exp['cause'], exp.get('sub_reason')))}</span>")
        body = "<ul>" + "".join(f"<li>{e(x)}</li>" for x in v.evidence) + "</ul>"
        if v.fix:
            body += f"<div><b>Fix:</b> {e(v.fix)}</div>"
        for a in _also(v):
            body += f"<div class='muted'>also: {e(a)}</div>"
        for w in v.warnings:
            body += f"<div class='unknown'>note: {e(w)}</div>"
        out.append(f"<tr><td>{e(v.call_id)}</td><td class='{_cls(v.cause)}'>{e(_label(v.cause, v.sub_reason))}{badge}</td>"
                   f"<td>{e(v.confidence)}</td><td>{e(where)}</td><td><details><summary>{e(v.summary)}</summary>{body}</details></td></tr>")
    out.append(f"</tbody></table><script>{_JS}</script></body></html>")
    return "\n".join(out)
