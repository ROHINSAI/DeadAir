"""Approach 3 of the call-data doc: where do the causes cluster, and what do durations show."""
from __future__ import annotations

from collections import Counter, defaultdict

from .rules import Verdict

FAULTS = lambda v: v.cause not in ("healthy", "outside_net01", "insufficient_data")  # noqa: E731


def summarize(verdicts: list[Verdict], cfg: dict) -> dict:
    n = len(verdicts)
    by_cause = Counter((v.cause, v.sub_reason) for v in verdicts)
    overall = Counter(v.cause for v in verdicts)
    groups = []
    keys = sorted({k for v in verdicts for k in v.tags})
    for key in keys:
        vals = defaultdict(list)
        for v in verdicts:
            vals[v.tags.get(key, "?")].append(v)
        for val, vs in vals.items():
            if len(vs) < cfg["group_min_calls"]:
                continue
            c = Counter(v.cause for v in vs)
            for cause, k in c.items():
                if cause == "healthy":
                    continue
                rate, base = k / len(vs), overall[cause] / n
                if base and rate >= cfg["group_rate_factor"] * base:
                    groups.append({"tag": key, "value": val, "cause": cause, "calls": len(vs),
                                   "rate": round(rate, 3), "overall_rate": round(base, 3)})
    tol = cfg["duration_spike_tolerance_s"]
    durs = [v.duration_s for v in verdicts if v.duration_s is not None]
    spikes = {
        f"~{cfg['whatsapp']['no_media_hangup_s']} s (WhatsApp hangs up: no media from the business)":
            sum(abs(d - cfg["whatsapp"]["no_media_hangup_s"]) <= tol for d in durs),
        f"~{cfg['lost_ack_s']} s (200 OK never ACKed: 64 x T1)": sum(abs(d - cfg["lost_ack_s"]) <= tol for d in durs),
    }
    return {"calls": n, "faulty": sum(FAULTS(v) for v in verdicts),
            "by_cause": [{"cause": c, "sub_reason": s, "calls": k, "pct": round(100 * k / n, 1)}
                         for (c, s), k in by_cause.most_common()],
            "hot_spots": sorted(groups, key=lambda g: -g["rate"]), "duration_spikes": spikes}


def render(summary: dict) -> str:
    lines = [f"\n{summary['calls']} calls, {summary['faulty']} with a media fault", "", "Causes"]
    for r in summary["by_cause"]:
        label = r["cause"] + (f" / {r['sub_reason']}" if r["sub_reason"] else "")
        lines.append(f"  {label:<45} {r['calls']:>6}  {r['pct']:5.1f}%")
    if summary["hot_spots"]:
        lines += ["", "Hot spots (group rate >= factor x overall rate)"]
        for g in summary["hot_spots"]:
            lines.append(f"  {g['tag']}={g['value']}: {g['cause']} {g['rate']:.0%} of {g['calls']} calls vs {g['overall_rate']:.0%} overall")
    lines += ["", "Duration spikes"] + [f"  {k}: {v} calls" for k, v in summary["duration_spikes"].items()]
    return "\n".join(lines)
