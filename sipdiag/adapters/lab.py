"""Adapter: one NET-01 lab run directory -> CallRecord.

Combines the generic capture adapter with the Asterisk SBC's counters and log, plus the
lab's settings-audit table (lab/conf/capabilities.json) for the answerer's capabilities.
"""
from __future__ import annotations

import json
from pathlib import Path

from ..record import CallRecord
from .asterisk import apply_sbc_counters, apply_sbc_log, parse_channelstats, sip_from_pjsip_log, subnet_matcher
from .capture import record_from_captures


def load_run(run_dir: str | Path, capabilities_file: str | Path | None = None) -> CallRecord:
    run = Path(run_dir)
    meta = json.loads((run / "meta.json").read_text())
    caps_path = Path(capabilities_file) if capabilities_file else run.parent.parent / "conf" / "capabilities.json"
    caps_table = json.loads(caps_path.read_text()) if caps_path.exists() else {}

    def capabilities_for(role, invite):
        if role == "external" and invite is not None:
            # Calls through the lab proxy name the SBC profile in a header; direct TLS calls from the
            # caller have none and the SBC picks wa-sdes by source address (lab/conf/sbc/pjsip.conf).
            prof = invite.header("x-lab-profile") or meta.get("sbc_profile")
            return caps_table.get(f"wa-{prof}") if prof else None
        return caps_table.get("agent") if role == "internal" else None

    far = run / "caller.pcap"
    log = run / "sbc.log"
    log_text = log.read_text(errors="replace") if log.exists() else ""
    sbc_ips = [meta["sbc"]["external_ip"], meta["sbc"]["internal_ip"]]
    from_log = meta.get("sip_source") == "sbc_log"
    log_msgs = sip_from_pjsip_log(log_text, subnet_matcher(sbc_ips)) if from_log else None
    rec = record_from_captures(
        str(run / "sbc.pcap"), [meta["sbc"]["external_ip"]], [meta["sbc"]["internal_ip"]],
        far_pcap=str(far) if far.exists() and far.stat().st_size > 24 else None,
        channel=meta.get("channel", "sip"), reachable=meta.get("reachable_networks"),
        capabilities_for=capabilities_for, sip_messages=log_msgs, sip_from_pcap=not from_log)
    if from_log:
        for leg in rec.legs:
            leg.notes.append("SIP read from the SBC log (SIP over TLS is not readable in a capture)")
    stats = run / "sbc_stats.txt"
    if stats.exists():
        apply_sbc_counters(rec, parse_channelstats(stats.read_text()))
    if log_text:
        apply_sbc_log(rec, log_text)
    rec.tags = meta.get("tags", {})
    rec.expected = meta.get("expected")
    rec.source = "lab"
    rec.call_id = f"lab:{meta['scenario']}"
    return rec
