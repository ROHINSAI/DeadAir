"""python -m sipdiag <command> ...   (run with -h for help)"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .config import load_config
from .record import CallRecord
from .redact import redact_record
from .report import render, summarize
from .rules import Verdict, classify


def _print_verdict(v: Verdict, expected: dict | None = None, verbose: bool = True):
    where = " ".join(x for x in (v.leg, v.direction) if x)
    label = v.cause + (f"/{v.sub_reason}" if v.sub_reason else "")
    mark = ""
    if expected:
        ok = v.cause == expected["cause"] and (expected.get("sub_reason") in (None, v.sub_reason))
        mark = "  [matches lab]" if ok else f"  [EXPECTED {expected['cause']}/{expected.get('sub_reason')}]"
    print(f"{v.call_id:<26} {label:<42} {v.confidence:<6} {where}{mark}")
    if verbose:
        for e in v.evidence:
            print(f"    - {e}")
        if v.fix:
            print(f"    fix: {v.fix}")
        for s in v.streams[1:]:
            print(f"    also: {s.leg} {s.direction}: {s.cause}" + (f"/{s.sub_reason}" if s.sub_reason else ""))
        for w in v.warnings:
            print(f"    note: {w}")


def _load_records(paths):
    for p in paths:
        text = Path(p).read_text()
        if p.endswith(".jsonl"):
            for line in text.splitlines():
                if line.strip():
                    yield CallRecord.from_dict(json.loads(line))
        else:
            data = json.loads(text)
            for d in data if isinstance(data, list) else [data]:
                yield CallRecord.from_dict(d)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="sipdiag", description="Tell apart the causes of dead air and SIP 488.")
    ap.add_argument("--config", help="JSON file overriding default_config.json")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("lab", help="classify NET-01 lab runs (lab/runs/<scenario>)")
    p.add_argument("runs", nargs="+")
    p.add_argument("--check", action="store_true", help="exit 1 if any verdict differs from the lab's expected cause")

    p = sub.add_parser("classify", help="classify call records (JSON, JSON list or .jsonl)")
    p.add_argument("files", nargs="+")

    p = sub.add_parser("capture", help="build a record from SBC captures and classify it")
    p.add_argument("--sbc-pcap", required=True)
    p.add_argument("--far-pcap")
    p.add_argument("--sbc-external-ip", action="append", required=True)
    p.add_argument("--sbc-internal-ip", action="append", default=[])
    p.add_argument("--channel", default="sip", choices=["sip", "whatsapp"])
    p.add_argument("--emit-record", action="store_true", help="print the call record (keys redacted) instead")

    p = sub.add_parser("cdr", help="build records from SBC CDRs or logs and classify them")
    p.add_argument("--format", required=True, choices=["freeswitch", "freeswitch-log", "audiocodes", "oracle", "ribbon"],
                   help="freeswitch: XML CDRs; freeswitch-log: sofia SIP trace; audiocodes: syslog CDRs; "
                        "oracle: RADIUS detail or CSV with attribute names; ribbon: CSV + --field-map")
    p.add_argument("files", nargs="+")
    p.add_argument("--field-map", help="ribbon: JSON {field: column}, see examples/field_maps/ribbon_sbc_core.json")
    p.add_argument("--sbc-ip", action="append", default=[], help="freeswitch-log: the SBC's own address(es), external first")
    p.add_argument("--external-side", default="calling", choices=["calling", "called"], help="oracle: which party is WhatsApp/carrier")
    p.add_argument("--emit-records", action="store_true", help="print the call records (keys redacted) instead")

    p = sub.add_parser("ui", help="local web page: drop in captures, logs or CDRs and see each call's cause")
    p.add_argument("--port", type=int, default=8765)

    p = sub.add_parser("redact", help="strip a=crypto keys from call records")
    p.add_argument("files", nargs="+")

    for s in sub.choices.values():
        s.add_argument("--json", action="store_true", help="JSON output")
        s.add_argument("-q", "--quiet", action="store_true", help="one line per call")
        s.add_argument("--report", action="store_true", help="add the cause / hot-spot / duration summary")
        s.add_argument("--csv", metavar="FILE", help="also write one CSV row per call")
        s.add_argument("--html", metavar="FILE", help="also write an HTML report (summary, hot spots, every call)")
    a = ap.parse_args(argv)
    cfg = load_config(a.config)

    if a.cmd == "ui":
        from .ui import serve
        serve(a.port)
        return 0
    pairs: list[tuple[Verdict, dict | None]] = []
    if a.cmd == "lab":
        from .adapters.lab import load_run
        for r in a.runs:
            if not (Path(r) / "meta.json").exists():
                print(f"{r}: no lab run here (skipped, or not run yet)", file=sys.stderr)
                continue
            rec = load_run(r)
            pairs.append((classify(rec, cfg), rec.expected))
    elif a.cmd == "classify":
        pairs = [(classify(rec, cfg), rec.expected) for rec in _load_records(a.files)]
    elif a.cmd == "capture":
        from .adapters.capture import record_from_captures
        rec = record_from_captures(a.sbc_pcap, a.sbc_external_ip, a.sbc_internal_ip, a.far_pcap, channel=a.channel)
        if a.emit_record:
            print(redact_record(rec).to_json(indent=2))
            return 0
        pairs = [(classify(rec, cfg), None)]
    elif a.cmd == "cdr":
        from .adapters import cdr
        if a.format == "freeswitch":
            recs = cdr.freeswitch_xml_cdrs(a.files)
        elif a.format == "audiocodes":
            recs = cdr.audiocodes_cdrs(a.files)
        elif a.format == "oracle":
            recs = cdr.oracle_cdrs(a.files, a.external_side)
        elif a.format == "ribbon":
            if not a.field_map:
                ap.error("--format ribbon needs --field-map")
            recs = cdr.ribbon_cdrs(a.files, a.field_map)
        else:
            from .adapters.asterisk import subnet_matcher
            if not a.sbc_ip:
                ap.error("--format freeswitch-log needs --sbc-ip (the SBC's external address first)")
            msgs = [m for f in a.files for m in cdr.sip_from_freeswitch_log(Path(f).read_text(errors="replace"), subnet_matcher(a.sbc_ip))]
            recs = cdr.records_from_sip(msgs, a.sbc_ip[:1])
        if a.emit_records:
            out = [redact_record(r).to_dict() for r in recs]
            print(json.dumps(out, indent=2))
            return 0
        pairs = [(classify(r, cfg), None) for r in recs]
    elif a.cmd == "redact":
        out = [redact_record(r).to_dict() for r in _load_records(a.files)]
        print(json.dumps(out if len(out) != 1 else out[0], indent=2))
        return 0

    verdicts = [v for v, _ in pairs]
    if getattr(a, "csv", None) or getattr(a, "html", None):
        from .export import to_csv, to_html
        if a.csv:
            Path(a.csv).write_text(to_csv(pairs))
        if a.html:
            Path(a.html).write_text(to_html(pairs, cfg))
    if a.json:
        out = {"verdicts": [v.to_dict() for v in verdicts]}
        if a.report:
            out["summary"] = summarize(verdicts, cfg)
        print(json.dumps(out, indent=2))
    else:
        for v, exp in pairs:
            _print_verdict(v, exp, not a.quiet)
        if a.report or len(verdicts) > 1:
            print(render(summarize(verdicts, cfg)))
    if getattr(a, "check", False):
        bad = [v for v, e in pairs if e and not (v.cause == e["cause"] and e.get("sub_reason") in (None, v.sub_reason))]
        return 1 if bad else 0
    return 0
