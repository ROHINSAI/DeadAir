"""Adapters: SBC / softswitch CDRs and logs -> CallRecord. One function per product.

These fill only what each product's records really hold. Typical CDRs carry per-leg packet
counts, loss and jitter, but no payload types and no SRTP check, so a call with healthy
counters comes out as `insufficient_data / partial_checks`, not `healthy`. That is on purpose.

Products and their public references (field names as the vendors document them):
  FreeSWITCH   XML CDR (mod_xml_cdr) variables: sip_call_id, sip_term_status, rtp_audio_in_packet_count,
               rtp_audio_out_packet_count, rtp_audio_in_dtmf_packet_count, switch_r_sdp, rtp_local_sdp_str ...
               and the sofia SIP trace in freeswitch.log ("recv N bytes from tls/[ip]:port at ...")
  AudioCodes   SBC syslog CDRs in tabular form: a title line, then value lines. CALL_END (signaling)
               and MEDIA_END (media) report types; default titles SIPCallId, SessionId, Orig, Durat,
               SIPTrmReason, InPackets, OutPackets, LocalPackLoss, RemotePackLoss, RTPjitter, Coder ...
               (Mediant SBC User's Manual, "CDR Field Description")
  Oracle SBC   RADIUS accounting Stop records (FreeRADIUS "detail" files, Attr = value) or a CSV
               export with attribute names as the header: Acme-Calling-Packets_FS1,
               Acme-Called-Packets_FS1, Acme-Calling-RTP-Packets-Lost_FS1, Acme-Calling-RTCP-Packets-Lost_FS1,
               Acme-Calling-RTP-Avg-Jitter_FS1, Acme-Session-Ingress-CallId, Acme-Disconnect-Cause ...
               ("Oracle RADIUS VSAs", Accounting Guide)
  Ribbon SBC   Core CDRs are positional CSV and their field positions differ by release. The field
               reference sits behind Ribbon's documentation portal, so this adapter takes a field map
               (column number per field) that you fill from your release's "CDR Field Descriptions".
               Template: examples/field_maps/ribbon_sbc_core.json
"""
from __future__ import annotations

import csv
import io
import json
import re
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path
from urllib.parse import unquote

from ..record import CallRecord, Leg, Stream
from ..sip import parse_message

# Q.850 causes that SIP gateways send for a refused media offer (RFC 3398 maps 488 to 88 in
# practice, many SBCs use 65 / 79 too). Only used when a CDR has no SIP status at all.
Q850_MEDIA_REFUSED = {65, 79, 88}


def _int(v):
    try:
        x = int(str(v).strip())
    except (TypeError, ValueError):
        return None
    return None if x < 0 or x == 0xFFFFFFFF else x


def _float(v):
    try:
        x = float(str(v).strip())
    except (TypeError, ValueError):
        return None
    return None if x < 0 else x


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _loss_pct(lost, received):
    if lost is None or received is None or lost + received == 0:
        return None
    return 100.0 * lost / (lost + received)


def _answered_leg(role, call_id, status, duration):
    leg = Leg(role=role, call_id=call_id, offerer="far" if role == "external" else "sbc",
              final_status=status, ack_received=True if status == 200 else None)
    return leg


# ======================================================================== FreeSWITCH

def _fs_vars(xml_text: str) -> dict:
    root = ET.fromstring(xml_text)
    v = root.find("variables")
    out = {}
    if v is not None:
        for e in v:
            out[e.tag] = unquote(e.text or "")
    return out


def freeswitch_xml_cdrs(paths: list[str], external_direction: str = "inbound") -> list[CallRecord]:
    """FreeSWITCH XML CDRs (one file per channel, or several <cdr> in one file) -> one record per call.

    The A-leg (direction=inbound by default) is the external leg; the B-leg it bridged to is internal.
    """
    chans = []
    for p in paths:
        text = Path(p).read_text(errors="replace")
        for m in re.finditer(r"<cdr\b.*?</cdr>", text, re.S):
            try:
                chans.append(_fs_vars(m.group(0)))
            except ET.ParseError:
                continue
    by_uuid = {c.get("uuid"): c for c in chans if c.get("uuid")}
    records, used = [], set()
    for c in chans:
        if c.get("direction", "inbound") != external_direction or c.get("uuid") in used:
            continue
        legs = [_fs_leg(c, "external")]
        other = by_uuid.get(c.get("bridge_uuid") or c.get("signal_bond") or c.get("last_bridge_to") or "")
        if other is None:
            other = next((o for o in chans if o.get("originator") == c.get("uuid")
                          or o.get("other_leg_unique_id") == c.get("uuid")), None)
        if other is not None and other is not c:
            legs.append(_fs_leg(other, "internal"))
            used.add(other.get("uuid"))
            legs[0].link_id, legs[1].link_id = legs[1].call_id, legs[0].call_id
        used.add(c.get("uuid"))
        rec = CallRecord(call_id=c.get("sip_call_id") or c.get("uuid") or "unknown",
                         channel="whatsapp" if "whatsapp" in (c.get("sip_from_host", "") + c.get("sip_user_agent", "")).lower() else "sip",
                         duration_s=_float(c.get("billsec")), legs=legs, source="freeswitch_xml_cdr",
                         tags={k: c[k] for k in ("sip_profile_name", "sip_network_ip") if c.get(k)})
        records.append(rec)
    return records


def _fs_leg(v: dict, role: str) -> Leg:
    status = _int(v.get("sip_term_status"))
    answered = (_int(v.get("billsec")) or 0) > 0 or bool(v.get("answer_epoch") not in (None, "", "0"))
    if status is None:
        status = 200 if answered else None
    elif answered and status != 200:
        status = 200   # sip_term_status is the BYE's outcome on answered calls
    leg = Leg(role=role, call_id=v.get("sip_call_id"), final_status=status,
              offerer="far" if v.get("direction") == "inbound" else "sbc",
              ack_received=True if status == 200 else None)
    remote, local = v.get("switch_r_sdp"), v.get("rtp_local_sdp_str")
    if leg.offerer == "far":
        leg.offer_sdp, leg.answer_sdp = remote, local
    else:
        leg.offer_sdp, leg.answer_sdp = local, remote
    if status and status >= 300:
        leg.rejection_sdp, leg.answer_sdp = None, None
    rx, tx = _int(v.get("rtp_audio_in_packet_count")), _int(v.get("rtp_audio_out_packet_count"))
    st_in, st_out = Stream(received=rx), Stream(sent=tx)
    lost = _int(v.get("rtp_audio_in_jitter_loss_count") or v.get("rtp_audio_in_skip_packet_count"))
    if v.get("rtp_audio_in_jitter_loss_rate") not in (None, ""):
        st_in.loss_pct = _float(v.get("rtp_audio_in_jitter_loss_rate"))
    elif lost is not None and rx is not None and v.get("rtp_audio_in_jitter_loss_count") is not None:
        st_in.lost, st_in.loss_pct = lost, _loss_pct(lost, rx)
    jit = _float(v.get("rtp_audio_in_mean_jitter") or v.get("rtp_audio_in_jitter_max_variance"))
    if v.get("rtp_audio_in_mean_jitter") is not None:
        st_in.jitter_ms = jit
    leg.streams = {"in": st_in, "out": st_out}
    if v.get("rtp_has_crypto") and rx:
        leg.notes.append(f"SRTP ({v.get('rtp_has_crypto')}) in use; the CDR has no SRTP authentication counter")
    leg.notes.append("from a FreeSWITCH XML CDR: counts only, no payload types or SRTP checks")
    return leg


_FS_TRACE = re.compile(r"^\s*(recv|send) \d+ bytes (?:from|to) (\w+)/\[?([0-9a-fA-F.:]+?)\]?:(\d+) at (\d\d):(\d\d):(\d\d)\.(\d+):\s*$")
_FS_RULE = re.compile(r"^\s*-{20,}\s*$")


def sip_from_freeswitch_log(text: str, local_ip_for, day_start_epoch: float = 0.0):
    """sofia SIP trace in freeswitch.log (`sofia global siptrace on`) -> SipMessage list.

    Each message is "recv|send N bytes from|to proto/[ip]:port at HH:MM:SS.uuuuuu:" then the
    message between two rules of dashes. Times are seconds of day, plus day_start_epoch.
    """
    out, cur, body, inside = [], None, [], False
    for line in text.splitlines():
        h = _FS_TRACE.match(line)
        if h:
            cur, body, inside = h, [], False
            continue
        if cur is None:
            continue
        if _FS_RULE.match(line):
            if inside:
                d, proto, peer, port, hh, mm, ss, frac = cur.groups()
                ts = day_start_epoch + int(hh) * 3600 + int(mm) * 60 + int(ss) + float("0." + frac)
                lp = f"{local_ip_for(peer)}:0"
                src, dst = (f"{peer}:{port}", lp) if d == "recv" else (lp, f"{peer}:{port}")
                txt = "\n".join(l[3:] if l.startswith("   ") else l for l in body).strip("\n") + "\n"
                m = parse_message(txt, ts, d == "send", src, dst)
                m.transport = proto.lower()
                out.append(m)
                cur = None
            inside = not inside
            continue
        if inside:
            body.append(line)
    return out


# ======================================================================== AudioCodes

def _ac_rows(text: str):
    """Tabular syslog CDRs: a title line, then value lines. Yields dicts keyed by title."""
    titles = None
    for line in text.splitlines():
        i = line.find("|")
        if i < 0:
            continue
        cells = [c.strip() for c in line[i + 1:].split("|")]
        first = cells[0] if cells else ""
        if first in ("CDRReportType", "SBCReportType", "MediaReportType") or (titles is None and "SIPCallId" in cells):
            titles = cells
            continue
        if titles and first:
            yield {titles[k]: cells[k] for k in range(min(len(titles), len(cells))) if titles[k]}


def audiocodes_cdrs(paths: list[str]) -> list[CallRecord]:
    sig: dict[str, dict] = {}
    media: dict[str, dict] = {}
    for p in paths:
        for r in _ac_rows(Path(p).read_text(errors="replace")):
            kind = r.get("CDRReportType") or r.get("SBCReportType") or r.get("MediaReportType") or ""
            cid = r.get("SIPCallId")
            if not cid:
                continue
            if kind == "CALL_END":
                sig[cid] = r
            elif kind == "MEDIA_END" and (r.get("MediaType", "audio") or "audio") == "audio":
                media[cid] = r
    sessions = defaultdict(list)
    for cid, r in sig.items():
        sessions[r.get("SessionId") or cid].append(r)
    records = []
    for sess, rows in sessions.items():
        legs = []
        for r in sorted(rows, key=lambda r: 0 if r.get("Orig") == "RMT" else 1):
            role = "external" if r.get("Orig") == "RMT" and not any(l.role == "external" for l in legs) else "internal"
            legs.append(_ac_leg(r, media.get(r["SIPCallId"]), role))
        if len(legs) == 2:
            legs[0].link_id, legs[1].link_id = legs[1].call_id, legs[0].call_id
        ext = next((l for l in legs if l.role == "external"), legs[0])
        durat = _float(next((r.get("Durat") or r.get("Duration") for r in rows if r.get("SIPCallId") == ext.call_id), None))
        records.append(CallRecord(call_id=ext.call_id or sess, duration_s=durat, legs=legs, source="audiocodes_cdr",
                                  tags={"ip_group": rows[0].get("IPGroup (description)", "")} if rows[0].get("IPGroup (description)") else {}))
    return records


def _ac_leg(r: dict, m: dict | None, role: str) -> Leg:
    reason = (r.get("SIPTrmReason") or "").strip()
    connected = bool((r.get("ConnectTime") or "").strip()) and (_int(r.get("Durat")) or 0) > 0
    status = _int(reason) if reason.isdigit() else (200 if connected or reason == "BYE" else None)
    leg = _answered_leg(role, r.get("SIPCallId"), status, None)
    if status is None and reason:
        leg.notes.append(f"SIP termination reason {reason} ({r.get('SIPTermDesc', '')})")
    leg.final_reason = r.get("SIPTermDesc") or None
    if m:
        rx, tx = _int(m.get("InPackets")), _int(m.get("OutPackets"))
        lost_in, lost_out = _int(m.get("LocalPackLoss")), _int(m.get("RemotePackLoss"))
        rate = 48000 if "opus" in (m.get("Coder") or "").lower() else 8000
        jit = _int(m.get("RTPjitter"))
        leg.streams = {
            "in": Stream(received=rx, lost=lost_in, loss_pct=_loss_pct(lost_in, rx),
                         jitter_ms=(1000.0 * jit / rate) if jit is not None else None),
            "out": Stream(sent=tx, lost=lost_out, loss_pct=_loss_pct(lost_out, tx)),
        }
        if m.get("RtpIp") or m.get("RemoteRtpIp"):
            leg.streams["out"].dest = [f"{m.get('RtpIp') or m.get('RemoteRtpIp')}:{m.get('RtpPort') or m.get('RemoteRtpPort') or 0}"]
    leg.notes.append("from an AudioCodes CDR: counts only, no payload types or SRTP checks")
    return leg


# ======================================================================== Oracle (Acme Packet) SBC

def _radius_detail(text: str):
    rec = {}
    for line in text.splitlines():
        if not line.strip():
            if rec:
                yield rec
            rec = {}
            continue
        if "=" in line and line[:1] in (" ", "\t"):
            k, _, v = line.partition("=")
            rec[_norm(k)] = v.strip().strip('"')
    if rec:
        yield rec


def _oracle_rows(path: str):
    text = Path(path).read_text(errors="replace")
    if re.search(r"^\s+Acme-", text, re.M):
        yield from _radius_detail(text)
        return
    for row in csv.DictReader(io.StringIO(text)):
        yield {_norm(k): (v or "").strip().strip('"') for k, v in row.items() if k}


def oracle_cdrs(paths: list[str], external_side: str = "calling") -> list[CallRecord]:
    """Oracle SBC Stop records -> records. The calling party's side is external by default.

    The SBC relays media, so what it sent one way is what it received the other way; with
    transcoding that no longer holds, and those counts are left unknown (set relay=False).
    """
    def g(r, name):
        return r.get(_norm(name))

    records = []
    for p in paths:
        for r in _oracle_rows(p):
            if (g(r, "Acct-Status-Type") or "Stop").lower() not in ("stop", "2"):
                continue
            ext_side, int_side = ("Calling", "Called") if external_side == "calling" else ("Called", "Calling")
            secs = _int(g(r, "Acct-Session-Time"))
            disp = (g(r, "Acme-Session-Disposition") or "").lower()
            answered = (secs or 0) > 0 or disp in ("3", "answered")
            cause = _int(g(r, "Acme-Disconnect-Cause"))
            status = 200 if answered else (488 if cause in Q850_MEDIA_REFUSED else None)
            legs = []
            for role, side, cid in (("external", ext_side, g(r, "Acme-Session-Ingress-CallId")),
                                    ("internal", int_side, g(r, "Acme-Session-Egress-CallId"))):
                leg = _answered_leg(role, cid, status, secs)
                if status == 488 and not answered:
                    leg.notes.append(f"no SIP status in the CDR; Q.850 cause {cause} is what gateways send for a refused offer")
                if answered:
                    rx = _int(g(r, f"Acme-{side}-Packets_FS1"))
                    other = "Called" if side == "Calling" else "Calling"
                    lost = _int(g(r, f"Acme-{side}-RTP-Packets-Lost_FS1"))
                    rtcp_lost = _int(g(r, f"Acme-{side}-RTCP-Packets-Lost_FS1"))
                    jit = _float(g(r, f"Acme-{side}-RTP-Avg-Jitter_FS1"))
                    sent_out = _int(g(r, f"Acme-{other}-Packets_FS1"))
                    leg.streams = {
                        "in": Stream(received=rx, lost=lost, loss_pct=_loss_pct(lost, rx), jitter_ms=jit),
                        "out": Stream(sent=sent_out, lost=rtcp_lost, loss_pct=_loss_pct(rtcp_lost, sent_out)),
                    }
                    leg.notes.append("from an Oracle SBC CDR: SBC->far 'sent' is the other side's received count (media relay)")
                legs.append(leg)
            legs[0].link_id, legs[1].link_id = legs[1].call_id, legs[0].call_id
            records.append(CallRecord(call_id=legs[0].call_id or g(r, "Acct-Session-Id") or "unknown",
                                      duration_s=secs, legs=legs, source="oracle_sbc_cdr",
                                      tags={k: v for k, v in (("ingress_realm", g(r, "Acme-Session-Ingress-Realm")),
                                                              ("egress_realm", g(r, "Acme-Session-Egress-Realm"))) if v}))
    return records


# ======================================================================== Ribbon SBC Core

RIBBON_FIELDS = ["record_type", "call_id_ingress", "call_id_egress", "duration_s", "sip_status", "disconnect_cause_q850",
                 "ingress_packets_received", "ingress_packets_sent", "ingress_packets_lost", "ingress_jitter_ms",
                 "egress_packets_received", "egress_packets_sent", "egress_packets_lost", "egress_jitter_ms"]


def ribbon_cdrs(paths: list[str], field_map_path: str) -> list[CallRecord]:
    """Ribbon SBC Core accounting CSV -> records, using a field map {field: 1-based column number}.

    Only STOP records are read. Ingress = external leg, egress = internal leg.
    """
    fmap = json.loads(Path(field_map_path).read_text())
    cols = {k: int(v) - 1 for k, v in fmap.items() if k in RIBBON_FIELDS and isinstance(v, int)}
    if "call_id_ingress" not in cols:
        raise ValueError(f"{field_map_path}: fill in at least call_id_ingress (column numbers from your release's CDR Field Descriptions)")
    stop = str(fmap.get("stop_record_value", "STOP"))

    def get(row, k):
        i = cols.get(k)
        return row[i].strip().strip('"') if i is not None and i < len(row) else None

    records = []
    for p in paths:
        for row in csv.reader(io.StringIO(Path(p).read_text(errors="replace"))):
            if not row or ("record_type" in cols and get(row, "record_type") != stop):
                continue
            secs = _float(get(row, "duration_s"))
            status = _int(get(row, "sip_status"))
            cause = _int(get(row, "disconnect_cause_q850"))
            if status is None:
                status = 200 if (secs or 0) > 0 else (488 if cause in Q850_MEDIA_REFUSED else None)
            legs = []
            for role, side in (("external", "ingress"), ("internal", "egress")):
                leg = _answered_leg(role, get(row, f"call_id_{side}"), status, secs)
                rx, tx = _int(get(row, f"{side}_packets_received")), _int(get(row, f"{side}_packets_sent"))
                lost = _int(get(row, f"{side}_packets_lost"))
                leg.streams = {"in": Stream(received=rx, lost=lost, loss_pct=_loss_pct(lost, rx),
                                            jitter_ms=_float(get(row, f"{side}_jitter_ms"))),
                               "out": Stream(sent=tx)}
                leg.notes.append("from a Ribbon SBC Core CDR via a field map: counts only")
                legs.append(leg)
            legs[0].link_id, legs[1].link_id = legs[1].call_id, legs[0].call_id
            records.append(CallRecord(call_id=legs[0].call_id or "unknown", duration_s=secs, legs=legs,
                                      source="ribbon_sbc_cdr"))
    return records


def records_from_sip(msgs, external_ips: list[str]) -> list[CallRecord]:
    """SIP only (from a log) -> one record per external Call-ID: enough for setup failures (488, port 0,
    lost ACK); media fields stay unknown, so answered calls come out as insufficient_data."""
    from ..sip import build_leg
    by = defaultdict(list)
    for m in msgs:
        if m.call_id:
            ips = {x.rsplit(":", 1)[0] for x in (m.src or "", m.dst or "")}
            by[(m.call_id, "external" if ips & set(external_ips) else "internal")].append(m)
    out = []
    for (cid, role), ms in by.items():
        leg, a, e = build_leg(role, ms)
        if not leg.call_id:
            continue
        leg.notes.append("SIP from a log only: no media counters")
        out.append(CallRecord(call_id=cid, legs=[leg], duration_s=(e - a) if a and e else None, source="sip_log"))
    return out
