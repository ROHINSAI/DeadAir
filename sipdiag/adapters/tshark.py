"""Adapter: `tshark -q -z rtp,streams` output -> per-stream counts on an existing CallRecord.

The call-data doc (Approach 2, step 2) uses tshark to rebuild streams from captures whose SIP is
encrypted:  tshark -r leg.pcap -d udp.port==<low>-<high>,rtp -q -z rtp,streams
The SIP (and so the SDP addresses) comes from the SBC's logs, via the JSON record.
"""
from __future__ import annotations

import re

from ..record import CallRecord
from ..sdp import parse_sdp

_ROW = re.compile(r"^\s*(?P<start>[\d.]+)\s+(?P<end>[\d.]+)\s+(?P<src>\S+)\s+(?P<sport>\d+)\s+(?P<dst>\S+)\s+"
                  r"(?P<dport>\d+)\s+(?P<ssrc>0x[0-9A-Fa-f]+)\s+(?P<payload>.+?)\s+(?P<pkts>\d+)\s+(?P<lost>-?\d+)\s+\((?P<pct>-?[\d.]+)%\)")


def parse_rtp_streams(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        m = _ROW.match(line)
        if m:
            d = m.groupdict()
            out.append({"src": d["src"], "sport": int(d["sport"]), "dst": d["dst"], "dport": int(d["dport"]),
                        "ssrc": d["ssrc"], "payload": d["payload"].strip(), "pkts": int(d["pkts"]),
                        "lost": int(d["lost"]), "loss_pct": float(d["pct"]),
                        "start": float(d["start"]), "end": float(d["end"])})
    return out


def apply_tshark_streams(rec: CallRecord, streams: list[dict], vantage: str = "sbc"):
    """Fill stream counts from tshark rows matched by the SDP addresses of each leg.

    vantage "sbc": the capture was taken at the SBC, so rows *to* the SBC give "in".received and
    rows *from* the SBC give "out".sent. vantage "far": the opposite.
    """
    for leg in rec.legs:
        o, a = parse_sdp(leg.offer_sdp or ""), parse_sdp(leg.answer_sdp or "")
        sbc_sdp = o if leg.offerer == "sbc" else a
        sbc = sbc_sdp.audio_addr() if sbc_sdp else None
        if not sbc:
            continue
        rows_in = [s for s in streams if (s["dst"], s["dport"]) == sbc]
        rows_out = [s for s in streams if (s["src"], s["sport"]) == sbc]
        st_in, st_out = leg.streams["in"], leg.streams["out"]
        if vantage == "sbc":
            st_in.received = sum(r["pkts"] for r in rows_in)
            if rows_in:
                st_in.lost = sum(max(r["lost"], 0) for r in rows_in)
                exp = st_in.received + st_in.lost
                st_in.loss_pct = 100.0 * st_in.lost / exp if exp else 0.0
            st_out.sent = sum(r["pkts"] for r in rows_out)
            st_out.dest = sorted({f"{r['dst']}:{r['dport']}" for r in rows_out})
        else:
            st_in.sent = sum(r["pkts"] for r in rows_in)
            st_out.received = sum(r["pkts"] for r in rows_out)
            if rows_out:
                st_out.lost = sum(max(r["lost"], 0) for r in rows_out)
                exp = st_out.received + st_out.lost
                st_out.loss_pct = 100.0 * st_out.lost / exp if exp else 0.0
