"""SIP message parsing, and turning one leg's messages into Leg signaling fields."""
from __future__ import annotations

import re
from dataclasses import dataclass

from .record import Leg, Reinvite

_START = re.compile(r"^(?:[A-Z]+ \S+ SIP/2\.0|SIP/2\.0 \d{3}.*)$")
_COMPACT = {"i": "call-id", "m": "contact", "e": "content-encoding", "l": "content-length",
            "c": "content-type", "f": "from", "s": "subject", "k": "supported", "t": "to", "v": "via"}

WARNING_CODES = {
    300: "Incompatible network protocol", 301: "Incompatible network address formats",
    302: "Incompatible transport protocol", 303: "Incompatible bandwidth units",
    304: "Media type not available", 305: "Incompatible media format",
    306: "Attribute not understood", 307: "Session description parameter not understood",
}


@dataclass
class SipMessage:
    start_line: str
    headers: dict[str, list[str]]
    body: str
    ts: float | None = None
    from_sbc: bool | None = None   # True = the SBC sent it, False = the SBC received it
    src: str | None = None
    dst: str | None = None
    transport: str | None = None   # udp / tcp / tls, when the source says

    @property
    def is_request(self) -> bool:
        return not self.start_line.startswith("SIP/2.0")

    @property
    def method(self) -> str | None:
        parts = self.start_line.split()
        return parts[0] if self.is_request and parts else None

    @property
    def status(self) -> int | None:
        if self.is_request:
            return None
        m = re.match(r"SIP/2\.0\s+(\d{3})", self.start_line)
        return int(m.group(1)) if m else None

    @property
    def reason(self) -> str:
        return "" if self.is_request else " ".join(self.start_line.split()[2:])

    def header(self, name: str) -> str | None:
        v = self.headers.get(name.lower())
        return v[0] if v else None

    @property
    def call_id(self) -> str | None:
        return self.header("call-id")

    @property
    def cseq(self) -> tuple[int, str]:
        m = re.match(r"\s*(\d+)\s*([A-Za-z]*)", self.header("cseq") or "")
        return (int(m.group(1)), m.group(2).upper() or "X") if m else (0, "X")

    @property
    def to_tag(self) -> bool:
        return ";tag=" in (self.header("to") or "").replace(" ", "")

    def sdp_text(self) -> str | None:
        ctype = (self.header("content-type") or "").lower()
        if self.body.strip() and ("sdp" in ctype or self.body.lstrip().startswith("v=0")):
            return self.body
        return None


def parse_message(text: str, ts: float | None = None, from_sbc: bool | None = None,
                  src: str | None = None, dst: str | None = None) -> SipMessage:
    text = text.replace("\r\n", "\n").lstrip("\n")
    head, _, body = text.partition("\n\n")
    lines = head.split("\n")
    headers: dict[str, list[str]] = {}
    last = None
    for line in lines[1:]:
        if line[:1] in (" ", "\t") and last:
            headers[last][-1] += " " + line.strip()
            continue
        name, _, val = line.partition(":")
        name = _COMPACT.get(name.strip().lower(), name.strip().lower())
        headers.setdefault(name, []).append(val.strip())
        last = name
    return SipMessage(lines[0].strip(), headers, body, ts, from_sbc, src, dst)


def split_messages(text: str) -> list[str]:
    """Split a plain-text SIP trace into messages, one per start line."""
    out: list[list[str]] = []
    for line in text.replace("\r\n", "\n").split("\n"):
        if _START.match(line.strip()):
            out.append([line.strip()])
        elif out:
            out[-1].append(line)
    return ["\n".join(m).strip("\n") + "\n" for m in out]


def warning_code(w: str) -> int | None:
    m = re.match(r"\s*(\d{3})", w)
    return int(m.group(1)) if m else None


def build_leg(role: str, msgs: list[SipMessage]) -> tuple[Leg, float | None, float | None]:
    """Fill a Leg's signaling fields from the messages of one Call-ID.

    Returns (leg, answer_ts, end_ts) with absolute timestamps from the messages.
    """
    leg = Leg(role=role)
    msgs = sorted(msgs, key=lambda m: (m.ts is None, m.ts or 0))
    initial = [m for m in msgs if m.method == "INVITE" and not m.to_tag]
    if not initial:
        return leg, None, None
    leg.call_id = initial[0].call_id
    # Retransmissions share a CSeq; a challenge makes the caller send a new INVITE with a higher one.
    cseqs = sorted({m.cseq[0] for m in initial})
    carrying = max(cseqs)
    inv = next(m for m in initial if m.cseq[0] == carrying)
    leg.offerer = "sbc" if inv.from_sbc else "far"
    for m in msgs:
        if not m.is_request and m.cseq == (cseqs[0], "INVITE") and m.status in (401, 407) and len(cseqs) > 1:
            leg.challenged = True
        if m.header("x-orig-call-id") and m.method == "INVITE":
            leg.link_id = m.header("x-orig-call-id")
    final = next((m for m in msgs if not m.is_request and m.cseq == (carrying, "INVITE")
                  and (m.status or 0) >= 200), None)
    early = next((m for m in msgs if not m.is_request and m.cseq == (carrying, "INVITE")
                  and 180 <= (m.status or 0) < 200 and m.sdp_text()), None)
    answer_ts = end_ts = None
    offer = inv.sdp_text()
    if final:
        leg.final_status, leg.final_reason = final.status, final.reason
        leg.warnings = list(final.headers.get("warning", []))
        if final.status == 200:
            answer_ts = final.ts
            if early is not None:
                leg.early_sdp = early.sdp_text()
                leg.early_ts = (early.ts - answer_ts) if (early.ts is not None and answer_ts is not None) else None
            ans = final.sdp_text() or (early.sdp_text() if early else None)
            if offer:
                leg.offer_sdp, leg.answer_sdp = offer, ans
            else:  # late offer: offer in 200, answer in ACK
                ack = next((m for m in msgs if m.method == "ACK" and m.cseq[0] == carrying and m.sdp_text()), None)
                leg.offer_sdp, leg.answer_sdp = ans, ack.sdp_text() if ack else None
                leg.offerer = "far" if leg.offerer == "sbc" else "sbc"
            leg.ack_received = any(m.method == "ACK" and m.cseq[0] == carrying for m in msgs)
        else:
            leg.offer_sdp = offer
            leg.rejection_sdp = final.sdp_text()
    else:
        leg.offer_sdp = offer
    # Re-INVITEs (in-dialog INVITEs) and their answers
    for m in msgs:
        if m.method == "INVITE" and m.to_tag:
            resp = next((r for r in msgs if not r.is_request and r.cseq == m.cseq and r.call_id == m.call_id
                         and (r.status or 0) >= 200 and r.from_sbc != m.from_sbc), None)
            rel = (m.ts - answer_ts) if (m.ts is not None and answer_ts is not None) else 0.0
            leg.reinvites.append(Reinvite(ts=rel, sent_by="sbc" if m.from_sbc else "far",
                                          status=resp.status if resp else None, offer_sdp=m.sdp_text(),
                                          answer_sdp=resp.sdp_text() if resp else None))
        if m.method in ("BYE", "CANCEL") and end_ts is None:
            end_ts = m.ts
    return leg, answer_ts, end_ts
