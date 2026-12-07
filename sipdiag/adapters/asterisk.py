"""Adapter: an Asterisk-based SBC's own counters and log -> fields of a CallRecord.

This is the "SBC counters and media logs" source of Approach 1. Other SBC products need
their own small adapter that fills the same fields (see docs/SBC logging spec).
"""
from __future__ import annotations

import re

from ..record import CallRecord

_ROW = re.compile(r"^\s*(?:\S+\s+)?(?P<chan>[\w.-]+-[0-9a-f]{8})\s+\S+\s+\S+\s+"
                  r"(?P<rx>\d+)\s+(?P<rxlost>-?\d+)\s+\S+\s+\S+\s+(?P<tx>\d+)\s+(?P<txlost>-?\d+)")
_SRTP = re.compile(r"SRTCP? unprotect failed .*authentication failure(?: (\d+))?")
_FP = re.compile(r"Fingerprint provided by remote party does not match", re.I)
_DTLS_ERR = re.compile(r"DTLS.*(fail|error|timeout)", re.I)


def parse_channelstats(text: str) -> dict[str, dict[str, int]]:
    """`pjsip show channelstats` -> {channel: {rx, rx_lost, tx, tx_lost}}"""
    out = {}
    for line in text.splitlines():
        m = _ROW.match(line)
        if m:
            out[m["chan"]] = {"rx": int(m["rx"]), "rx_lost": int(m["rxlost"]),
                              "tx": int(m["tx"]), "tx_lost": int(m["txlost"])}
    return out


def apply_sbc_counters(rec: CallRecord, stats: dict[str, dict[str, int]], external_prefix: str = "wa-",
                       internal_prefix: str = "agent"):
    """Fill counts the captures did not give. Rx on a channel = stream "in", Tx = stream "out"."""
    for chan, s in stats.items():
        role = "external" if chan.startswith(external_prefix) else ("internal" if chan.startswith(internal_prefix) else None)
        leg = rec.leg(role) if role else None
        if not leg:
            continue
        if leg.streams["in"].received is None:
            leg.streams["in"].received = s["rx"]
        if leg.streams["out"].sent is None:
            leg.streams["out"].sent = s["tx"]
        leg.notes.append(f"SBC counters {chan}: rx {s['rx']} (lost {s['rx_lost']}), tx {s['tx']}")


def apply_sbc_log(rec: CallRecord, log_text: str):
    """SRTP authentication failures and DTLS errors that the SBC logged (RFC 3711 asks receivers to log them)."""
    ext = rec.leg("external")
    if not ext:
        return
    fails = 0
    for line in log_text.splitlines():
        m = _SRTP.search(line)
        if m and "SRTCP" not in line:
            fails = max(fails, int(m.group(1) or 1))
        if _FP.search(line):
            ext.dtls["fingerprint_match"] = False
            ext.dtls["handshake"] = "failed"
        elif _DTLS_ERR.search(line) and ext.dtls.get("handshake") != "complete":
            ext.dtls["handshake"] = "failed"
    if fails:
        st = ext.streams["in"]
        st.srtp_auth_failures = max(st.srtp_auth_failures or 0, fails)
        if st.srtp_checked is None:
            st.srtp_checked = st.received
        ext.notes.append(f"SBC log: {fails} SRTP authentication failures on packets from the far end")


# ---- SIP from the SBC's own log (res_pjsip_logger, `pjsip set logger on` or `debug=yes`).
# When SIP runs over TLS, as WhatsApp's does, a packet capture cannot read it; the SBC's log can.
_LOG_HDR = re.compile(r"^\[(?P<ts>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?)\][^<]*"
                      r"<--- (?P<dir>Received|Transmitting) SIP (?:request|response) \(\d+ bytes\) "
                      r"(?:from|to) (?P<proto>\w+):(?P<peer>\[?[0-9a-fA-F.:]+\]?):(?P<port>\d+) --->")
_LOG_LINE = re.compile(r"^\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d")


def sip_from_pjsip_log(log_text: str, local_ip_for, tz_offset_s: float = 0.0):
    """Asterisk pjsip logger blocks -> SipMessage list.

    local_ip_for(peer_ip) names the SBC address that talked to that peer (the log only names
    the peer). Log times are read as UTC plus tz_offset_s, so they line up with capture times.
    Each message carries `transport` (udp/tcp/tls) in its notes via the start of src/dst.
    """
    import calendar
    from datetime import datetime

    from ..sip import parse_message

    out = []
    cur = None

    def flush():
        if cur and cur["lines"]:
            text = "\n".join(cur["lines"]).strip("\n") + "\n"
            peer = f"{cur['peer']}:{cur['port']}"
            local = f"{local_ip_for(cur['peer'])}:0"
            src, dst = (peer, local) if cur["dir"] == "Received" else (local, peer)
            m = parse_message(text, cur["ts"], cur["dir"] == "Transmitting", src, dst)
            m.transport = cur["proto"].lower()
            out.append(m)

    for line in log_text.splitlines():
        h = _LOG_HDR.match(line)
        if h:
            flush()
            dt = datetime.strptime(h["ts"][:23], "%Y-%m-%d %H:%M:%S.%f" if "." in h["ts"] else "%Y-%m-%d %H:%M:%S")
            ts = calendar.timegm(dt.timetuple()) + dt.microsecond / 1e6 - tz_offset_s
            cur = {"ts": ts, "dir": h["dir"], "proto": h["proto"], "peer": h["peer"].strip("[]"),
                   "port": h["port"], "lines": []}
            continue
        if cur is None:
            continue
        if _LOG_LINE.match(line):
            flush()
            cur = None
            continue
        cur["lines"].append(line.rstrip("\r"))
    flush()
    return out


def subnet_matcher(sbc_ips: list[str], bits: int = 24):
    """Default local_ip_for: the SBC address on the same /bits network as the peer."""
    import ipaddress

    nets = [(ipaddress.ip_network(f"{ip}/{bits}", strict=False), ip) for ip in sbc_ips]

    def local_ip_for(peer: str) -> str:
        try:
            a = ipaddress.ip_address(peer)
        except ValueError:
            return sbc_ips[0]
        return next((ip for n, ip in nets if a in n), sbc_ips[0])
    return local_ip_for
