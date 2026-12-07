"""Read classic pcap files (no dependencies) and measure media per stream.

Link types: Ethernet, Linux cooked v1/v2 (tcpdump -i any), NFLOG (tcpdump -i nflog:N), raw IP.
pcapng is not supported: convert with `editcap -F pcap in.pcapng out.pcap`.
"""
from __future__ import annotations

import hashlib
import ipaddress
import struct
from collections import Counter
from dataclasses import dataclass

STUN_COOKIE = b"\x21\x12\xa4\x42"
SIP_STARTS = (b"INVITE ", b"ACK ", b"BYE ", b"CANCEL ", b"OPTIONS ", b"PRACK ", b"UPDATE ",
              b"INFO ", b"REGISTER ", b"NOTIFY ", b"REFER ", b"SIP/2.0 ")
G711_SILENCE = {0: {0xFF, 0x7F, 0xFE, 0x7E}, 8: {0xD5, 0x55, 0xD4, 0x54}}


@dataclass
class Packet:
    ts: float
    src: str
    sport: int
    dst: str
    dport: int
    payload: bytes
    icmp_unreach: tuple[str, int, str, int] | None = None  # original (src, sport, dst, dport)

    @property
    def kind(self) -> str:
        if self.icmp_unreach:
            return "icmp"
        p = self.payload
        if p.startswith(SIP_STARTS):
            return "sip"
        if len(p) >= 20 and p[0] < 4 and p[4:8] == STUN_COOKIE:
            return "stun"
        if p and 20 <= p[0] <= 63:
            return "dtls"
        if len(p) >= 12 and p[0] >> 6 == 2:
            return "rtcp" if 192 <= p[1] <= 223 else "rtp"
        return "other"


def _ip_payload(ip: bytes):
    """Return (src, dst, proto, l4) for an IPv4/IPv6 packet."""
    if not ip:
        return None
    v = ip[0] >> 4
    if v == 4 and len(ip) >= 20:
        ihl = (ip[0] & 0x0F) * 4
        return (str(ipaddress.IPv4Address(ip[12:16])), str(ipaddress.IPv4Address(ip[16:20])), ip[9], ip[ihl:])
    if v == 6 and len(ip) >= 40:
        return (str(ipaddress.IPv6Address(ip[8:24])), str(ipaddress.IPv6Address(ip[24:40])), ip[6], ip[40:])
    return None


def _nflog_payload(pkt: bytes) -> bytes:
    off = 4
    while off + 4 <= len(pkt):
        tlv_len, tlv_type = struct.unpack("<HH", pkt[off:off + 4])
        if tlv_len < 4:
            break
        if tlv_type == 9:  # NFULA_PAYLOAD
            return pkt[off + 4:off + tlv_len]
        off += (tlv_len + 3) & ~3
    return b""


def read_pcap(path: str):
    with open(path, "rb") as fh:
        data = fh.read()
    if len(data) < 24:
        return
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        e = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        e = ">"
    else:
        raise ValueError(f"{path}: not a libpcap file (pcapng? convert with editcap -F pcap)")
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    linktype = struct.unpack(e + "I", data[20:24])[0] & 0xFFFF
    off = 24
    while off + 16 <= len(data):
        sec, frac, incl, _ = struct.unpack(e + "IIII", data[off:off + 16])
        pkt = data[off + 16:off + 16 + incl]
        off += 16 + incl
        ts = sec + frac / (1e9 if nano else 1e6)
        if linktype == 1:
            eth, p = struct.unpack("!H", pkt[12:14])[0], 14
            while eth == 0x8100:
                eth, p = struct.unpack("!H", pkt[p + 2:p + 4])[0], p + 4
            ip = pkt[p:]
        elif linktype == 113:
            ip = pkt[16:]
        elif linktype == 276:
            ip = pkt[20:]
        elif linktype == 239:
            ip = _nflog_payload(pkt)
        elif linktype in (101, 12, 228, 229):
            ip = pkt
        else:
            continue
        r = _ip_payload(ip)
        if not r:
            continue
        src, dst, proto, l4 = r
        if proto == 17 and len(l4) >= 8:
            sport, dport, ulen = struct.unpack("!HHH", l4[:6])
            yield Packet(ts, src, sport, dst, dport, l4[8:ulen] if ulen >= 8 else l4[8:])
        elif proto in (1, 58) and len(l4) >= 8:
            itype = l4[0]
            if (proto == 1 and itype == 3) or (proto == 58 and itype == 1):
                inner = _ip_payload(l4[8:])
                if inner and inner[2] == 17 and len(inner[3]) >= 4:
                    osp, odp = struct.unpack("!HH", inner[3][:4])
                    yield Packet(ts, src, 0, dst, 0, b"", (inner[0], osp, inner[1], odp))


# ------------------------------------------------------------------ media measurements

def rtp_pt(p: bytes) -> int:
    return p[1] & 0x7F


def loss_from_seqs(seqs_by_ssrc: dict[int, list[int]]) -> tuple[int, int]:
    """(expected, received) after unwrapping 16-bit sequence numbers per SSRC."""
    expected = received = 0
    for seqs in seqs_by_ssrc.values():
        if not seqs:
            continue
        ext, cycles, prev = [], 0, seqs[0]
        for q in seqs:
            if q < prev and prev - q > 30000:
                cycles += 65536
            ext.append(q + cycles)
            prev = q
        expected += max(ext) - min(ext) + 1
        received += len(set(ext))
    return expected, received


def g711_silent(p: bytes) -> bool:
    pt = rtp_pt(p)
    body = p[12 + 4 * (p[0] & 0x0F):]
    return pt in G711_SILENCE and bool(body) and sum(b in G711_SILENCE[pt] for b in body) / len(body) > 0.9


def stun_counts(pkts: list[Packet]) -> Counter:
    c = Counter()
    for p in pkts:
        t = struct.unpack("!H", p.payload[:2])[0]
        c[{0x0001: "request", 0x0101: "success", 0x0111: "error"}.get(t, "other")] += 1
    return c


def dtls_certificates(pkts: list[Packet]) -> list[bytes]:
    """DER certificates from unfragmented DTLS 1.2 Certificate messages (DTLS 1.3 encrypts them)."""
    certs = []
    for p in pkts:
        data, off = p.payload, 0
        while off + 13 <= len(data):
            ctype = data[off]
            rlen = struct.unpack("!H", data[off + 11:off + 13])[0]
            rec = data[off + 13:off + 13 + rlen]
            off += 13 + rlen
            if ctype != 22 or len(rec) < 12:
                continue
            hoff = 0
            while hoff + 12 <= len(rec):
                htype = rec[hoff]
                hlen = int.from_bytes(rec[hoff + 1:hoff + 4], "big")
                frag_off = int.from_bytes(rec[hoff + 6:hoff + 9], "big")
                frag_len = int.from_bytes(rec[hoff + 9:hoff + 12], "big")
                body = rec[hoff + 12:hoff + 12 + frag_len]
                hoff += 12 + frag_len
                if htype == 11 and frag_off == 0 and frag_len == hlen and len(body) >= 6:
                    clen = int.from_bytes(body[3:6], "big")
                    der = body[6:6 + clen]
                    if len(der) == clen:
                        certs.append(der)
    return certs


def fingerprint_of(der: bytes, algo: str) -> str:
    h = hashlib.new(algo.lower().replace("-", ""), der).hexdigest().upper()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))
