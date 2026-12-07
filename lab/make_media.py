"""Build the RTP that SIPp replays (play_pcap_audio) for scenarios whose media must be exact.

SIPp copies each packet's UDP payload as it is, at the pcap's timing, so a fault built into
these packets reaches the SBC unchanged:

  dtmf_pt     PCMU (PT 0) with RFC 4733 digit events sent as PT 96, while the SDP maps
              telephone-event to 101: the receiver ignores the digits.
  srtp_roc    SDES-SRTP PCMU whose sequence number wraps past 65535 at about 5 s. The sender
              keeps its rollover counter (ROC) at 0 after the wrap, as a buggy relay does.
  srtp_rekey  SDES-SRTP PCMU that keeps using the first key after a re-INVITE gives a new one.

Usage: python3 make_media.py <kind> <out.pcap>
"""
from __future__ import annotations

import math
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from sipdiag.srtp import SrtpContext  # noqa: E402

# Fixed lab keys (base64 of 30 bytes: 16-byte master key + 14-byte salt). Lab only.
KEY1 = "WnQ0dFhKcGhIcXhGNUt3ZXJ3NlVvc2hxbm1QTXJ6"
KEY2 = "UGx1bVR3b0tleUFmdGVyVGhlUmVJbnZpdGUxMjM0"
SSRC = 0x4E455430  # "NET0"
SECONDS = 15


def _ulaw(sample: int) -> int:
    bias, clip = 0x84, 32635
    sign = 0x80 if sample < 0 else 0
    sample = min(abs(sample), clip) + bias
    exp = 7
    for e in range(7, -1, -1):
        if sample & (0x4000 >> (7 - e)):
            exp = e
            break
    mant = (sample >> (exp + 3)) & 0x0F
    return ~(sign | (exp << 4) | mant) & 0xFF


def _tone(n: int, start: int) -> bytes:
    return bytes(_ulaw(int(8000 * math.sin(2 * math.pi * 1000 * (start + i) / 8000))) for i in range(n))


def _rtp(pt: int, seq: int, ts: int, payload: bytes, marker: bool = False) -> bytes:
    return struct.pack("!BBHII", 0x80, (0x80 if marker else 0) | pt, seq & 0xFFFF, ts & 0xFFFFFFFF, SSRC) + payload


def _udp_frame(payload: bytes) -> bytes:
    # Ethernet + IPv4 + UDP. SIPp rewrites the addresses and ports when it replays.
    udp = struct.pack("!HHHH", 6000, 6000, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                     bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]))
    return b"\x00\x11\x22\x33\x44\x55" + b"\x66\x77\x88\x99\xaa\xbb" + b"\x08\x00" + ip + udp


def packets(kind: str):
    """(time, rtp bytes) for the whole call."""
    out = []
    seq = 65300 if kind == "srtp_roc" else 1000
    ts = 0
    for i in range(SECONDS * 50):
        t = i * 0.02
        # dtmf_pt: digit "5" for 200 ms at 3 s and 6 s, as RFC 4733 events on PT 96
        if kind == "dtmf_pt" and any(d <= t < d + 0.2 for d in (3.0, 6.0)):
            start = min(d for d in (3.0, 6.0) if d <= t)
            dur = int((t - start) * 8000) + 160
            end = t + 0.02 >= start + 0.2
            ev = struct.pack("!BBH", 5, (0x80 if end else 0) | 10, dur)
            out.append((t, _rtp(96, seq, int(start * 8000), ev, marker=(t == start))))
        else:
            out.append((t, _rtp(0, seq, ts, _tone(160, ts))))
        seq += 1
        ts += 160
    return out


def protect_all(kind: str, pkts):
    if kind not in ("srtp_roc", "srtp_rekey"):
        return pkts
    ctx = SrtpContext("AES_CM_128_HMAC_SHA1_80", KEY1)
    out = []
    for t, p in pkts:
        seq = struct.unpack("!H", p[2:4])[0]
        # A correct sender would use ROC 1 after the wrap; this one stays at 0 (srtp_roc).
        # srtp_rekey: KEY1 throughout, although the re-INVITE at 5 s moved to KEY2.
        out.append((t, ctx.protect(p, roc=0)))
        del seq
    return out


def write_pcap(path: str, pkts):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for t, p in pkts:
            fr = _udp_frame(p)
            sec = int(1_700_000_000 + t)
            usec = int(round((t % 1) * 1e6)) % 1_000_000
            f.write(struct.pack("<IIII", sec, usec, len(fr), len(fr)) + fr)


if __name__ == "__main__":
    kind, out = sys.argv[1], sys.argv[2]
    write_pcap(out, protect_all(kind, packets(kind)))
