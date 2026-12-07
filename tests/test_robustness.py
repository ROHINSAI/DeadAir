"""Fuzz and soak tests: broken input must never crash the tool or turn into a confident guess.

Seeds are fixed so a failure reproduces. Set SIPDIAG_FUZZ_N to run more cases.
"""
from __future__ import annotations

import json
import os
import random
import struct
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "lab"))

from sipdiag.adapters.capture import _srtp_check, record_from_captures  # noqa: E402
from sipdiag.adapters.pcap import Packet, read_pcap  # noqa: E402
from sipdiag.config import load_config  # noqa: E402
from sipdiag.record import CallRecord, Stream  # noqa: E402
from sipdiag.rules import CAUSES, classify  # noqa: E402
from sipdiag.sdp import parse_sdp  # noqa: E402
from sipdiag.sip import build_leg, parse_message, split_messages  # noqa: E402
from sipdiag.srtp import SrtpContext  # noqa: E402

CFG = load_config()
N = int(os.environ.get("SIPDIAG_FUZZ_N", "400"))
LAB_CALLS = ROOT / "examples" / "records" / "lab_calls.json"

SDP = ("v=0\r\no=- 1 1 IN IP4 203.0.113.9\r\ns=-\r\nc=IN IP4 203.0.113.9\r\nt=0 0\r\n"
       "m=audio 4000 RTP/SAVP 111 0 101\r\na=rtpmap:111 opus/48000/2\r\na=rtpmap:101 telephone-event/8000\r\n"
       "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:WnQ0dFhKcGhIcXhGNUt3ZXJ3NlVvc2hxbm1QTXJ6\r\n"
       "a=fingerprint:sha-256 AB:CD\r\na=setup:actpass\r\na=sendrecv\r\n")
INVITE = ("INVITE sip:b@x SIP/2.0\r\nVia: SIP/2.0/UDP 1.2.3.4;branch=z9hG4bK1\r\nFrom: <sip:a@x>;tag=1\r\n"
          "To: <sip:b@x>\r\nCall-ID: fuzz\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\n\r\n" + SDP)


def _mutate(text: str, rng: random.Random) -> str:
    s = list(text)
    for _ in range(rng.randint(1, 12)):
        op = rng.random()
        i = rng.randrange(len(s) + 1)
        if op < 0.3 and s:
            del s[min(i, len(s) - 1)]
        elif op < 0.6:
            s.insert(i, rng.choice("\r\n:=;/ 0123456789abcxyz@\x00\xff"))
        elif op < 0.8 and s:
            j = min(i, len(s) - 1)
            s[j] = rng.choice("\r\n:=;0Zz-")
        else:  # duplicate or drop a whole line
            lines = "".join(s).split("\n")
            k = rng.randrange(len(lines))
            if rng.random() < 0.5:
                lines.insert(k, lines[k])
            else:
                lines.pop(k)
            s = list("\n".join(lines))
    return "".join(s)


def _check_verdict(v, strict=True):
    assert v.cause in CAUSES
    if strict:  # the parsers must cope on their own; the malformed-record fallback is for bad adapters
        assert v.sub_reason != "malformed_record", v.evidence
    assert v.confidence in ("high", "medium", "low")
    assert v.evidence, "a verdict must always carry evidence"


# ------------------------------------------------------------------ fuzz: SDP and SIP text

def test_fuzz_sdp_never_crashes():
    rng = random.Random(1)
    for _ in range(N):
        sdp = parse_sdp(_mutate(SDP, rng))
        a = sdp.audio()
        if a:
            a.payload_types(), a.codecs(), a.voice_codec_names(), a.telephone_event_pts()
            _ = a.security
        sdp.audio_addr(), sdp.audio_direction(), sdp.has_ice()


def test_fuzz_sip_to_verdict_never_crashes():
    rng = random.Random(2)
    ok = INVITE.replace("INVITE sip:b@x SIP/2.0", "SIP/2.0 200 OK").replace("To: <sip:b@x>", "To: <sip:b@x>;tag=2")
    for _ in range(N):
        msgs = []
        for text, from_sbc, ts in ((INVITE, False, 0.0), (ok, True, 1.0)):
            t = _mutate(text, rng) if rng.random() < 0.8 else text
            for part in split_messages(t) or [t]:
                msgs.append(parse_message(part, ts=ts, from_sbc=from_sbc, src="198.51.100.1:5060", dst="203.0.113.20:5060"))
        leg, _, _ = build_leg("external", msgs)
        _check_verdict(classify(CallRecord(call_id="fuzz", channel="whatsapp", legs=[leg]), CFG))


# ------------------------------------------------------------------ fuzz: call records (what adapters emit)

def _break(obj, rng: random.Random):
    """Drop keys, null values, and swap in wrong-but-plausible values, recursively."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            r = rng.random()
            if r < 0.08:
                continue                      # key missing
            if r < 0.16:
                out[k] = None                 # unknown
            else:
                out[k] = _break(v, rng)
        return out
    if isinstance(obj, list):
        return [_break(x, rng) for x in obj if rng.random() > 0.1]
    if isinstance(obj, int) and not isinstance(obj, bool) and rng.random() < 0.1:
        return rng.choice([0, -1, 10**9])
    if isinstance(obj, str) and rng.random() < 0.05:
        return _mutate(obj, rng) if obj else obj
    return obj


@pytest.mark.skipif(not LAB_CALLS.exists(), reason="examples/records/lab_calls.json not present")
def test_fuzz_broken_records_never_crash_and_stay_honest():
    base = json.loads(LAB_CALLS.read_text())
    rng = random.Random(3)
    malformed = 0
    for i in range(N):
        d = _break(base[i % len(base)], rng)
        if not isinstance(d, dict):
            continue
        d.setdefault("call_id", f"fuzz{i}")
        d["call_id"] = d["call_id"] or f"fuzz{i}"
        try:
            rec = CallRecord.from_dict(d)
        except (TypeError, ValueError, AttributeError, KeyError):
            continue  # rejecting a malformed record is fine; crashing inside the rules is not
        v = classify(rec, CFG)
        _check_verdict(v, strict=False)
        malformed += v.sub_reason == "malformed_record"
    assert malformed < N * 0.2, f"{malformed} of {N} broken records could not be read at all"


def test_record_with_no_legs_is_insufficient_data():
    v = classify(CallRecord(call_id="empty"), CFG)
    assert v.cause == "insufficient_data"


# ------------------------------------------------------------------ fuzz: captures

def test_truncated_and_garbage_pcaps(tmp_path):
    src = next((p for p in sorted((ROOT / "lab" / "runs").glob("*/sbc.pcap")) if p.stat().st_size > 1000), None)
    if src is None:
        pytest.skip("no lab capture present")
    data = src.read_bytes()
    rng = random.Random(4)
    for i in range(30):
        cut = data[:rng.randrange(24, len(data))]
        if i % 3 == 0:  # flip bytes after the header too
            b = bytearray(cut)
            for _ in range(50):
                j = rng.randrange(24, len(b))
                b[j] = rng.randrange(256)
            cut = bytes(b)
        f = tmp_path / f"t{i}.pcap"
        f.write_bytes(cut)
        list(read_pcap(str(f)))
        rec = record_from_captures(str(f), ["172.30.1.20"], ["172.30.2.20"])
        _check_verdict(classify(rec, CFG))
    junk = tmp_path / "junk.pcap"
    junk.write_bytes(os.urandom(4096))
    with pytest.raises(ValueError):
        list(read_pcap(str(junk)))


# ------------------------------------------------------------------ soak: long calls

KEY = "WnQ0dFhKcGhIcXhGNUt3ZXJ3NlVvc2hxbm1QTXJ6"


def _srtp_stream(n: int, start_seq: int, roc_bug: bool):
    ctx = SrtpContext("AES_CM_128_HMAC_SHA1_80", KEY)
    out, roc = [], 0
    for i in range(n):
        seq = (start_seq + i) & 0xFFFF
        if i and seq == 0:
            roc += 1
        rtp = struct.pack("!BBHII", 0x80, 0, seq, 160 * i & 0xFFFFFFFF, 0x1234) + b"\xff" * 160
        out.append(Packet(1000.0 + i * 0.02, "198.51.100.1", 4000, "203.0.113.20", 10000,
                          ctx.protect(rtp, roc=0 if roc_bug else roc)))
    return ctx, out


def test_soak_long_srtp_call_crosses_two_wraps_without_false_alarm():
    # 140,000 packets = 47 minutes at 50 packets/s, two sequence wraps, correct ROC
    ctx, pk = _srtp_stream(140_000, 60_000, roc_bug=False)
    st = Stream()
    t = time.time()
    _srtp_check(st, pk, [(0.0, ctx)], 1000.0)
    assert st.srtp_auth_failures == 0 and st.srtp_checked > 20_000
    assert time.time() - t < 60


def test_soak_long_srtp_call_with_roc_bug_is_roc_drift():
    ctx, pk = _srtp_stream(70_000, 0, roc_bug=True)   # wraps once at 21.8 minutes
    st = Stream(received=len(pk))
    _srtp_check(st, pk, [(0.0, ctx)], 1000.0)
    assert st.srtp_diagnosis == "roc_behind"
    assert abs(st.srtp_first_failure_ts - 65536 * 0.02) < 1


def test_soak_hour_long_plain_call_through_the_whole_pipeline(tmp_path):
    """One hour of G.711 each way, written as a capture with SIP, read back and classified."""
    from make_media import _udp_frame  # lab helper: Ethernet/IPv4/UDP frame
    sdp_far = "v=0\r\no=- 1 1 IN IP4 198.51.100.1\r\ns=-\r\nc=IN IP4 198.51.100.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
    sdp_sbc = sdp_far.replace("198.51.100.1", "203.0.113.20").replace("4000", "10000")
    hdr = "Via: SIP/2.0/UDP x;branch=z9hG4bKs\r\nFrom: <sip:a@x>;tag=1\r\nCall-ID: soak\r\n"
    sip = [(0.0, "198.51.100.1", "203.0.113.20", f"INVITE sip:b@x SIP/2.0\r\n{hdr}To: <sip:b@x>\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\n\r\n{sdp_far}"),
           (0.5, "203.0.113.20", "198.51.100.1", f"SIP/2.0 200 OK\r\n{hdr}To: <sip:b@x>;tag=2\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\n\r\n{sdp_sbc}"),
           (0.6, "198.51.100.1", "203.0.113.20", f"ACK sip:b@x SIP/2.0\r\n{hdr}To: <sip:b@x>;tag=2\r\nCSeq: 1 ACK\r\n\r\n"),
           (3600.7, "198.51.100.1", "203.0.113.20", f"BYE sip:b@x SIP/2.0\r\n{hdr}To: <sip:b@x>;tag=2\r\nCSeq: 2 BYE\r\n\r\n")]

    def frame(src, sport, dst, dport, payload):
        fr = bytearray(_udp_frame(payload))
        fr[26:30], fr[30:34] = bytes(map(int, src.split("."))), bytes(map(int, dst.split(".")))
        fr[34:38] = struct.pack("!HH", sport, dport)
        return bytes(fr)

    path = tmp_path / "soak.pcap"
    t0 = 1_700_000_000.0
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))

        def put(t, fr):
            f.write(struct.pack("<IIII", int(t0 + t), int(round((t % 1) * 1e6)) % 1_000_000, len(fr), len(fr)) + fr)
        for t, s, d, txt in sip[:3]:
            put(t, frame(s, 5060, d, 5060, txt.encode()))
        body = b"\x55" * 160
        for i in range(180_000):   # 3600 s at 50 packets/s
            t = 0.6 + i * 0.02
            put(t, frame("198.51.100.1", 4000, "203.0.113.20", 10000, struct.pack("!BBHII", 0x80, 0, i & 0xFFFF, 160 * i & 0xFFFFFFFF, 1) + body))
            put(t + 0.001, frame("203.0.113.20", 10000, "198.51.100.1", 4000, struct.pack("!BBHII", 0x80, 0, i & 0xFFFF, 160 * i & 0xFFFFFFFF, 2) + body))
        t, s, d, txt = sip[3]
        put(t, frame(s, 5060, d, 5060, txt.encode()))
    start = time.time()
    rec = record_from_captures(str(path), ["203.0.113.20"], [])
    v = classify(rec, CFG)
    assert v.cause == "healthy", v.evidence
    ext = rec.leg("external")
    assert ext.streams["in"].received == 180_000 and ext.streams["in"].loss_pct == 0
    assert abs(rec.duration_s - 3600.2) < 1
    assert time.time() - start < 120


def test_icmp_at_hangup_does_not_erase_received_media(tmp_path):
    """Regression (found on the Mac run): the far end closes its RTP port at hang-up and answers the
    SBC's last packets with ICMP port unreachable. Packets it received before that still count."""
    from make_media import _udp_frame
    far_ip, sbc_ip = "198.51.100.1", "203.0.113.20"
    sdp_far = f"v=0\r\no=- 1 1 IN IP4 {far_ip}\r\ns=-\r\nc=IN IP4 {far_ip}\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
    sdp_sbc = sdp_far.replace(far_ip, sbc_ip).replace("4000", "10000")
    hdr = "Via: SIP/2.0/UDP x;branch=z9hG4bKi\r\nFrom: <sip:a@x>;tag=1\r\nCall-ID: icmp\r\n"

    def udp(src, sport, dst, dport, payload):
        fr = bytearray(_udp_frame(payload))
        fr[26:30], fr[30:34] = bytes(map(int, src.split("."))), bytes(map(int, dst.split(".")))
        fr[34:38] = struct.pack("!HH", sport, dport)
        return bytes(fr)

    def icmp_unreach(orig):  # ICMP type 3 code 3 from the far end quoting the SBC's packet
        ip_orig = orig[14:14 + 28]
        body = struct.pack("!BBHI", 3, 3, 0, 0) + ip_orig
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 0, 0, 64, 1, 0,
                         bytes(map(int, far_ip.split("."))), bytes(map(int, sbc_ip.split("."))))
        return orig[:14] + ip + body

    def write(path, items):
        with open(path, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for t, fr in sorted(items, key=lambda x: x[0]):
                f.write(struct.pack("<IIII", 1_700_000_000 + int(t), int(round((t % 1) * 1e6)) % 1_000_000, len(fr), len(fr)) + fr)

    sip = [(0.0, udp(far_ip, 5060, sbc_ip, 5060, f"INVITE sip:b@x SIP/2.0\r\n{hdr}To: <sip:b@x>\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\n\r\n{sdp_far}".encode())),
           (0.5, udp(sbc_ip, 5060, far_ip, 5060, f"SIP/2.0 200 OK\r\n{hdr}To: <sip:b@x>;tag=2\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\n\r\n{sdp_sbc}".encode())),
           (0.6, udp(far_ip, 5060, sbc_ip, 5060, f"ACK sip:b@x SIP/2.0\r\n{hdr}To: <sip:b@x>;tag=2\r\nCSeq: 1 ACK\r\n\r\n".encode())),
           (10.6, udp(far_ip, 5060, sbc_ip, 5060, f"BYE sip:b@x SIP/2.0\r\n{hdr}To: <sip:b@x>;tag=2\r\nCSeq: 2 BYE\r\n\r\n".encode()))]
    sbc_side, far_side = list(sip), list(sip)
    for i in range(500):
        t = 0.6 + i * 0.02
        rtp_in = udp(far_ip, 4000, sbc_ip, 10000, struct.pack("!BBHII", 0x80, 0, i, 160 * i, 1) + b"\x55" * 160)
        rtp_out = udp(sbc_ip, 10000, far_ip, 4000, struct.pack("!BBHII", 0x80, 0, i, 160 * i, 2) + b"\x55" * 160)
        sbc_side += [(t, rtp_in), (t + 0.001, rtp_out)]
        far_side += [(t, rtp_in), (t + 0.002, rtp_out)]
    last = udp(sbc_ip, 10000, far_ip, 4000, struct.pack("!BBHII", 0x80, 0, 500, 80000, 2) + b"\x55" * 160)
    sbc_side.append((10.65, last))
    far_side.append((10.651, icmp_unreach(last)))   # the port is closed by now
    write(tmp_path / "sbc.pcap", sbc_side)
    write(tmp_path / "far.pcap", far_side)
    rec = record_from_captures(str(tmp_path / "sbc.pcap"), [sbc_ip], [], far_pcap=str(tmp_path / "far.pcap"))
    assert rec.leg("external").streams["out"].received == 500
    assert classify(rec, CFG).cause == "healthy"
