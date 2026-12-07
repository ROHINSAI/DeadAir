"""Adapter: packet captures taken at the SBC (and optionally at the far end) -> CallRecord.

This is Approach 2 of the call-data doc: capture on both sides of the SBC, rebuild each
stream, test the SDES keys. SIP is read from the capture when it is unencrypted; for SIP
over TLS (WhatsApp) pass the SBC's decrypted SIP log as `sip_messages` instead.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from typing import Callable, Iterable

from ..record import CallRecord, Leg, Stream, Window
from ..sdp import SDP, parse_sdp
from ..sip import SipMessage, build_leg, parse_message
from ..srtp import HAVE_CRYPTO, SrtpContext
from .pcap import (Packet, dtls_certificates, fingerprint_of, g711_silent, loss_from_seqs, read_pcap,
                   rtp_pt, stun_counts)

SRTP_CHECK_ALL = 20000      # check every packet up to this many, then every SRTP_SAMPLE_EVERY-th
SRTP_SAMPLE_EVERY = 25


def _addr(sdp: SDP | None):
    return sdp.audio_addr() if sdp else None


def _chosen_crypto(sender_sdp: SDP | None, answer_sdp: SDP | None):
    a = sender_sdp.audio() if sender_sdp else None
    if not a or a.security != "sdes" or not a.crypto:
        return None
    ans = answer_sdp.audio() if answer_sdp else None
    tag = ans.crypto[0].tag if ans and ans.crypto else a.crypto[0].tag
    return next((c for c in a.crypto if c.tag == tag), a.crypto[0])


def _ctx(crypto):
    if not crypto or not HAVE_CRYPTO:
        return None
    try:
        return SrtpContext(crypto.suite, crypto.inline_key or "")
    except Exception:
        return None


def _sip_from_packets(pkts: Iterable[Packet], sbc_ips: set[str]) -> list[SipMessage]:
    out = []
    for p in pkts:
        if p.kind == "sip":
            try:
                out.append(parse_message(p.payload.decode("utf-8", "replace"), p.ts, p.src in sbc_ips,
                                         f"{p.src}:{p.sport}", f"{p.dst}:{p.dport}"))
            except Exception:
                pass
    return out


def _windows(bounds: list[float], items: list[tuple[float, str | None]], answer_ts: float):
    """Split (abs_ts, dest) items into windows between bounds (relative seconds)."""
    out = []
    for i in range(len(bounds) - 1):
        lo, hi = bounds[i], bounds[i + 1]
        sel = [d for t, d in items if lo <= t - answer_ts < hi]
        out.append((lo, hi, len(sel), Counter(sel).most_common(1)[0][0] if sel else None))
    return out


def record_from_captures(sbc_pcap: str, sbc_external_ips: list[str], sbc_internal_ips: list[str],
                         far_pcap: str | None = None, sip_messages: list[SipMessage] | None = None,
                         channel: str = "sip", reachable: dict[str, list[str]] | None = None,
                         capabilities_for: Callable[[str, SipMessage | None], dict | None] | None = None,
                         call_id: str | None = None, sip_from_pcap: bool = True) -> CallRecord:
    sbc_ips = set(sbc_external_ips) | set(sbc_internal_ips)
    sbc_pkts = list(read_pcap(sbc_pcap))
    far_pkts = list(read_pcap(far_pcap)) if far_pcap else []
    # SIP from another source (an SBC log, when SIP is TLS) replaces the capture's SIP, so the
    # same message is never counted twice.
    msgs = list(sip_messages or []) + (_sip_from_packets(sbc_pkts, sbc_ips) if sip_from_pcap else [])
    far_msgs = _sip_from_packets(far_pkts, sbc_ips)

    # A leg is (Call-ID, side of the SBC). A B2BUA SBC gives each leg its own Call-ID; a proxy SBC
    # (Kamailio + rtpengine and the like) keeps one Call-ID on both sides, so the side splits them.
    ext_ips = set(sbc_external_ips)

    def side(m: SipMessage) -> str:
        ips = {x.rsplit(":", 1)[0].strip("[]") for x in (m.src or "", m.dst or "") if x}
        return "external" if ips & ext_ips else "internal"

    by_call: dict[tuple[str, str], list[SipMessage]] = defaultdict(list)
    for m in msgs:
        if m.call_id:
            by_call[(m.call_id, side(m))].append(m)
    legs: list[Leg] = []
    times: dict[int, tuple[float | None, float | None]] = {}
    for (cid, role), cm in by_call.items():
        ips = {x.rsplit(":", 1)[0].strip("[]") for m in cm for x in (m.src or "", m.dst or "") if x}
        leg, answer_ts, end_ts = build_leg(role, cm)
        if not leg.call_id:
            continue
        leg.sbc_ip = next(iter(ips & sbc_ips), None)
        if reachable:
            leg.reachable_networks = reachable.get(role)
        inv = next((m for m in sorted(cm, key=lambda m: m.ts or 0) if m.method == "INVITE" and not m.to_tag), None)
        if capabilities_for:
            leg.answerer_capabilities = capabilities_for(role, inv)
        legs.append(leg)
        times[id(leg)] = (answer_ts, end_ts)

    # Join legs through the SBC's leg link (X-Orig-Call-ID); keep the requested call only.
    ext = [l for l in legs if l.role == "external"]
    root = next((l for l in ext if l.call_id == call_id), ext[0] if ext else (legs[0] if legs else None))
    if root is None:
        return CallRecord(call_id=call_id or sbc_pcap, channel=channel, source="capture")
    chosen = [root] + [l for l in legs if l.role == "internal"
                       and (l.link_id == root.call_id or l.call_id == root.call_id or len(legs) == 2)]
    for l in chosen[1:]:
        l.link_id = l.link_id or root.call_id
        root.link_id = l.call_id

    for leg in chosen:
        answer_ts, end_ts = times[id(leg)]
        if leg.final_status != 200 or answer_ts is None:
            continue
        _measure_leg(leg, answer_ts, end_ts, sbc_pkts, far_pkts if leg.role == "external" else [],
                     far_msgs if leg.role == "external" else [], sbc_ips)

    r_answer, r_end = times[id(root)]
    duration = (r_end - r_answer) if (r_answer is not None and r_end is not None) else None
    return CallRecord(call_id=root.call_id or "unknown", channel=channel, duration_s=duration,
                      legs=chosen, source="capture")


def _measure_leg(leg: Leg, answer_ts: float, end_ts: float | None, sbc_pkts: list[Packet],
                 far_pkts: list[Packet], far_msgs: list[SipMessage], sbc_ips: set[str]):
    offer, answer = parse_sdp(leg.offer_sdp or ""), parse_sdp(leg.answer_sdp or "")
    sbc_sdp, far_sdp = (offer, answer) if leg.offerer == "sbc" else (answer, offer)
    sbc_addrs = {_addr(sbc_sdp)} - {None}
    far_addrs = {_addr(far_sdp)} - {None}
    for r in leg.reinvites:
        if r.status == 200 and r.offer_sdp and r.answer_sdp:
            o, a = parse_sdp(r.offer_sdp), parse_sdp(r.answer_sdp)
            s, f = (o, a) if r.sent_by == "sbc" else (a, o)
            sbc_addrs |= {_addr(s)} - {None}
            far_addrs |= {_addr(f)} - {None}
    if not sbc_addrs:
        leg.notes.append("no SBC media address in SDP")
        return
    end = end_ts if end_ts is not None else max((p.ts for p in sbc_pkts), default=answer_ts)
    in_window = lambda p: answer_ts - 2 <= p.ts <= end + 2  # noqa: E731

    def to_sbc(p): return (p.dst, p.dport) in sbc_addrs
    def from_sbc(p): return (p.src, p.sport) in sbc_addrs

    rtcp_addrs = sbc_addrs | {(ip, port + 1) for ip, port in sbc_addrs}
    far_rtcp_addrs = far_addrs | {(ip, port + 1) for ip, port in far_addrs}
    s_in = [p for p in sbc_pkts if in_window(p) and to_sbc(p) and p.kind != "icmp"]
    rtcp_in = [p for p in sbc_pkts if in_window(p) and p.kind == "rtcp" and (p.dst, p.dport) in rtcp_addrs]
    s_out = [p for p in sbc_pkts if in_window(p) and from_sbc(p) and p.kind != "icmp"]
    icmp_out = [p for p in sbc_pkts if p.kind == "icmp" and in_window(p) and (p.icmp_unreach[0], p.icmp_unreach[1]) in sbc_addrs]
    f_in = [p for p in far_pkts if in_window(p) and to_sbc(p) and p.kind != "icmp"]
    f_out_all = [p for p in far_pkts if in_window(p) and from_sbc(p) and p.kind != "icmp"]
    # Far-end address -> time of its first ICMP port unreachable. Only packets from that moment on
    # went to a closed port: a phone that closes its port at hang-up answers the SBC's last few
    # packets with ICMP, and that must not erase the packets it really received before.
    dead: dict = {}
    for p in far_pkts:
        if p.kind == "icmp" and p.icmp_unreach:
            a = (p.icmp_unreach[2], p.icmp_unreach[3])
            dead[a] = min(dead.get(a, p.ts), p.ts)
    closed = lambda p: (p.dst, p.dport) in dead and p.ts >= dead[(p.dst, p.dport)] - 0.001  # noqa: E731
    f_out = [p for p in f_out_all if not closed(p)]

    rtp = lambda ps: [p for p in ps if p.kind == "rtp"]  # noqa: E731
    sec = (sbc_sdp.audio().security if sbc_sdp.audio() else "none")

    # ---- stream: far end -> SBC
    st_in = leg.streams["in"]
    rin = rtp(s_in)
    st_in.received = len(rin)
    st_in.rtcp_received = len(rtcp_in)
    if far_pkts:
        st_in.sent = len(rtp(f_in))
    ctx_far = _ctx(_chosen_crypto(far_sdp, answer if leg.offerer == "far" else offer))
    _fill_rx(st_in, rin, answer_ts, sbc_sdp, tag_len=ctx_far.tag_len if ctx_far else 0,
             event_pts=_event_pts(far_sdp, sbc_sdp))
    st_in.dest = sorted({f"{p.dst}:{p.dport}" for p in rin})
    if ctx_far and rin:
        keys = [(answer_ts - 60, ctx_far)] + _rekeys(leg, answer_ts, "far")
        _srtp_check(st_in, rin, keys, answer_ts)

    # ---- stream: SBC -> far end
    st_out = leg.streams["out"]
    sout = rtp(s_out)
    st_out.sent = len(sout)
    st_out.dest = [d for d, _ in Counter(f"{p.dst}:{p.dport}" for p in sout).most_common()]
    st_out.icmp_unreachable = len(icmp_out) + sum(1 for p in far_pkts if p.kind == "icmp")
    ctx_sbc = _ctx(_chosen_crypto(sbc_sdp, answer if leg.offerer == "sbc" else offer))
    if far_pkts:
        fo = rtp(f_out)
        st_out.received = len(fo)
        st_out.rtcp_received = sum(1 for p in far_pkts if in_window(p) and p.kind == "rtcp"
                                   and (p.src, p.sport) in rtcp_addrs and (p.dst, p.dport) in far_rtcp_addrs
                                   and not closed(p))
        _fill_rx(st_out, fo, answer_ts, far_sdp, tag_len=ctx_sbc.tag_len if ctx_sbc else 0,
                 event_pts=_event_pts(sbc_sdp, far_sdp))
        if ctx_sbc and fo:
            keys = [(answer_ts - 60, ctx_sbc)] + _rekeys(leg, answer_ts, "sbc")
            _srtp_check(st_out, fo, keys, answer_ts)
    else:
        st_out.payload_types = dict(Counter(rtp_pt(p.payload) for p in sout))
        if sout:
            st_out.first_ts, st_out.last_ts = sout[0].ts - answer_ts, sout[-1].ts - answer_ts

    # ---- early media: between the 18x with SDP and the 200 OK
    if leg.early_ts is not None and leg.early_ts < 0:
        e_sdp = parse_sdp(leg.early_sdp or "")
        e_addrs = sbc_addrs | ({_addr(e_sdp)} - {None} if leg.offerer == "far" else set())
        early = lambda p: answer_ts + leg.early_ts <= p.ts < answer_ts  # noqa: E731
        st_out.early_sent = sum(1 for p in sbc_pkts if early(p) and p.kind == "rtp" and (p.src, p.sport) in e_addrs)
        if far_pkts:
            st_out.early_received = sum(1 for p in far_pkts if early(p) and p.kind == "rtp" and (p.src, p.sport) in e_addrs)
        st_in.early_received = sum(1 for p in sbc_pkts if early(p) and p.kind == "rtp" and (p.dst, p.dport) in e_addrs)
        if far_pkts:
            st_in.early_sent = sum(1 for p in far_pkts if early(p) and p.kind == "rtp" and (p.dst, p.dport) in e_addrs)

    # ---- windows between re-INVITEs
    bounds = [0.0] + [r.ts for r in leg.reinvites] + [max(end - answer_ts, 0.0) + 2]
    if len(bounds) > 2:
        for st, sent_pk, recv_pk, icmps in (
                (st_in, rtp(f_in) if far_pkts else None, rin, []),
                (st_out, sout, rtp(f_out) if far_pkts else None, icmp_out)):
            sent_w = _windows(bounds, [(p.ts, f"{p.dst}:{p.dport}") for p in sent_pk], answer_ts) if sent_pk is not None else None
            recv_w = _windows(bounds, [(p.ts, None) for p in recv_pk], answer_ts) if recv_pk is not None else None
            icmp_w = _windows(bounds, [(p.ts, None) for p in icmps], answer_ts)
            far_icmp = [p for p in far_pkts if p.kind == "icmp"] if st is st_out else []
            far_icmp_w = _windows(bounds, [(p.ts, None) for p in far_icmp], answer_ts)
            for i in range(len(bounds) - 1):
                st.windows.append(Window(
                    start=bounds[i], end=bounds[i + 1],
                    sent=sent_w[i][2] if sent_w else None,
                    received=recv_w[i][2] if recv_w else None,
                    dest=sent_w[i][3] if sent_w else None,
                    icmp_unreachable=icmp_w[i][2] + far_icmp_w[i][2]))

    # ---- SDES: did the receiver get the key the sender advertised? (needs the far end's own copy)
    if sec == "sdes" and far_msgs:
        far_copy = next((m for m in far_msgs if m.call_id == leg.call_id and m.sdp_text()
                         and m.from_sbc is False and (m.method == "INVITE" or m.status == 200)), None)
        if far_copy:
            sent_c = _chosen_crypto(parse_sdp(far_copy.sdp_text()), answer)
            got_c = _chosen_crypto(far_sdp, answer)
            if sent_c and got_c:
                leg.sdes_keys_match = sent_c.inline_key == got_c.inline_key

    # ---- ICE and DTLS
    if sbc_sdp.has_ice() and far_sdp.has_ice():
        stun_all = [p for p in sbc_pkts if in_window(p) and p.kind == "stun" and (p.src in sbc_ips or p.dst in sbc_ips)]
        req_by_sbc = stun_counts([p for p in stun_all if p.src in sbc_ips])
        to_sbc_c = stun_counts([p for p in stun_all if p.dst in sbc_ips])
        leg.ice = {"used": True, "checks_sent": req_by_sbc["request"], "checks_answered": to_sbc_c["success"],
                   "checks_received": to_sbc_c["request"], "answers_sent": req_by_sbc["success"]}
    if sec == "dtls":
        d_in = [p for p in s_in if p.kind == "dtls"]
        d_out = [p for p in s_out if p.kind == "dtls"]
        hs = "not_started" if not (d_in or d_out) else (
            "complete" if (d_in and d_out and (rin or (far_pkts and rtp(f_out)))) else "failed")
        fp_match = None
        far_fp = (far_sdp.audio().fingerprint if far_sdp.audio() else None) or far_sdp.fingerprint
        certs = dtls_certificates(d_in)
        if far_fp and certs:
            algo, _, want = far_fp.partition(" ")
            fp_match = any(fingerprint_of(c, algo) == want.strip().upper() for c in certs)
        leg.dtls = {"used": True, "packets_in": len(d_in), "packets_out": len(d_out),
                    "handshake": hs, "fingerprint_match": fp_match}


def _event_pts(sender: SDP | None, receiver: SDP | None) -> set[int]:
    out = set()
    for sdp in (sender, receiver):
        a = sdp.audio() if sdp else None
        if a:
            out |= a.telephone_event_pts()
    return out


def _rekeys(leg: Leg, answer_ts: float, side: str) -> list:
    """(abs time, SrtpContext) for each accepted re-INVITE that gave `side` ("far"/"sbc") a new SDES key."""
    out = []
    for r in leg.reinvites:
        if r.status != 200 or not (r.offer_sdp and r.answer_sdp):
            continue
        o, a = parse_sdp(r.offer_sdp), parse_sdp(r.answer_sdp)
        mine = o if r.sent_by == side else a
        ctx = _ctx(_chosen_crypto(mine, a))
        if ctx:
            out.append((answer_ts + r.ts, ctx))
    return out


def _srtp_check(st: Stream, pkts: list[Packet], keys: list, answer_ts: float):
    """Verify SRTP tags with the key in force at each packet and the rollover counter (ROC) the
    sequence numbers imply. For failures, find what the sender did instead: a ROC one off
    (it did not advance it at the 65535 -> 0 wrap, or advanced it twice), or the key from before
    the last re-INVITE (the new key was never applied)."""
    keys = sorted(keys, key=lambda k: k[0])
    state: dict[int, list[int]] = {}   # ssrc -> [last seq, roc]
    checked = fails = 0
    why = Counter()
    for i, p in enumerate(pkts):
        pl = p.payload
        ssrc, seq = int.from_bytes(pl[8:12], "big"), int.from_bytes(pl[2:4], "big")
        last = state.setdefault(ssrc, [seq, 0])
        if seq < last[0] and last[0] - seq > 32768:
            last[1] += 1                     # forward wrap
        if seq > last[0] or last[0] - seq > 32768:
            last[0] = seq
        roc = last[1]
        if i >= SRTP_CHECK_ALL and i % SRTP_SAMPLE_EVERY:
            continue
        idx = max(j for j, k in enumerate(keys) if k[0] <= p.ts) if keys[0][0] <= p.ts else 0
        ctx = keys[idx][1]
        checked += 1
        if ctx.verify(pl, roc):
            continue
        fails += 1
        if st.srtp_first_failure_ts is None:
            st.srtp_first_failure_ts = round(p.ts - answer_ts, 3)
        if roc > 0 and ctx.verify(pl, roc - 1):
            why["roc_behind"] += 1
        elif ctx.verify(pl, roc + 1):
            why["roc_ahead"] += 1
        elif idx > 0 and keys[idx - 1][1].verify(pl, roc):
            why["previous_key"] += 1
        else:
            why["unknown_key"] += 1
    st.srtp_checked, st.srtp_auth_failures = checked, fails
    if fails:
        st.srtp_diagnosis = why.most_common(1)[0][0]


def _clock(sdp: SDP | None, pt: int) -> int:
    a = sdp.audio() if sdp else None
    c = a.codec(pt) if a else None
    return c[1] if c and c[1] else 8000


def _is_event(p: bytes, tag_len: int, event_pts: set[int]) -> bool:
    """An RFC 4733 event packet: a telephone-event PT from the SDP, or any dynamic PT whose body is
    exactly one 4-byte event (plus the SRTP tag)."""
    pt = rtp_pt(p)
    if pt in event_pts:
        return True
    hlen = 12 + 4 * (p[0] & 0x0F)
    return pt >= 96 and len(p) - hlen - tag_len == 4


def _fill_rx(st: Stream, pk: list[Packet], answer_ts: float, receiver_sdp: SDP | None = None,
             tag_len: int = 0, event_pts: set[int] | None = None):
    if not pk:
        return
    st.dtmf_events = dict(Counter(rtp_pt(p.payload) for p in pk if _is_event(p.payload, tag_len, event_pts or set())))
    # RFC 3550 6.4.1 interarrival jitter, per SSRC; report the worst
    jit: dict[int, list] = {}
    for p in pk:
        ssrc = int.from_bytes(p.payload[8:12], "big")
        rate = _clock(receiver_sdp, rtp_pt(p.payload))
        rtp_ts = int.from_bytes(p.payload[4:8], "big")
        arrival = p.ts * rate
        if ssrc in jit:
            prev_arr, prev_ts, j, _ = jit[ssrc]
            dts = ((rtp_ts - prev_ts + 2**31) % 2**32) - 2**31
            dd = abs((arrival - prev_arr) - dts)
            j += (dd - j) / 16
            jit[ssrc] = [arrival, rtp_ts, j, rate]
        else:
            jit[ssrc] = [arrival, rtp_ts, 0.0, rate]
    st.jitter_ms = round(max((v[2] / v[3] * 1000 for v in jit.values()), default=0.0), 2)
    seen = []
    for p in pk:
        src = f"{p.src}:{p.sport}"
        if src not in seen:
            if seen:
                st.source_changes.append({"ts": round(p.ts - answer_ts, 3), "src": src})
            seen.append(src)
    st.payload_types = dict(Counter(rtp_pt(p.payload) for p in pk))
    st.first_ts, st.last_ts = pk[0].ts - answer_ts, pk[-1].ts - answer_ts
    seqs: dict[int, list[int]] = defaultdict(list)
    silent = 0
    for p in pk:
        seqs[int.from_bytes(p.payload[8:12], "big")].append(int.from_bytes(p.payload[2:4], "big"))
        if g711_silent(p.payload):
            silent += 1
    expected, received = loss_from_seqs(seqs)
    st.lost = max(0, expected - received)
    st.loss_pct = 100.0 * st.lost / expected if expected else 0.0
    st.silent_fraction = silent / len(pk)
