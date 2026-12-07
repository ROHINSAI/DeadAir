"""Rules: CallRecord -> verdict. Reads nothing but the record and the config.

Order (the call-data doc, Approach 1, steps 2-4; the first failure found is the cause):
  setup      488 / 606 / audio port 0 on any leg      -> unsupported_codec | encryption_profile_mismatch
             other final failure, or no ACK           -> outside_net01
  per leg, external leg first, then each stream (in = far->SBC, out = SBC->far):
    1  ICE checks unanswered                          -> blocked_rtp / ice_unanswered
    2  DTLS handshake missing/failed, fingerprint bad -> srtp_key_mismatch / dtls_*
    3  SDP direction forbids the stream               -> media_direction
    4  no packets arrived                             -> blocked_rtp / nobody_sent | private_address | firewall
    4b only RTCP arrived (RTP port blocked)           -> blocked_rtp / rtcp_only
    5  packets fail SRTP authentication               -> srtp_key_mismatch / sdes_auth_failure | roc_drift | rekey_not_applied
    6  payload type the receiver did not agree to     -> payload_type_mismatch
    6b far end's source moved, SBC stopped forwarding -> blocked_rtp / nat_rebinding
    6c one direction started well after the other     -> blocked_rtp / late_start
    7  media stopped early                            -> media_direction (hold) | reinvite_media_loss | blocked_rtp / media_stopped
    8  loss above the platform baseline, or jitter    -> packet_loss | packet_loss / jitter
    9  early media sent but never delivered           -> early_media / blocked_before_answer
    10 DTMF events with a PT the receiver did not map -> dtmf / event_pt_mismatch
  per leg, after the streams: telephone-event offered but dropped from the answer -> dtmf / not_negotiated
  nothing failed but a check could not run            -> insufficient_data / partial_checks (never a guessed "healthy")
  nothing failed                                      -> healthy (if there is still no audio, look at the device)
Each stream gets its own label; the call's cause is the first stream label in that order.
"""
from __future__ import annotations

import ipaddress
from dataclasses import asdict, dataclass, field

from .record import CallRecord, Leg, Stream
from .sdp import SDP, can_recv, can_send, parse_sdp
from .sip import WARNING_CODES, warning_code

CAUSES = {
    "healthy": "Media was negotiated and flowed both ways on every leg.",
    "unsupported_codec": "The offer and the answerer share no audio codec.",
    "encryption_profile_mismatch": "A codec matches, but the sides want different media security (plain RTP, SDES-SRTP, DTLS-SRTP or crypto-suite).",
    "blocked_rtp": "The call connected but RTP did not reach the receiver.",
    "srtp_key_mismatch": "Packets arrive but cannot be authenticated, or the DTLS step that makes the keys did not work.",
    "payload_type_mismatch": "Packets arrive with a payload type the receiver did not agree to, so it ignores them.",
    "media_direction": "The SDP direction (hold: a=inactive / sendonly / recvonly) forbids media and was never taken back.",
    "reinvite_media_loss": "Media was fine until a re-INVITE, then stopped reaching the far end.",
    "packet_loss": "Media flows, but loss is above the platform's normal level.",
    "early_media": "Audio sent before answer (ringback, announcements, IVR prompts) never reached the caller; the call itself is fine.",
    "dtmf": "Audio works, but keypad digits (RFC 4733 telephone-events) cannot get through, so IVR menus and PIN entry fail.",
    "outside_net01": "The call failed for a reason that is not a media problem.",
    "insufficient_data": "The record does not hold enough to decide.",
}

FIXES = {
    ("unsupported_codec", None): "Add the offered codec on the answering side, or transcode on the SBC. For WhatsApp: accept Opus, or enable G.711 on the business number.",
    ("encryption_profile_mismatch", None): "Make the SBC terminate WhatsApp's SRTP (DTLS or SDES) on the external leg and use what the agent side accepts on the internal leg, or change the number's srtp_key_exchange_protocol.",
    ("blocked_rtp", "firewall"): "Open the SBC's RTP port range for the far end's media addresses in the blocked direction (for WhatsApp: Meta's media IP ranges, matched on the packet source address).",
    ("blocked_rtp", "private_address"): "Make the SBC/device advertise its public media address in SDP, or turn on media latching (symmetric RTP) on the SBC.",
    ("blocked_rtp", "nobody_sent"): "Make the SBC send media right after answer instead of waiting to latch. Meta expects the business side to send the first SRTP packet.",
    ("blocked_rtp", "ice_unanswered"): "The SBC's ICE checks got no reply: allow UDP to/from the far end's candidates and check the SBC runs full ICE (Meta's side is ICE-lite).",
    ("blocked_rtp", "media_stopped"): "Media stopped with no signaling change: look for NAT/firewall idle timeouts and keep sending RTP or RTCP during silence.",
    ("blocked_rtp", "late_start"): "Media in this direction started late: look for a firewall pinhole or NAT binding that only opens once the other side sends, or an SBC that waits to latch.",
    ("blocked_rtp", "nat_rebinding"): "The far end's NAT changed its source port mid-call and the SBC kept dropping the new source. Let the SBC re-learn the source (Asterisk: strictrtp=seqno or no), or keep the NAT binding alive.",
    ("packet_loss", "jitter"): "Packets arrive too unevenly for the jitter buffer: look for congestion or Wi-Fi on this path, or raise the receiver's jitter buffer.",
    ("blocked_rtp", "no_media"): "No packets arrived and the sender's count is unknown: add sender counts (RTCP SR or the far-end capture) to tell 'never sent' from 'dropped'.",
    ("srtp_key_mismatch", "sdes_auth_failure"): "Compare the a=crypto line the sender advertised with what the receiver got. If they differ, a device between them rewrote it. If not, the sender encrypts with a key it did not advertise.",
    ("srtp_key_mismatch", "dtls_handshake"): "Check a=setup roles (one side active, the other passive) and that DTLS packets can pass on the media port.",
    ("srtp_key_mismatch", "dtls_fingerprint"): "The certificate does not match the SDP a=fingerprint. Find which device changes the SDP, or which certificate the endpoint really presents.",
    ("payload_type_mismatch", None): "The sender must use the receiver's payload type numbers from the SDP answer; fix the sender's (or SBC's) payload mapping.",
    ("media_direction", None): "Find which device put the call on hold (a=inactive/sendonly/recvonly) and why it never sent the re-INVITE that resumes it.",
    ("reinvite_media_loss", None): "Check the re-INVITE: the new address/port/keys it set must be where the far end really listens.",
    ("blocked_rtp", "rtcp_only"): "RTCP gets through but RTP does not: the firewall rule covers only part of the RTP range (often only odd or only the RTCP ports), or one side multiplexes RTCP (rtcp-mux) and the other does not. Open the full even+odd range.",
    ("srtp_key_mismatch", "roc_drift"): "SRTP broke when the 16-bit sequence number wrapped: the sender did not advance (or over-advanced) its rollover counter. Usually a media relay that rewrites sequence numbers or restarts SRTP without resetting state. Update or reconfigure that device.",
    ("srtp_key_mismatch", "rekey_not_applied"): "A re-INVITE gave a new a=crypto key, but the sender kept encrypting with the old one. Make the device apply new keys from re-INVITEs (or stop it re-keying)",
    ("early_media", "blocked_before_answer"): "Early media (183 Session Progress with SDP) is sent but does not arrive. A firewall or SIP ALG that opens pinholes only on 200 OK is the usual cause; open media on 183, or turn off the ALG.",
    ("dtmf", "not_negotiated"): "telephone-event was offered but the answer dropped it, so digits cannot be sent as RFC 4733 events (WhatsApp sends DTMF only that way). Enable RFC 4733 / RFC 2833 DTMF on the answering device's profile.",
    ("dtmf", "event_pt_mismatch"): "DTMF events are sent with a payload type the receiver did not map to telephone-event, so it ignores the digits. Make the sender use the receiver's telephone-event PT from the SDP answer.",
    ("packet_loss", None): "Look at the network path for this leg/direction (congestion, Wi-Fi, ISP). Audio breaks up but partly plays.",
}

LAYER = {"blocked_rtp": 1, "srtp_key_mismatch": 2, "payload_type_mismatch": 3, "media_direction": 4,
         "reinvite_media_loss": 4, "packet_loss": 5, "early_media": 6, "dtmf": 6}


@dataclass
class StreamLabel:
    leg: str
    direction: str            # "in" (far -> SBC), "out" (SBC -> far), or "both"
    cause: str
    sub_reason: str | None
    confidence: str
    evidence: list[str]


@dataclass
class Verdict:
    call_id: str
    channel: str
    cause: str
    sub_reason: str | None
    confidence: str
    leg: str | None
    direction: str | None
    summary: str
    evidence: list[str]
    fix: str | None
    streams: list[StreamLabel] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    tags: dict = field(default_factory=dict)
    duration_s: float | None = None

    def to_dict(self):
        return asdict(self)


# ------------------------------------------------------------------ helpers

def _sdps(leg: Leg) -> tuple[SDP, SDP]:
    """(sbc_sdp, far_sdp) for the initial offer/answer."""
    o, a = parse_sdp(leg.offer_sdp or ""), parse_sdp(leg.answer_sdp or "")
    return (o, a) if leg.offerer == "sbc" else (a, o)


def _desc(sdp: SDP) -> str:
    a = sdp.audio()
    if not a:
        return "(no audio)"
    codecs = ", ".join(n for n, _ in a.codecs().values())
    sec = {"none": "plain RTP", "sdes": "SDES-SRTP", "dtls": "DTLS-SRTP"}[a.security]
    return f"{a.proto} [{codecs}] {sec}"


def _in_networks(ip: str, nets: list[str]) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    for n in nets:
        if n == "public" and addr.is_global:
            return True
        if n == "private" and (addr.is_private and not addr.is_global):
            return True
        if isinstance(n, str) and "/" in n:
            try:
                if addr in ipaddress.ip_network(n, strict=False):
                    return True
            except ValueError:
                continue
    return False


def _who(leg: Leg, direction: str) -> str:
    far = "WhatsApp/carrier side" if leg.role == "external" else "agent"
    return f"{far} -> SBC" if direction == "in" else f"SBC -> {far}"


# ------------------------------------------------------------------ setup (step 2-3)

def _negotiation(leg: Leg) -> StreamLabel:
    offer = parse_sdp(leg.offer_sdp or "")
    oa = offer.audio()
    ev = [f"{leg.role} leg: final response {leg.final_status} {leg.final_reason or ''}".strip()]
    if leg.challenged:
        ev.append("first INVITE was challenged (401/407), as Meta recommends; judged the INVITE that followed")
    for w in leg.warnings:
        c = warning_code(w)
        ev.append(f"Warning: {w}" + (f" = {WARNING_CODES[c]}" if c in WARNING_CODES else ""))
    if oa:
        ev.append(f"offer: {_desc(offer)}")
    caps = leg.answerer_capabilities
    src = "answerer's capabilities (settings audit)"
    if not caps and leg.rejection_sdp:
        r = parse_sdp(leg.rejection_sdp).audio()
        if r:
            caps = {"codecs": sorted(r.voice_codec_names()), "srtp_modes": [r.security],
                    "crypto_suites": [c.suite for c in r.crypto]}
            src = "SDP in the rejection"
    if oa and caps:
        common = oa.voice_codec_names() & {str(c).upper() for c in caps.get("codecs") or []}
        sec_ok = not caps.get("srtp_modes") or oa.security in caps["srtp_modes"]
        suite_ok = True
        if oa.security == "sdes" and caps.get("crypto_suites"):
            suite_ok = bool({c.suite for c in oa.crypto} & set(caps.get("crypto_suites") or []))
        if not common:
            ev.append(f"no common audio codec: offer {sorted(oa.voice_codec_names())} vs {src} {caps.get('codecs')}")
            if not sec_ok:
                ev.append(f"security also differs: offer {oa.security} vs {caps.get('srtp_modes')}")
            return StreamLabel(leg.role, "both", "unsupported_codec", None, "high", ev)
        if not sec_ok:
            ev.append(f"codec {sorted(common)} matches, but offer is {oa.security} and the answerer accepts {caps['srtp_modes']}")
            return StreamLabel(leg.role, "both", "encryption_profile_mismatch", "profile", "high", ev)
        if not suite_ok:
            ev.append(f"no shared SDES crypto-suite: offer {[c.suite for c in oa.crypto]} vs {caps['crypto_suites']}")
            return StreamLabel(leg.role, "both", "encryption_profile_mismatch", "crypto_suite", "high", ev)
    codes = {warning_code(w) for w in leg.warnings}
    if codes & {304, 305}:
        return StreamLabel(leg.role, "both", "unsupported_codec", None, "medium", ev)
    if codes & {302}:
        return StreamLabel(leg.role, "both", "encryption_profile_mismatch", "profile", "medium", ev)
    if oa and oa.voice_codec_names() <= {"OPUS"}:
        ev.append("offer is Opus-only; G.711-only agents reject it (no capability data to confirm)")
        return StreamLabel(leg.role, "both", "unsupported_codec", None, "low", ev)
    if oa and oa.security != "none" and oa.voice_codec_names() & {"PCMU", "PCMA"}:
        # Offer has G.711, which nearly every answerer takes, so the security profile is the likely refusal.
        ev.append(f"offer requires {oa.security}; plain-RTP answerers reject it (no capability data to confirm)")
        return StreamLabel(leg.role, "both", "encryption_profile_mismatch", "profile", "low", ev)
    if oa:
        ev.append(f"488 could be the codecs {sorted(oa.voice_codec_names())} or the {oa.security} security profile; "
                  "nothing in the call says which")
    return StreamLabel(leg.role, "both", "insufficient_data", "negotiation_unknown", "low",
                       ev + ["add the answerer's capabilities (settings audit) to tell codec from profile"])


def _setup_failure(rec: CallRecord) -> StreamLabel | None:
    legs = sorted(rec.legs, key=lambda l: 0 if l.role == "internal" else 1)  # deepest failure first
    for leg in legs:
        if leg.final_status in (488, 606):
            return _negotiation(leg)
        if leg.final_status == 200:
            a = parse_sdp(leg.answer_sdp or "").audio()
            if leg.answer_sdp and (a is None or a.port == 0):
                lab = _negotiation(leg)
                lab.evidence.insert(1, "answered 200 OK but set the audio port to 0 (rejected the stream)")
                return lab
    ext = rec.leg("external") or (rec.legs[0] if rec.legs else None)
    if ext is None or ext.final_status is None:
        return StreamLabel("external", "both", "insufficient_data", None, "low", ["no final response to the INVITE"])
    if ext.final_status != 200:
        return StreamLabel(ext.role, "both", "outside_net01", f"sip_{ext.final_status}", "high",
                           [f"final response {ext.final_status} {ext.final_reason or ''}".strip()])
    for leg in rec.legs:
        if leg.final_status == 200 and leg.ack_received is False:
            return StreamLabel(leg.role, "both", "outside_net01", "lost_ack", "high",
                               ["200 OK was never ACKed; SIP ends such calls after 64 x T1 = 32 s"])
    return None


# ------------------------------------------------------------------ media (step 4)

def _leg_transport(leg: Leg) -> list[StreamLabel]:
    out = []
    ice, dtls = leg.ice or {}, leg.dtls or {}
    if ice.get("used") and ice.get("checks_sent") and not ice.get("checks_answered"):
        out.append(StreamLabel(leg.role, "both", "blocked_rtp", "ice_unanswered", "high", [
            f"SBC sent {ice['checks_sent']} ICE connectivity checks and none was answered"]))
        return out
    if dtls.get("used"):
        rtp_flow = (leg.streams["in"].received or 0) + (leg.streams["out"].received or 0)
        note = (["RTP still flowed: this equipment sends/accepts media without valid DTLS-SRTP keys; "
                 "a far end that follows RFC 5763/5764 (e.g. WhatsApp) drops it"] if rtp_flow else [])
        if dtls.get("fingerprint_match") is False:
            out.append(StreamLabel(leg.role, "both", "srtp_key_mismatch", "dtls_fingerprint", "high", [
                "certificate in the DTLS handshake does not match the a=fingerprint in the SDP"] + note +
                (["the SBC did not tear the media down, which RFC 5763 section 5 requires"] if rtp_flow else [])))
        elif dtls.get("handshake") in ("not_started", "failed"):
            out.append(StreamLabel(leg.role, "both", "srtp_key_mismatch", "dtls_handshake", "high", [
                f"DTLS-SRTP leg but the handshake {'never started' if dtls['handshake'] == 'not_started' else 'failed'} "
                f"(DTLS packets in {dtls.get('packets_in', '?')}, out {dtls.get('packets_out', '?')})"] + note))
    return out


def _stream(rec: CallRecord, leg: Leg, d: str, cfg: dict) -> StreamLabel | None:
    st: Stream = leg.streams[d]
    sbc_sdp, far_sdp = _sdps(leg)
    sender, receiver = (far_sdp, sbc_sdp) if d == "in" else (sbc_sdp, far_sdp)
    who = _who(leg, d)

    def lab(cause, sub, conf, ev):
        return StreamLabel(leg.role, d, cause, sub, conf, [f"{leg.role} leg, {who}: " + ev[0]] + ev[1:])

    # 3. SDP direction
    if sender.audio() and receiver.audio():
        if not (can_send(sender.audio_direction()) and can_recv(receiver.audio_direction())):
            return lab("media_direction", "initial_sdp", "high", [
                f"sender a={sender.audio_direction()}, receiver a={receiver.audio_direction()} in the initial offer/answer"])

    # 4. did anything arrive?
    if st.received == 0 or (st.received is None and st.sent == 0):
        if st.sent == 0:
            other = leg.streams["out" if d == "in" else "in"]
            ev = ["the sender sent no RTP at all"]
            if (other.sent == 0) and rec.channel == "whatsapp" and leg.role == "external":
                ev.append("neither side sent first: Meta expects the business side to send the first SRTP packet, "
                          f"and WhatsApp hangs up after {cfg['whatsapp']['no_media_hangup_s']} s without media")
            return lab("blocked_rtp", "nobody_sent", "high", ev)
        nets = leg.reachable_networks or cfg["reachable_networks"].get(leg.role, ["public"])
        bad = [x for x in st.dest if not _in_networks(x.rsplit(":", 1)[0], nets)]
        if bad and st.sent:
            return lab("blocked_rtp", "private_address", "high", [
                f"{st.sent} packets sent to {bad[0]}, an address this leg cannot reach (allowed: {nets}); 0 arrived",
                "the SDP c= line advertised a private address" + (f"; {st.icmp_unreachable} ICMP unreachable came back" if st.icmp_unreachable else "")])
        if st.rtcp_received:
            return lab("blocked_rtp", "rtcp_only", "high", [
                f"{st.rtcp_received} RTCP packets reached the receiver, but 0 RTP" +
                (f" of the {st.sent} sent" if st.sent else ""),
                "the path is open on the RTCP port and closed on the RTP port"])
        if st.sent:
            return lab("blocked_rtp", "firewall", "high", [
                f"sender sent {st.sent} RTP packets, receiver got 0: something on the path dropped them"])
        return lab("blocked_rtp", "no_media", "medium", ["receiver got 0 RTP packets; the sender's count is unknown"])
    if st.received is None:
        return None  # nothing measured at the receiver for this stream

    # 5. SRTP authentication
    diag = st.srtp_diagnosis
    if (st.srtp_checked and st.srtp_auth_failures and diag in ("roc_behind", "roc_ahead", "previous_key")
            and st.srtp_auth_failures >= cfg["srtp_min_failures_midcall"]):
        at = f" from {st.srtp_first_failure_ts:.1f} s" if st.srtp_first_failure_ts is not None else ""
        ev = [f"{st.srtp_auth_failures} of {st.srtp_checked} packets failed SRTP authentication{at}"]
        if diag == "previous_key":
            ev.append("they verify with the key from before the last re-INVITE: the sender never switched to the new a=crypto key")
            return lab("srtp_key_mismatch", "rekey_not_applied", "high", ev)
        ev.append("they verify with the right key but a rollover counter one " + ("lower" if diag == "roc_behind" else "higher")
                  + " than the sequence numbers imply: the sender " + ("did not advance its ROC when the sequence number wrapped past 65535"
                                                                        if diag == "roc_behind" else "advanced its ROC without a wrap"))
        return lab("srtp_key_mismatch", "roc_drift", "high", ev)
    if st.srtp_checked and st.srtp_auth_failures is not None and st.srtp_auth_failures / st.srtp_checked >= cfg["srtp_fail_ratio"]:
        ev = [f"{st.srtp_auth_failures} of {st.srtp_checked} packets failed SRTP authentication"]
        if leg.sdes_keys_match is False:
            ev.append("the a=crypto key the receiver got differs from the one the sender advertised: a device between them changed it")
        elif leg.sdes_keys_match is True:
            ev.append("the receiver got the key the sender advertised, so the sender encrypts with another key")
        return lab("srtp_key_mismatch", "sdes_auth_failure", "high", ev)

    # 6. payload types
    ra = receiver.audio()
    if ra and st.payload_types:
        accepted = set(ra.payload_types())
        total = sum(st.payload_types.values())
        bad = {pt: n for pt, n in st.payload_types.items() if pt not in accepted and pt != 13 and pt not in st.dtmf_events}
        if total and sum(bad.values()) / total >= cfg["payload_mismatch_ratio"]:
            return lab("payload_type_mismatch", None, "high", [
                f"{sum(bad.values())} of {total} packets carry payload type {sorted(bad)}; the receiver agreed to {sorted(accepted)} ({_desc(receiver)})"])

    dur = rec.duration_s
    # 6b. the far end's source moved mid-call and the SBC stopped passing its audio on
    changes = [c for c in st.source_changes or [] if isinstance(c, dict) and isinstance(c.get("ts"), (int, float))]
    if d == "in" and leg.role == "external" and changes and dur:
        inner = rec.leg("internal")
        fwd = inner.streams["out"] if inner else None
        if fwd and fwd.last_ts is not None and dur - fwd.last_ts > cfg["media_stop_gap_s"]:
            ch = min(changes, key=lambda c: abs(c["ts"] - fwd.last_ts))
            if abs(ch["ts"] - fwd.last_ts) <= cfg["reinvite_match_window_s"]:
                return lab("blocked_rtp", "nat_rebinding", "high", [
                    f"the far end's media source changed to {ch.get('src', '?')} at {ch['ts']:.1f} s with no re-INVITE (a NAT rebinding)",
                    f"packets kept arriving ({st.received} in all), but the SBC stopped passing them to the agent at {fwd.last_ts:.1f} s",
                    "the SBC is discarding the new source address (strict RTP source check)"])

    # 6c. one direction started late
    other = leg.streams["out" if d == "in" else "in"]
    if (st.first_ts is not None and st.first_ts > cfg["late_start_s"]
            and other.first_ts is not None and other.first_ts <= cfg["late_start_s"]):
        return lab("blocked_rtp", "late_start", "high", [
            f"first packet arrived {st.first_ts:.1f} s after answer, while the other direction started at {other.first_ts:.1f} s",
            f"one-way audio for the first {st.first_ts:.0f} s of the call"])

    # 7. stopped early
    last = st.last_ts
    if dur and last is not None and dur - last > cfg["media_stop_gap_s"]:
        r = _reinvite_near(leg, last, cfg)
        if r is not None:
            o, a = parse_sdp(r.offer_sdp or ""), parse_sdp(r.answer_sdp or "")
            s_new, f_new = (o, a) if r.sent_by == "sbc" else (a, o)
            snd, rcv = (f_new, s_new) if d == "in" else (s_new, f_new)
            dirs = (snd.audio_direction(), rcv.audio_direction()) if snd.audio() and rcv.audio() else ("sendrecv", "sendrecv")
            if not (can_send(dirs[0]) and can_recv(dirs[1])):
                return lab("media_direction", "hold", "high", [
                    f"media stopped at {last:.1f} s of {dur:.1f} s, right after a re-INVITE from the {r.sent_by} side set "
                    f"a={snd.audio_direction()} / a={rcv.audio_direction()}", "nothing resumed it before hang-up"])
            ev = [f"media reached the receiver until {last:.1f} s of {dur:.1f} s, then stopped right after a re-INVITE "
                  f"from the {r.sent_by} side (answered {r.status})"]
            after = [w for w in st.windows if w.start >= r.ts - 0.01]
            if after:
                w = after[0]
                if w.dest:
                    ev.append(f"after it the sender addressed {w.dest}")
                if w.sent:
                    ev.append(f"{w.sent} packets sent after the re-INVITE, {w.received if w.received is not None else '?'} delivered")
                if w.icmp_unreachable:
                    ev.append(f"{w.icmp_unreachable} ICMP unreachable came back: nothing listens at the new address")
            return lab("reinvite_media_loss", None, "high", ev)
        return lab("blocked_rtp", "media_stopped", "medium", [
            f"media stopped at {last:.1f} s of a {dur:.1f} s call with no re-INVITE"] +
            ([f"WhatsApp ends a call {cfg['whatsapp']['media_stop_hangup_s']} s after the last packet from the business"] if rec.channel == "whatsapp" else []))

    # 8. loss, then jitter (late packets the jitter buffer throws away)
    if st.loss_pct is not None and st.loss_pct > cfg["loss_pct_threshold"]:
        return lab("packet_loss", None, "high" if st.loss_pct > 3 * cfg["loss_pct_threshold"] else "medium", [
            f"{st.loss_pct:.1f}% of packets lost (sequence gaps or the source's loss counter); baseline set to {cfg['loss_pct_threshold']}%"])
    if st.jitter_ms is not None and st.jitter_ms > cfg["jitter_ms_threshold"]:
        return lab("packet_loss", "jitter", "medium", [
            f"interarrival jitter {st.jitter_ms:.0f} ms (RFC 3550) against a threshold of {cfg['jitter_ms_threshold']:.0f} ms",
            "late packets are discarded by the jitter buffer, so the audio breaks up like loss"])
    # 9. early media sent but not delivered (the answered call itself is fine)
    if st.early_sent and st.early_received == 0:
        return lab("early_media", "blocked_before_answer", "high", [
            f"{st.early_sent} packets of early media were sent between the 18x and the 200 OK; 0 arrived",
            "media in this direction flows normally after answer: the path opened only at 200 OK",
            "the caller hears silence instead of ringback or the announcement"])

    # 10. DTMF events the receiver cannot map
    if st.dtmf_events and receiver.audio():
        want = receiver.audio().telephone_event_pts()
        wrong = {pt: n for pt, n in st.dtmf_events.items() if pt not in want}
        if wrong:
            ev = [f"{sum(wrong.values())} RFC 4733 event packets carry payload type {sorted(wrong)}; "
                  f"the receiver maps telephone-event to {sorted(want) or 'nothing'}"]
            return lab("dtmf", "event_pt_mismatch", "high" if want else "medium", ev)
    return None


def _dtmf_negotiation(rec: CallRecord, leg: Leg) -> StreamLabel | None:
    offer, answer = parse_sdp(leg.offer_sdp or "").audio(), parse_sdp(leg.answer_sdp or "").audio()
    if not offer or not answer or answer.port == 0:
        return None
    if offer.telephone_event_pts() and not answer.telephone_event_pts():
        ans_by = "SBC" if leg.offerer == "far" else "far end"
        ev = [f"{leg.role} leg: the offer maps telephone-event to {sorted(offer.telephone_event_pts())}, "
              f"but the answer from the {ans_by} has no telephone-event"]
        if rec.channel == "whatsapp" and leg.role == "external":
            ev.append("WhatsApp sends DTMF only as RFC 4733 events, so the caller's digits are lost")
        return StreamLabel(leg.role, "both", "dtmf", "not_negotiated", "high", ev)
    return None


def _reinvite_near(leg: Leg, last: float, cfg: dict):
    w = cfg["reinvite_match_window_s"]
    cands = [r for r in leg.reinvites if abs(r.ts - last) <= w]
    return min(cands, key=lambda r: abs(r.ts - last)) if cands else None


# ------------------------------------------------------------------ no fault found: healthy, or unknown?

def _no_fault_verdict(rec: CallRecord) -> tuple[list[StreamLabel], list[str]]:
    """Say "healthy" only for what was measured. A missing check is reported, never assumed to pass."""
    measured, gaps, unknown = [], [], []
    for leg in rec.legs:
        if leg.final_status != 200:
            continue
        sbc_sdp, _ = _sdps(leg)
        sec = sbc_sdp.audio().security if sbc_sdp.audio() else "none"
        dtls_ok = (leg.dtls or {}).get("handshake") == "complete"
        for d in ("in", "out"):
            st = leg.streams[d]
            name = f"{leg.role} {d} ({_who(leg, d)})"
            if st.received is None:
                gaps.append(name)
                continue
            measured.append(name)
            if st.received and sec != "none" and not st.srtp_checked and not dtls_ok:
                unknown.append(f"{name}: SRTP authentication not checked (no auth-failure counter or key test)")
            if st.received and not st.payload_types:
                unknown.append(f"{name}: payload types not recorded")
    roles = {l.role for l in rec.legs}
    warnings = []
    if "internal" not in roles:
        warnings.append("the agent leg is not in the record, so only the WhatsApp/carrier leg was checked")
    if "external" not in roles:
        warnings.append("the WhatsApp/carrier leg is not in the record, so only the agent leg was checked")
    if gaps:
        warnings.append("not measured at the receiver: " + "; ".join(gaps))
    if not measured:
        return [StreamLabel("all", "both", "insufficient_data", "no_media_data", "low", [
            "the call was answered, but no stream has a receiver-side packet count",
            "add SBC counters, RTCP reports or a capture"])], warnings
    if unknown:
        return [StreamLabel("all", "both", "insufficient_data", "partial_checks", "low", [
            "no fault found in what was measured, but some checks could not run, so a fault can still hide there:"] + unknown)], warnings
    conf = "high" if not gaps and len(roles) > 1 else "medium"
    return [StreamLabel("all", "both", "healthy", None, conf, [
        f"every measured stream ({len(measured)}) carried RTP with agreed payload types, valid SRTP and loss under the baseline",
        "if an agent still reports no audio, the fault is in the device (mute, headset, softphone)"])], warnings


# ------------------------------------------------------------------ entry point

def classify(rec: CallRecord, cfg: dict) -> Verdict:
    """Classify one call. A record too malformed to read gives insufficient_data, never a crash or a guess."""
    try:
        return _classify(rec, cfg)
    except (TypeError, ValueError, KeyError, AttributeError, IndexError) as e:
        return Verdict(
            call_id=str(getattr(rec, "call_id", "?")), channel=str(getattr(rec, "channel", "sip")),
            cause="insufficient_data", sub_reason="malformed_record", confidence="low", leg=None, direction=None,
            summary=CAUSES["insufficient_data"],
            evidence=[f"the call record could not be read: {type(e).__name__}: {e}",
                      "fix the adapter that produced it; the rules need the fields in sipdiag/record.py"],
            fix=None, tags=getattr(rec, "tags", None) or {}, duration_s=None)


def _classify(rec: CallRecord, cfg: dict) -> Verdict:
    labels: list[StreamLabel] = []
    warnings: list[str] = []
    setup = _setup_failure(rec)
    if setup:
        labels.append(setup)
    else:
        for leg in sorted(rec.legs, key=lambda l: 0 if l.role == "external" else 1):
            if leg.final_status != 200:
                continue
            labels += _leg_transport(leg)
            for d in ("in", "out"):
                s = _stream(rec, leg, d, cfg)
                if s:
                    labels.append(s)
            dl = _dtmf_negotiation(rec, leg)
            if dl:
                labels.append(dl)
            warnings += [n for n in leg.notes if n.startswith("SBC log")]
    # Problems that leave the answered call's audio working rank after every media fault.
    labels.sort(key=lambda l: l.cause in ("early_media", "dtmf"))
    if not labels:
        labels, warnings2 = _no_fault_verdict(rec)
        warnings += warnings2
    if labels:
        primary = labels[0]
        for s in labels[1:]:
            if s.leg == "internal" and primary.leg == "external" and s.cause == "blocked_rtp" and s.sub_reason == "nobody_sent":
                s.evidence.append("probably a consequence: the SBC had no usable audio from the external leg to pass on")
    else:  # unreachable: _no_fault_verdict always returns a label
        primary = StreamLabel("all", "both", "insufficient_data", None, "low", ["no label"])
    return Verdict(
        call_id=rec.call_id, channel=rec.channel, cause=primary.cause, sub_reason=primary.sub_reason,
        confidence=primary.confidence, leg=primary.leg if primary.leg != "all" else None,
        direction=primary.direction, summary=CAUSES[primary.cause], evidence=primary.evidence,
        fix=FIXES.get((primary.cause, primary.sub_reason)) or FIXES.get((primary.cause, None)),
        streams=labels, warnings=warnings, tags=rec.tags, duration_s=rec.duration_s)
