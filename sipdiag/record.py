"""The common call record. Every adapter produces this; the rules read only this.

Directions are always seen from the SBC:
    "in"  = far end -> SBC     (on the external leg: WhatsApp/carrier -> SBC)
    "out" = SBC -> far end     (on the internal leg: SBC -> agent)
Counts are None when the source did not provide them. None means "unknown", never zero.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field, fields
from typing import Any


@dataclass
class Window:
    """Media in one stream between two signaling events (e.g. before / after a re-INVITE)."""
    start: float                     # seconds after answer
    end: float
    sent: int | None = None
    received: int | None = None
    dest: str | None = None          # "ip:port" the sender addressed
    icmp_unreachable: int = 0        # ICMP port/host unreachable answers to this stream


@dataclass
class Stream:
    sent: int | None = None              # sender's own count (sender capture, SBC tx counter, RTCP SR)
    received: int | None = None          # receiver's count (receiver capture, SBC rx counter, RTCP RR)
    lost: int | None = None              # from sequence gaps or RTCP
    loss_pct: float | None = None
    srtp_checked: int | None = None      # packets whose SRTP tag was checked
    srtp_auth_failures: int | None = None
    payload_types: dict[int, int] = field(default_factory=dict)
    first_ts: float | None = None        # seconds after answer
    last_ts: float | None = None
    dest: list[str] = field(default_factory=list)      # addresses the sender used
    icmp_unreachable: int = 0
    silent_fraction: float | None = None
    jitter_ms: float | None = None       # RFC 3550 interarrival jitter at the receiver
    source_changes: list[dict] = field(default_factory=list)  # [{"ts": s after answer, "src": "ip:port"}] after the first source
    windows: list[Window] = field(default_factory=list)
    rtcp_received: int | None = None     # RTCP packets that reached the receiver (RTP port or RTP port + 1)
    dtmf_events: dict[int, int] = field(default_factory=dict)  # RFC 4733 event packets by payload type
    early_sent: int | None = None        # packets sent between the 18x with SDP and the 200 OK (early media)
    early_received: int | None = None
    srtp_first_failure_ts: float | None = None   # seconds after answer of the first packet that failed SRTP auth
    srtp_diagnosis: str | None = None    # why packets failed: "roc_behind", "roc_ahead", "previous_key", "unknown_key"


@dataclass
class Reinvite:
    ts: float                            # seconds after answer
    sent_by: str                         # "far" or "sbc"
    status: int | None = None
    offer_sdp: str | None = None
    answer_sdp: str | None = None


@dataclass
class Leg:
    role: str                            # "external" (WhatsApp/carrier side) or "internal" (agent side)
    call_id: str | None = None
    link_id: str | None = None           # the other leg's Call-ID, from the SBC's leg link
    sbc_ip: str | None = None
    offerer: str | None = None           # "far" or "sbc": who sent the initial offer
    final_status: int | None = None      # final response to the INVITE that carried the call (after any 401/407)
    final_reason: str | None = None
    challenged: bool = False             # first INVITE got 401/407 (normal with Meta's digest auth)
    warnings: list[str] = field(default_factory=list)
    offer_sdp: str | None = None
    answer_sdp: str | None = None
    rejection_sdp: str | None = None     # SDP carried by a 488/606, if any
    early_sdp: str | None = None         # SDP in a 18x response (early media), if any
    early_ts: float | None = None        # seconds after answer of that 18x (negative: before answer)
    ack_received: bool | None = None
    reinvites: list[Reinvite] = field(default_factory=list)
    answerer_capabilities: dict | None = None   # from the settings audit: codecs, srtp_modes, crypto_suites
    reachable_networks: list[str] | None = None # where this leg's media may legitimately point
    ice: dict = field(default_factory=dict)     # used, checks_sent, checks_answered, state
    dtls: dict = field(default_factory=dict)    # used, packets_in, packets_out, handshake, fingerprint_match
    streams: dict[str, Stream] = field(default_factory=lambda: {"in": Stream(), "out": Stream()})
    sdes_keys_match: bool | None = None  # SDP key the receiver got == key the sender advertised
    notes: list[str] = field(default_factory=list)


@dataclass
class CallRecord:
    call_id: str
    channel: str = "sip"                 # "whatsapp" or "sip"
    duration_s: float | None = None      # from answer to hang-up
    ended_by: str | None = None          # "far", "sbc", "agent" ...
    tags: dict[str, str] = field(default_factory=dict)   # sbc, site, endpoint, version, key_exchange ...
    legs: list[Leg] = field(default_factory=list)
    source: str | None = None            # which adapter built it
    expected: dict | None = None         # lab only: the known cause

    def leg(self, role: str) -> Leg | None:
        return next((l for l in self.legs if l.role == role), None)

    # ---- JSON in/out (the format an SBC log pipeline should emit) ----
    def to_dict(self) -> dict:
        return asdict(self)

    def to_json(self, **kw) -> str:
        return json.dumps(self.to_dict(), **kw)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "CallRecord":
        legs = []
        for ld in d.get("legs") or []:
            if not ld:
                continue
            ld = dict(ld)
            streams = {}
            for k, sd in (ld.pop("streams", None) or {}).items():
                sd = dict(sd or {})
                wins = [Window(**_known(Window, w)) for w in (sd.pop("windows", None) or [])
                        if w and isinstance(w.get("start"), (int, float)) and isinstance(w.get("end"), (int, float))]
                pts = {int(p): int(n) for p, n in (sd.pop("payload_types", None) or {}).items()}
                ev = {int(p): int(n) for p, n in (sd.pop("dtmf_events", None) or {}).items()}
                streams[k] = Stream(**_known(Stream, sd), payload_types=pts, windows=wins, dtmf_events=ev)
            for k in ("in", "out"):
                streams.setdefault(k, Stream())
            reinv = [Reinvite(**_known(Reinvite, r)) for r in (ld.pop("reinvites", None) or [])
                     if r and isinstance(r.get("ts"), (int, float))]
            legs.append(Leg(**_known(Leg, ld), streams=streams, reinvites=reinv))
        d = {k: v for k, v in d.items() if k != "legs"}
        return cls(**_known(cls, d), legs=legs)


def _known(cls, d: dict) -> dict:
    """Fields of cls from d. A null list/dict field (an adapter that left it out) gets its empty default."""
    from dataclasses import MISSING
    names = {f.name: f for f in fields(cls)}
    skip = {"streams", "reinvites", "legs", "payload_types", "windows", "dtmf_events"}
    out = {}
    for k, v in d.items():
        if k not in names or k in skip:
            continue
        f = names[k]
        if v is None and f.default_factory is not MISSING:
            continue
        if v is None and f.default is not MISSING and f.default is not None:
            continue
        out[k] = v
    return out
