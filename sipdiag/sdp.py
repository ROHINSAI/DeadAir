"""Minimal SDP parser covering what media diagnostics needs."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

# Codecs that never carry voice on their own.
NON_VOICE = {"telephone-event", "cn", "red", "ulpfec", "rtx"}

STATIC_PT = {
    0: ("PCMU", 8000), 3: ("GSM", 8000), 4: ("G723", 8000), 8: ("PCMA", 8000),
    9: ("G722", 8000), 13: ("CN", 8000), 18: ("G729", 8000),
}


@dataclass
class Crypto:
    tag: int
    suite: str
    key_params: str  # e.g. inline:base64|lifetime|mki

    @property
    def inline_key(self) -> str | None:
        for kp in self.key_params.split(";"):
            if kp.startswith("inline:"):
                return kp[len("inline:"):].split("|")[0]
        return None


@dataclass
class Media:
    kind: str
    port: int
    proto: str
    fmts: list[str]
    connection: str | None = None
    rtpmap: dict[int, tuple[str, int]] = field(default_factory=dict)
    direction: str | None = None
    crypto: list[Crypto] = field(default_factory=list)
    fingerprint: str | None = None
    setup: str | None = None
    ice_ufrag: str | None = None
    candidates: list[str] = field(default_factory=list)
    rtcp_mux: bool = False

    def payload_types(self) -> list[int]:
        out = []
        for f in self.fmts:
            try:
                out.append(int(f))
            except ValueError:
                pass
        return out

    def codec(self, pt: int) -> tuple[str, int] | None:
        if pt in self.rtpmap:
            return self.rtpmap[pt]
        return STATIC_PT.get(pt)

    def codecs(self) -> dict[int, tuple[str, int]]:
        out = {}
        for pt in self.payload_types():
            c = self.codec(pt)
            out[pt] = c if c else (f"PT{pt}", 0)
        return out

    def telephone_event_pts(self) -> set[int]:
        return {pt for pt, (n, _) in self.codecs().items() if n.lower() == "telephone-event"}

    def voice_codec_names(self) -> set[str]:
        return {n.upper() for n, _ in self.codecs().values() if n.lower() not in NON_VOICE}

    @property
    def security(self) -> str:
        """'dtls', 'sdes' or 'none' (plain RTP)."""
        p = self.proto.upper()
        if "TLS" in p or (self.fingerprint and "SAVP" in p):
            return "dtls"
        if "SAVP" in p:
            return "sdes"
        return "none"


@dataclass
class SDP:
    raw: str
    connection: str | None = None
    direction: str | None = None
    media: list[Media] = field(default_factory=list)
    fingerprint: str | None = None
    setup: str | None = None
    ice_ufrag: str | None = None

    def audio(self) -> Media | None:
        for m in self.media:
            if m.kind == "audio":
                return m
        return None

    def audio_addr(self) -> tuple[str, int] | None:
        a = self.audio()
        if not a:
            return None
        ip = a.connection or self.connection
        return (ip, a.port) if ip else None

    def audio_direction(self) -> str:
        a = self.audio()
        return (a.direction if a and a.direction else self.direction) or "sendrecv"

    def has_ice(self) -> bool:
        a = self.audio()
        return bool(self.ice_ufrag or (a and (a.ice_ufrag or a.candidates)))


def parse_sdp(text: str) -> SDP:
    sdp = SDP(raw=text)
    cur: Media | None = None
    for line in text.replace("\r\n", "\n").split("\n"):
        line = line.strip()
        if len(line) < 2 or line[1] != "=":
            continue
        k, v = line[0], line[2:]
        if k == "m":
            parts = v.split()
            if len(parts) < 3:
                continue
            port = int(parts[1].split("/")[0]) if parts[1].split("/")[0].isdigit() else 0
            cur = Media(kind=parts[0], port=port, proto=parts[2], fmts=parts[3:])
            sdp.media.append(cur)
        elif k == "c":
            parts = v.split()
            addr = parts[2].split("/")[0] if len(parts) >= 3 else None
            if cur:
                cur.connection = addr
            else:
                sdp.connection = addr
        elif k == "a":
            name, _, val = v.partition(":")
            target = cur
            if name in ("sendrecv", "sendonly", "recvonly", "inactive"):
                if target:
                    target.direction = name
                else:
                    sdp.direction = name
            elif name == "rtpmap" and target:
                pt, _, enc = val.partition(" ")
                bits = enc.split("/")
                try:
                    target.rtpmap[int(pt)] = (bits[0], int(bits[1]) if len(bits) > 1 else 0)
                except ValueError:
                    pass
            elif name == "crypto" and target:
                bits = val.split()
                if len(bits) >= 3 and bits[0].isdigit():
                    target.crypto.append(Crypto(int(bits[0]), bits[1], bits[2]))
            elif name == "fingerprint":
                if target:
                    target.fingerprint = val
                else:
                    sdp.fingerprint = val
            elif name == "setup":
                if target:
                    target.setup = val
                else:
                    sdp.setup = val
            elif name == "ice-ufrag":
                if target:
                    target.ice_ufrag = val
                else:
                    sdp.ice_ufrag = val
            elif name == "candidate" and target:
                target.candidates.append(val)
            elif name == "rtcp-mux" and target:
                target.rtcp_mux = True
    # Inherit session-level DTLS attributes.
    for m in sdp.media:
        m.fingerprint = m.fingerprint or sdp.fingerprint
        m.setup = m.setup or sdp.setup
        m.ice_ufrag = m.ice_ufrag or sdp.ice_ufrag
    return sdp


def is_private(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.is_unspecified:
        return False
    return a.is_private or a.is_link_local or (a.version == 4 and a in ipaddress.ip_network("100.64.0.0/10"))


def can_send(direction: str) -> bool:
    return direction in ("sendrecv", "sendonly")


def can_recv(direction: str) -> bool:
    return direction in ("sendrecv", "recvonly")
