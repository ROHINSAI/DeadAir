"""SDES-SRTP key derivation and auth-tag check (RFC 3711, AES-CM + HMAC-SHA1).

With SDES the master key is in the SDP (a=crypto ... inline:<base64>), so a capture of
the signaling plus the media lets us *prove* a key mismatch: packets whose HMAC tag does
not verify under the key the sender advertised were protected with some other key.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    HAVE_CRYPTO = True
except ImportError:  # pragma: no cover
    HAVE_CRYPTO = False

SUITES = {
    # suite: (master key bytes, tag bytes)
    "AES_CM_128_HMAC_SHA1_80": (16, 10),
    "AES_CM_128_HMAC_SHA1_32": (16, 4),
    "AES_256_CM_HMAC_SHA1_80": (32, 10),
    "AES_256_CM_HMAC_SHA1_32": (32, 4),
}


def _prf(master_key: bytes, master_salt: bytes, label: int, length: int) -> bytes:
    x = bytearray(master_salt.ljust(14, b"\0"))
    x[7] ^= label  # key_id = label || r (r = 0 when kdr = 0), right-aligned
    iv = bytes(x) + b"\0\0"
    enc = Cipher(algorithms.AES(master_key), modes.CTR(iv)).encryptor()
    return enc.update(b"\0" * length) + enc.finalize()


def derive(master_key: bytes, master_salt: bytes) -> dict[str, bytes]:
    return {
        "cipher_key": _prf(master_key, master_salt, 0x00, len(master_key)),
        "auth_key": _prf(master_key, master_salt, 0x01, 20),
        "cipher_salt": _prf(master_key, master_salt, 0x02, 14),
    }


class SrtpContext:
    def __init__(self, suite: str, inline_b64: str):
        if suite not in SUITES:
            raise ValueError(f"unsupported suite {suite}")
        klen, self.tag_len = SUITES[suite]
        raw = base64.b64decode(inline_b64 + "=" * (-len(inline_b64) % 4))
        self.master_key, self.master_salt = raw[:klen], raw[klen:klen + 14]
        self.keys = derive(self.master_key, self.master_salt)

    def tag(self, authenticated: bytes, roc: int = 0) -> bytes:
        mac = hmac.new(self.keys["auth_key"], authenticated + struct.pack("!I", roc), hashlib.sha1)
        return mac.digest()[: self.tag_len]

    def verify(self, packet: bytes, roc: int = 0) -> bool:
        if len(packet) <= 12 + self.tag_len:
            return False
        body, tag = packet[: -self.tag_len], packet[-self.tag_len:]
        return hmac.compare_digest(self.tag(body, roc), tag)

    def protect(self, rtp: bytes, roc: int = 0) -> bytes:
        """Encrypt + authenticate an RTP packet (used to build synthetic captures)."""
        cc = rtp[0] & 0x0F
        hlen = 12 + 4 * cc
        if rtp[0] & 0x10:
            ext_len = struct.unpack("!H", rtp[hlen + 2: hlen + 4])[0]
            hlen += 4 + 4 * ext_len
        seq = struct.unpack("!H", rtp[2:4])[0]
        ssrc = rtp[8:12]
        index = (roc << 16) | seq
        iv = bytearray(16)
        salt = self.keys["cipher_salt"]
        for i in range(14):
            iv[i] = salt[i]
        for i, b in enumerate(ssrc):
            iv[4 + i] ^= b
        for i, b in enumerate(index.to_bytes(6, "big")):
            iv[8 + i] ^= b
        enc = Cipher(algorithms.AES(self.keys["cipher_key"]), modes.CTR(bytes(iv))).encryptor()
        payload = enc.update(rtp[hlen:]) + enc.finalize()
        body = rtp[:hlen] + payload
        return body + self.tag(body, roc)
