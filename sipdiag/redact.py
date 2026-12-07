"""Remove SDES keys before records are stored (Approach 4: SDES keys are plain text in SDP)."""
from __future__ import annotations

import re

from .record import CallRecord

_INLINE = re.compile(r"(a=crypto:\d+\s+\S+\s+inline:)([A-Za-z0-9+/=]+)")


def redact_text(text: str | None) -> str | None:
    if not text:
        return text
    return _INLINE.sub(lambda m: m.group(1) + "REDACTED", text)


def redact_record(rec: CallRecord) -> CallRecord:
    for leg in rec.legs:
        leg.offer_sdp = redact_text(leg.offer_sdp)
        leg.answer_sdp = redact_text(leg.answer_sdp)
        leg.rejection_sdp = redact_text(leg.rejection_sdp)
        leg.early_sdp = redact_text(leg.early_sdp)
        for r in leg.reinvites:
            r.offer_sdp = redact_text(r.offer_sdp)
            r.answer_sdp = redact_text(r.answer_sdp)
    return rec
