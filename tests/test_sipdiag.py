"""Run with:  python3 -m pytest -q tests"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sipdiag.adapters.lab import load_run  # noqa: E402
from sipdiag.adapters.tshark import apply_tshark_streams, parse_rtp_streams  # noqa: E402
from sipdiag.config import load_config  # noqa: E402
from sipdiag.record import CallRecord, Leg, Stream  # noqa: E402
from sipdiag.redact import redact_record  # noqa: E402
from sipdiag.report import summarize  # noqa: E402
from sipdiag.rules import classify  # noqa: E402
from sipdiag.sip import build_leg, parse_message  # noqa: E402
from sipdiag.srtp import derive  # noqa: E402

RUNS = sorted(p for p in (ROOT / "lab" / "runs").iterdir() if (p / "meta.json").exists())
CFG = load_config()


# ------------------------------------------------------------------ lab regression: every lab call

@pytest.mark.parametrize("run", RUNS, ids=[p.name for p in RUNS])
def test_lab_call_gets_its_known_cause(run):
    rec = load_run(run)
    v = classify(rec, CFG)
    exp = rec.expected
    assert v.cause == exp["cause"], v.evidence
    if exp.get("sub_reason"):
        assert v.sub_reason == exp["sub_reason"], v.evidence
    found = {(s.cause, s.sub_reason) for s in v.streams}
    for a in exp.get("also", []):
        assert (a["cause"], a["sub_reason"]) in found, found


@pytest.mark.parametrize("run", RUNS, ids=[p.name for p in RUNS])
def test_json_round_trip_with_keys_removed_gives_same_verdict(run):
    rec = load_run(run)
    again = CallRecord.from_dict(json.loads(redact_record(load_run(run)).to_json()))
    a, b = classify(rec, CFG), classify(again, CFG)
    assert (a.cause, a.sub_reason, a.leg, a.direction) == (b.cause, b.sub_reason, b.leg, b.direction)
    assert "inline:" not in again.to_json().replace("inline:REDACTED", "")


def test_lab_has_every_cause():
    causes = {json.loads((r / "meta.json").read_text())["expected"]["cause"] for r in RUNS}
    assert {"healthy", "unsupported_codec", "encryption_profile_mismatch", "blocked_rtp", "srtp_key_mismatch",
            "payload_type_mismatch", "packet_loss", "media_direction", "reinvite_media_loss"} <= causes


# ------------------------------------------------------------------ units

def test_srtp_kdf_matches_rfc3711_b3():
    k = derive(bytes.fromhex("E1F97A0D3E018BE0D64FA32C06DE4139"), bytes.fromhex("0EC675AD498AFEEBB6960B3AABE6"))
    assert k["cipher_key"].hex().upper() == "C61E7A93744F39EE10734AFE3FF7A087"
    assert k["cipher_salt"].hex().upper() == "30CBBC08863D8C85D49DB34A9AE1"
    assert k["auth_key"].hex().upper() == "CEBE321F6FF7716B6FD4AB49AF256A156D38BAA4"


SDP_OPUS = "v=0\r\no=- 1 1 IN IP4 57.144.135.35\r\ns=-\r\nc=IN IP4 57.144.135.35\r\nt=0 0\r\nm=audio 3480 RTP/AVP 111 126\r\na=rtpmap:111 opus/48000/2\r\na=rtpmap:126 telephone-event/8000\r\n"
SDP_PCMU = "v=0\r\no=- 1 1 IN IP4 203.0.113.20\r\ns=-\r\nc=IN IP4 203.0.113.20\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0 101\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\n"


def _msg(start, cseq, body="", to_tag=False, ts=0.0, from_sbc=False):
    hdr = (f"{start}\r\nVia: SIP/2.0/TLS x;branch=z9hG4bK{cseq}\r\nFrom: <sip:a@x>;tag=1\r\n"
           f"To: <sip:b@y>{';tag=2' if to_tag else ''}\r\nCall-ID: c1\r\nCSeq: {cseq}\r\n")
    if body:
        hdr += f"Content-Type: application/sdp\r\nContent-Length: {len(body)}\r\n"
    return parse_message(hdr + "\r\n" + body, ts=ts, from_sbc=from_sbc)


def test_digest_challenge_is_not_a_failure():
    msgs = [_msg("INVITE sip:b@y SIP/2.0", "1 INVITE", SDP_OPUS, ts=0),
            _msg("SIP/2.0 407 Proxy Authentication Required", "1 INVITE", to_tag=True, ts=0.1, from_sbc=True),
            _msg("ACK sip:b@y SIP/2.0", "1 ACK", to_tag=True, ts=0.2),
            _msg("INVITE sip:b@y SIP/2.0", "2 INVITE", SDP_OPUS, ts=0.3),
            _msg("SIP/2.0 200 OK", "2 INVITE", SDP_OPUS.replace("57.144.135.35", "203.0.113.20"), to_tag=True, ts=1.0, from_sbc=True),
            _msg("ACK sip:b@y SIP/2.0", "2 ACK", to_tag=True, ts=1.1)]
    leg, answer_ts, _ = build_leg("external", msgs)
    assert leg.challenged and leg.final_status == 200 and leg.ack_received and answer_ts == 1.0


def _answered(role="external", **streams):
    leg = Leg(role=role, offerer="far", final_status=200, offer_sdp=SDP_OPUS,
              answer_sdp=SDP_OPUS.replace("57.144.135.35", "203.0.113.20"), ack_received=True)
    for k, v in streams.items():
        leg.streams[k] = v
    return CallRecord(call_id="t", channel="whatsapp", duration_s=40, legs=[leg])


def test_counters_only_firewall():
    rec = _answered(**{"in": Stream(sent=900, received=0), "out": Stream(sent=900, received=890)})
    v = classify(rec, CFG)
    assert (v.cause, v.sub_reason, v.direction) == ("blocked_rtp", "firewall", "in")


def test_counters_only_unknown_sender():
    rec = _answered(**{"in": Stream(received=0), "out": Stream(sent=900)})
    assert classify(rec, CFG).sub_reason == "no_media"


def test_whatsapp_nobody_sends_first():
    v = classify(_answered(**{"in": Stream(sent=0, received=0), "out": Stream(sent=0, received=0)}), CFG)
    assert v.sub_reason == "nobody_sent" and any("first SRTP packet" in e for e in v.evidence)


def test_private_address_needs_unreachable_destination():
    rec = _answered(**{"in": Stream(sent=900, received=900), "out": Stream(sent=900, received=0, dest=["10.1.2.3:4000"])})
    assert classify(rec, CFG).sub_reason == "private_address"


def test_488_without_capabilities_uses_offer_and_warning():
    leg = Leg(role="external", offerer="far", final_status=488, offer_sdp=SDP_OPUS)
    v = classify(CallRecord(call_id="t", legs=[leg]), CFG)
    assert v.cause == "unsupported_codec" and v.confidence == "low"
    leg = Leg(role="external", offerer="far", final_status=488, offer_sdp=SDP_PCMU,
              warnings=['302 sbc "Incompatible transport protocol"'])
    assert classify(CallRecord(call_id="t", legs=[leg]), CFG).cause == "encryption_profile_mismatch"


def test_488_on_agent_leg_wins_and_uses_capabilities():
    ext = Leg(role="external", offerer="far", final_status=488, offer_sdp=SDP_OPUS)
    agent = Leg(role="internal", offerer="sbc", final_status=488, offer_sdp=SDP_OPUS,
                answerer_capabilities={"codecs": ["PCMU", "PCMA"], "srtp_modes": ["none"]})
    v = classify(CallRecord(call_id="t", legs=[ext, agent]), CFG)
    assert (v.cause, v.leg, v.confidence) == ("unsupported_codec", "internal", "high")


def test_answer_with_port_zero_is_a_negotiation_failure():
    leg = Leg(role="external", offerer="far", final_status=200, offer_sdp=SDP_OPUS,
              answer_sdp=SDP_PCMU.replace("m=audio 10000", "m=audio 0"))
    assert classify(CallRecord(call_id="t", legs=[leg]), CFG).cause == "unsupported_codec"


def test_lost_ack():
    rec = _answered(**{"in": Stream(sent=10, received=10), "out": Stream(sent=10, received=10)})
    rec.legs[0].ack_received = False
    assert classify(rec, CFG).sub_reason == "lost_ack"


def test_loss_threshold_comes_from_config():
    run = ROOT / "lab" / "runs" / "loss"
    rec = load_run(run)
    assert classify(rec, CFG).cause == "packet_loss"
    assert classify(rec, load_config(overrides={"loss_pct_threshold": 25})).cause == "healthy"


def test_tshark_adapter_matches_pcap_counts():
    rec = load_run(ROOT / "lab" / "runs" / "loss")
    ext = rec.leg("external")
    want_in, want_loss = ext.streams["in"].received, ext.streams["in"].loss_pct
    for leg in rec.legs:
        leg.streams = {"in": Stream(), "out": Stream()}
    rows = parse_rtp_streams((ROOT / "lab" / "runs" / "loss" / "sbc_rtp_streams.txt").read_text())
    assert len(rows) == 4
    apply_tshark_streams(rec, rows, vantage="sbc")
    assert rec.leg("external").streams["in"].received == want_in
    assert abs(rec.leg("external").streams["in"].loss_pct - want_loss) < 0.2


def test_report_flags_hot_spot_and_20s_spike():
    vs = []
    for i in range(100):
        site = "mumbai" if i < 30 else "pune"
        bad = site == "mumbai" and i % 2 == 0
        st = {"in": Stream(sent=900, received=0 if bad else 900), "out": Stream(sent=900, received=900)}
        rec = _answered(**st)
        rec.duration_s = 20.2 if bad else 95
        rec.tags = {"site": site}
        vs.append(classify(rec, CFG))
    s = summarize(vs, CFG)
    assert any(g["value"] == "mumbai" and g["cause"] == "blocked_rtp" for g in s["hot_spots"])
    assert list(s["duration_spikes"].values())[0] == 15


# ------------------------------------------------------------------ missing data: say unknown, never guess

SDP_SDES = SDP_OPUS.replace("RTP/AVP", "RTP/SAVP") + \
    "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:QAuvbT7DcJNkKTCeoPfCR+Xr9JmFl/dqc1cdpNbt\r\n"


def _run(name):
    p = ROOT / "lab" / "runs" / name
    if not (p / "meta.json").exists():
        pytest.skip(f"lab run {name} not present")
    return load_run(p)


def test_answered_call_with_no_media_data_is_unknown():
    v = classify(_answered(), CFG)
    assert (v.cause, v.sub_reason) == ("insufficient_data", "no_media_data")


def test_counters_only_srtp_call_is_not_called_healthy():
    # Packet counts look fine, but nothing checked SRTP or payload types: a key mismatch could hide there.
    rec = _answered(**{"in": Stream(sent=900, received=900), "out": Stream(sent=900, received=900)})
    rec.legs[0].offer_sdp = SDP_SDES
    rec.legs[0].answer_sdp = SDP_SDES.replace("57.144.135.35", "203.0.113.20")
    v = classify(rec, CFG)
    assert (v.cause, v.sub_reason) == ("insufficient_data", "partial_checks")
    assert any("SRTP authentication not checked" in e for e in v.evidence)


def test_counters_only_still_finds_a_firewall_with_the_sdes_offer():
    rec = _answered(**{"in": Stream(sent=900, received=0), "out": Stream(sent=900, received=900)})
    rec.legs[0].offer_sdp = SDP_SDES
    assert classify(rec, CFG).sub_reason == "firewall"


def test_one_leg_only_healthy_is_medium_with_a_warning():
    rec = _run("healthy_sdes")
    rec.legs = [l for l in rec.legs if l.role == "external"]
    v = classify(rec, CFG)
    assert v.cause == "healthy" and v.confidence == "medium"
    assert any("agent leg is not in the record" in w for w in v.warnings)


def test_one_leg_only_still_finds_the_firewall():
    rec = _run("fw_in")
    rec.legs = [l for l in rec.legs if l.role == "external"]
    v = classify(rec, CFG)
    assert (v.cause, v.sub_reason, v.direction) == ("blocked_rtp", "firewall", "in")


def test_agent_leg_only_does_not_invent_a_whatsapp_fault():
    rec = _run("healthy_sdes")
    rec.legs = [l for l in rec.legs if l.role == "internal"]
    v = classify(rec, CFG)
    assert v.cause == "healthy" and any("WhatsApp/carrier leg is not in the record" in w for w in v.warnings)


def test_488_with_unusual_codec_and_no_capabilities_is_unknown():
    leg = Leg(role="external", offerer="far", final_status=488,
              offer_sdp=SDP_SDES.replace("111 126", "9 126").replace("a=rtpmap:111 opus/48000/2", "a=rtpmap:9 G722/8000"))
    v = classify(CallRecord(call_id="t", legs=[leg]), CFG)
    assert (v.cause, v.sub_reason) == ("insufficient_data", "negotiation_unknown")


def test_tls_codec_without_capabilities_is_unknown():
    rec = _run("tls_codec")
    for l in rec.legs:
        l.answerer_capabilities = None
    assert classify(rec, CFG).cause == "insufficient_data"


# ------------------------------------------------------------------ SIP over TLS: SIP read from the SBC log

LOG = """[2026-12-06 21:05:00.334] VERBOSE[39] res_pjsip_logger.c: <--- Received SIP request (10 bytes) from TLS:172.30.1.10:44659 --->
INVITE sip:x@172.30.1.20:5061;transport=tls SIP/2.0
Call-ID: abc
CSeq: 1 INVITE
To: <sip:x@172.30.1.20>

[2026-12-06 21:05:00.340] VERBOSE[139][C-00000001] pbx.c: Executing [x@from-wa:1] NoOp("PJSIP/wa-sdes-00000000", "")
[2026-12-06 21:05:00.400] VERBOSE[40] res_pjsip_logger.c: <--- Transmitting SIP response (10 bytes) to TLS:172.30.1.10:44659 --->
SIP/2.0 488 Not Acceptable Here
Call-ID: abc
CSeq: 1 INVITE
To: <sip:x@172.30.1.20>;tag=9

"""


def test_pjsip_log_parser_reads_direction_time_and_transport():
    from sipdiag.adapters.asterisk import sip_from_pjsip_log, subnet_matcher
    msgs = sip_from_pjsip_log(LOG, subnet_matcher(["172.30.1.20", "172.30.2.20"]))
    assert [m.method or m.status for m in msgs] == ["INVITE", 488]
    assert msgs[0].from_sbc is False and msgs[1].from_sbc is True
    assert msgs[0].dst == "172.30.1.20:0" and msgs[0].transport == "tls"
    assert abs(msgs[1].ts - msgs[0].ts - 0.066) < 1e-6


def test_tls_run_takes_sip_from_the_log_only():
    rec = _run("tls_healthy_sdes")
    assert {l.role for l in rec.legs} == {"external", "internal"}
    assert all(any("SBC log" in n for n in l.notes) for l in rec.legs)


# ------------------------------------------------------------------ proxy SBC: one Call-ID on both sides

def test_proxy_sbc_splits_one_call_id_into_two_legs():
    rec = _run("s2_healthy_dtls")
    assert [l.role for l in rec.legs] == ["external", "internal"]
    assert rec.legs[0].call_id == rec.legs[1].call_id
    v = classify(rec, CFG)
    assert v.cause == "healthy"


def test_two_faults_reports_both():
    rec = _run("two_faults")
    v = classify(rec, CFG)
    assert v.cause == "payload_type_mismatch"
    assert ("blocked_rtp", "firewall") in {(s.cause, s.sub_reason) for s in v.streams}


# ------------------------------------------------------------------ vendor CDR and log adapters (public formats)

EX = ROOT / "examples"


def _cdr(fmt, *files, **kw):
    from sipdiag.adapters import cdr
    files = [str(EX / "cdr" / f) for f in files]
    return {"freeswitch": cdr.freeswitch_xml_cdrs, "audiocodes": cdr.audiocodes_cdrs,
            "oracle": cdr.oracle_cdrs}[fmt](files, **kw) if fmt != "ribbon" else \
        cdr.ribbon_cdrs(files, str(EX / "field_maps" / "ribbon_sbc_core.json"))


def test_freeswitch_cdr_pairs_legs_and_finds_no_media():
    recs = _cdr("freeswitch", "freeswitch_cdr.xml")
    assert len(recs) == 1 and [l.role for l in recs[0].legs] == ["external", "internal"]
    v = classify(recs[0], CFG)
    assert (v.cause, v.sub_reason, v.leg, v.direction) == ("blocked_rtp", "no_media", "external", "in")


def test_audiocodes_cdr_sessions():
    recs = {r.call_id: r for r in _cdr("audiocodes", "audiocodes_syslog.txt")}
    assert classify(recs["ac-ext-1@203.0.113.5"], CFG).sub_reason == "no_media"
    v = classify(recs["ac-ext-2@203.0.113.5"], CFG)
    assert v.cause == "insufficient_data" and v.sub_reason == "negotiation_unknown"   # 488, no settings audit


def test_oracle_cdr_loss_and_inferred_488():
    recs = {r.call_id: r for r in _cdr("oracle", "oracle_radius_detail.txt")}
    v = classify(recs["or-ext-1@203.0.113.5"], CFG)
    assert (v.cause, v.direction) == ("packet_loss", "in")
    assert recs["or-ext-2@203.0.113.5"].legs[0].final_status == 488


def test_ribbon_cdr_with_field_map_never_calls_counters_healthy():
    recs = {r.call_id: r for r in _cdr("ribbon", "ribbon_stop.csv")}
    assert classify(recs["rb-ext-1@203.0.113.5"], CFG).sub_reason == "partial_checks"
    assert classify(recs["rb-ext-2@203.0.113.5"], CFG).cause == "blocked_rtp"


def test_freeswitch_siptrace_gives_488_with_warning():
    from sipdiag.adapters import cdr
    from sipdiag.adapters.asterisk import subnet_matcher
    msgs = cdr.sip_from_freeswitch_log((EX / "cdr" / "freeswitch_siptrace.log").read_text(), subnet_matcher(["198.51.100.20"]))
    assert [m.method or m.status for m in msgs] == ["INVITE", 488] and msgs[0].transport == "tls"
    recs = cdr.records_from_sip(msgs, ["198.51.100.20"])
    assert classify(recs[0], CFG).cause == "unsupported_codec"


def test_ui_analyse_detects_formats_and_diagnoses():
    from sipdiag.ui import analyse, detect
    run = ROOT / "lab" / "runs" / "fw_in"
    if not (run / "sbc.pcap").exists():
        pytest.skip("lab run fw_in not present")
    res = analyse([{"name": "sbc.pcap", "data": (run / "sbc.pcap").read_bytes()},
                   {"name": "caller.pcap", "data": (run / "caller.pcap").read_bytes()}], {"channel": "whatsapp"})
    assert [(c["cause"], c["sub_reason"]) for c in res["calls"]] == [("blocked_rtp", "firewall")]
    assert "inline:" not in json.dumps(res).replace("inline:REDACTED", "")
    assert detect("x", (EX / "cdr" / "oracle_radius_detail.txt").read_bytes()) == "oracle"
    assert detect("x", (EX / "cdr" / "audiocodes_syslog.txt").read_bytes()) == "audiocodes"
