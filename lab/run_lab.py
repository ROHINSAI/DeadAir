#!/usr/bin/env python3
"""Run the NET-01 lab: one healthy call per media mode, then one fault at a time.

    python3 run_lab.py              # every scenario
    python3 run_lab.py fw_in badkey # just these

Each run writes lab/runs/<scenario>/ with:
    sbc.pcap         what the SBC sent and received on both legs, past the firewall (NFLOG capture)
    caller.pcap      the same for the WhatsApp-side caller (the far end's own view)
    sbc_stats.txt    the SBC's own per-stream counters (pjsip show channelstats), near the end of the call
    caller_stats.txt the caller's counters (Asterisk-driven scenarios only)
    sbc.log          the SBC's log lines for this call (SRTP / DTLS errors show up here)
    sbc_rtp_streams.txt  `tshark -z rtp,streams` on sbc.pcap
    meta.json    scenario, the expected cause, and where the capture points are
Needs: Docker with compose v2. Start the lab first with `docker compose up -d`.
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUNS = HERE / "runs"
CALL_SECONDS = 12

# scenario -> (how the call is placed, expected cause, expected direction / sub-reason, what is switched on)
SCENARIOS = {
    "healthy_sdes": ("ast:kam-sdes", "healthy", None, "Opus over SDES-SRTP on the WhatsApp leg, G.711 to the agent"),
    "healthy_dtls": ("ast:kam-dtls", "healthy", None, "Opus over DTLS-SRTP + ICE (WhatsApp default)"),
    "codec": ("sipp:offer:opus_plain", "unsupported_codec", None, "Opus-only offer to an SBC profile that accepts G.711 only"),
    "profile": ("sipp:offer:g711_sdes", "encryption_profile_mismatch", None, "RTP/SAVP (SDES) offer to an SBC profile with encryption off"),
    "fw_in": ("ast:kam-sdes", "blocked_rtp", "firewall", "Firewall drops RTP from the WhatsApp side to the SBC"),
    "fw_both": ("ast:kam-sdes", "blocked_rtp", "firewall", "Firewall drops RTP in both directions"),
    "nat": ("ast:kam-nat", "blocked_rtp", "private_address", "Caller advertises 192.168.77.10 in c=, SBC latching off"),
    "silent": ("sipp:call:silent", "blocked_rtp", "nobody_sent", "SBC answers and waits; caller sends nothing"),
    "badkey": ("ast:kam-sdes", "srtp_key_mismatch", "sdes_auth_failure", "Proxy changes the caller's a=crypto key"),
    "badfp": ("ast:kam-dtls", "srtp_key_mismatch", "dtls_fingerprint", "Proxy changes the caller's a=fingerprint"),
    "badsetup": ("ast:kam-dtls", "srtp_key_mismatch", "dtls_handshake", "Proxy makes both sides DTLS-passive, so no handshake starts"),
    "ptype": ("sipp:call:ptype", "payload_type_mismatch", None, "Negotiates PCMU (PT 0) but sends PT 8"),
    "loss": ("ast:kam-sdes", "packet_loss", None, "8% random packet loss each way"),
    "hold": ("sipp:call:hold", "media_direction", None, "re-INVITE with a=inactive that is never taken back"),
    "reinvite": ("sipp:call:reinvite", "reinvite_media_loss", None, "re-INVITE moves caller media to a port nobody listens on"),
    # ---- messier faults
    "partial_loss": ("ast:kam-sdes", "packet_loss", None, "50% loss into the SBC from 3 s to 7 s only"),
    "late_oneway": ("ast:kam-sdes", "blocked_rtp", "late_start", "SBC -> caller blocked for the first 7 s, then opens"),
    "jitter": ("ast:kam-sdes", "packet_loss", "jitter", "netem delay 80 ms +/- 60 ms on the SBC's WhatsApp-side egress"),
    "nat_rebind": ("ast:kam-sdes", "blocked_rtp", "nat_rebinding", "caller's NAT changes source port at 6 s; SBC has strictrtp=yes"),
    "two_faults": ("sipp:call:ptype", "payload_type_mismatch", None, "PT 8 instead of PT 0, and SBC -> caller RTP blocked"),
    # ---- more causes
    "dtmf_off": ("ast:kam-sdes", "dtmf", "not_negotiated", "SBC profile has RFC 4733 DTMF off: the answer drops telephone-event"),
    "dtmf_pt": ("sipp:pcap:dtmf_pt", "dtmf", "event_pt_mismatch", "digits sent as events on PT 96; the SDP maps telephone-event to 101"),
    "rtcp_only": ("ast:kam-sdes", "blocked_rtp", "rtcp_only", "firewall into the SBC drops even (RTP) ports and lets odd (RTCP) ports through"),
    "early_blocked": ("ast:kam-sdes", "early_media", "blocked_before_answer", "SBC plays 4 s of early media after 183; caller's firewall opens only at 200 OK"),
    "srtp_roc": ("sipp:pcap:srtp_roc", "srtp_key_mismatch", "roc_drift", "SDES-SRTP sender does not advance its ROC when the sequence number wraps at ~5 s"),
    "srtp_rekey": ("sipp:pcap:srtp_rekey", "srtp_key_mismatch", "rekey_not_applied", "re-INVITE at 5 s gives a new a=crypto key; the sender keeps the old one"),
    # ---- SIP over TLS (WhatsApp's transport): SIP must come from the SBC log
    "tls_healthy_sdes": ("ast:sbc-tls", "healthy", None, "SDES-SRTP call, SIP over TLS straight to the SBC"),
    "tls_codec": ("ast:sbc-tls-g722", "unsupported_codec", None, "G.722-only offer over TLS; the SBC answers 488"),
    "tls_fw_in": ("ast:sbc-tls", "blocked_rtp", "firewall", "fw_in with SIP over TLS straight to the SBC"),
    "tls_badkey": ("ast:kam-sdes", "srtp_key_mismatch", "sdes_auth_failure", "badkey: the proxy changes the a=crypto key, then SIP goes over TLS to the SBC"),
    "tls_badfp": ("ast:kam-dtls", "srtp_key_mismatch", "dtls_fingerprint", "badfp: the proxy changes the a=fingerprint, then SIP goes over TLS to the SBC"),
    # ---- SBC #2: Kamailio + rtpengine (same Call-ID on both legs), agent2 answers port 0
    "s2_healthy_dtls": ("ast:kam-dtls", "healthy", None, "DTLS-SRTP + ICE through Kamailio + rtpengine, plain RTP to the agent"),
    "s2_badfp": ("ast:kam-dtls", "srtp_key_mismatch", "dtls_fingerprint", "changed a=fingerprint through rtpengine"),
    "s2_codec_port0": ("sipp:offer:opus_plain", "unsupported_codec", None, "Opus-only offer; the agent answers 200 OK with m=audio 0"),
}

# Expected secondary labels, for scenarios with more than one fault
ALSO = {"two_faults": [("blocked_rtp", "firewall")],
        "nat_rebind": [("blocked_rtp", "media_stopped")]}  # the old NAT mapping is gone, so SBC -> caller is lost too


def base_name(name):
    for pre in ("tls_", "s2_"):
        if name.startswith(pre):
            return name[len(pre):]
    return name


def sbc_of(name):
    return ("sbc2", "172.30.1.21", "172.30.2.21") if name.startswith("s2_") else ("sbc", "172.30.1.20", "172.30.2.20")

OFFERS = {
    # Copied in shape from Meta's sample INVITE (Opus + telephone-event), plain RTP to isolate the codec.
    "opus_plain": "m=audio [media_port] RTP/AVP 111 126\r\na=rtpmap:111 opus/48000/2\r\na=fmtp:111 useinbandfec=1\r\na=rtpmap:126 telephone-event/8000\r\na=sendrecv\r\n",
    # G.711 is fine, but the profile is SDES-SRTP.
    "g711_sdes": "m=audio [media_port] RTP/SAVP 0 101\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\na=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz\r\na=sendrecv\r\n",
}


def sh(*args, check=True, capture=False):
    r = subprocess.run(list(args), cwd=HERE, text=True, capture_output=capture)
    if check and r.returncode != 0:
        raise SystemExit(f"command failed: {' '.join(args)}\n{r.stderr if capture else ''}")
    return r.stdout if capture else r.returncode


def dc_exec(svc, cmd, detach=False, check=True, capture=False):
    args = ["docker", "compose", "exec", "-T"] + (["-d"] if detach else []) + [svc, "bash", "-c", cmd]
    return sh(*args, check=check, capture=capture)


def wan_if(svc, ip):
    out = dc_exec(svc, "ip -o -4 addr show", capture=True)
    for line in out.splitlines():
        if f"{ip}/" in line:
            return line.split()[1].split("@")[0]
    raise SystemExit(f"no interface with {ip} in {svc}")


HOSTS = {"sbc": "172.30.1.20", "caller": "172.30.1.10", "sipp": "172.30.1.11"}
RTP_PORTS = "10000:10999"


def reset_host(svc):
    dc_exec(svc, "pkill tcpdump; iptables -F INPUT; iptables -F OUTPUT; true", check=False)


def start_capture(svc, path):
    """NFLOG at the end of INPUT/OUTPUT: the capture shows only what got past the firewall rules."""
    dc_exec(svc, "iptables -A INPUT ! -i lo -j NFLOG --nflog-group 5 --nflog-threshold 1; iptables -A OUTPUT ! -o lo -j NFLOG --nflog-group 5 --nflog-threshold 1")
    dc_exec(svc, f"tcpdump -i nflog:5 -U -s 0 -w {path} 2>/dev/null", detach=True)


def has_netem():
    rc = dc_exec("sbc", "tc qdisc add dev lo root netem delay 1ms 2>/dev/null && tc qdisc del dev lo root", check=False)
    return rc == 0


def reset_extra():
    """Undo what the messier faults change outside INPUT/OUTPUT."""
    sbc_if = wan_if("sbc", HOSTS["sbc"])
    dc_exec("sbc", f"tc qdisc del dev {sbc_if} root 2>/dev/null; "
                   "grep -q '^strictrtp=no' /etc/asterisk/rtp.conf || "
                   "(sed -i 's/^strictrtp=.*/strictrtp=no/' /etc/asterisk/rtp.conf && asterisk -rx 'module reload res_rtp_asterisk.so' >/dev/null); true",
            check=False)
    for svc in ("caller", "sipp"):
        dc_exec(svc, "iptables -t nat -F POSTROUTING; iptables -t raw -F PREROUTING; true", check=False)


def timed_actions(name, far):
    """(seconds after the call is placed, service, command) for faults that change during the call."""
    sbc_if = wan_if("sbc", HOSTS["sbc"])
    if name == "partial_loss":
        rule = f"INPUT -i {sbc_if} -p udp --dport {RTP_PORTS} -m statistic --mode random --probability 0.5 -j DROP"
        return [(3, "sbc", f"iptables -I {rule}"), (7, "sbc", f"iptables -D {rule}")]
    if name == "early_blocked":  # 200 OK comes ~4.1 s after the INVITE (4 s of early media)
        return [(4.6, far, f"iptables -D INPUT -p udp -s {HOSTS['sbc']} --sport {RTP_PORTS} -j DROP")]
    if name == "late_oneway":
        return [(7, far, f"iptables -D INPUT -p udp -s {HOSTS['sbc']} --sport {RTP_PORTS} -j DROP")]
    if name == "nat_rebind":
        # The caller's NAT gives its RTP a new public port (40000-40999). Like a real NAT, it then
        # drops what still arrives for the old mapping: SBC packets not aimed at the new range are
        # dropped in the raw table, before conntrack, so they cannot re-open the old mapping.
        return [(6, "caller", f"iptables -t nat -A POSTROUTING -p udp -d {HOSTS['sbc']} --sport {RTP_PORTS} "
                              f"-j SNAT --to-source {HOSTS['caller']}:40000-40999 && "
                              f"iptables -t raw -I PREROUTING 1 -p udp -s {HOSTS['sbc']} --sport {RTP_PORTS} "
                              f"! --dport 40000:40999 -j DROP && "
                              f"conntrack -D -p udp -s {HOSTS['caller']} -d {HOSTS['sbc']} >/dev/null 2>&1; "
                              f"conntrack -D -p udp -s {HOSTS['sbc']} -d {HOSTS['caller']} >/dev/null 2>&1; true")]
    return []


def apply_fault(name, far):
    name = base_name(name)
    sbc_if = wan_if("sbc", HOSTS["sbc"])
    if name == "late_oneway" or name == "two_faults":  # SBC -> caller blocked (until a timed action opens it)
        dc_exec(far, f"iptables -I INPUT 1 -p udp -s {HOSTS['sbc']} --sport {RTP_PORTS} -j DROP")
    if name == "jitter":
        dc_exec("sbc", f"tc qdisc add dev {sbc_if} root netem delay 80ms 60ms distribution normal")
    if name == "nat_rebind":
        dc_exec("sbc", "sed -i 's/^strictrtp=.*/strictrtp=yes/' /etc/asterisk/rtp.conf && asterisk -rx 'module reload res_rtp_asterisk.so' >/dev/null")
    if name == "rtcp_only":  # even destination ports (RTP) dropped, odd (RTCP) pass
        dc_exec("sbc", f"iptables -I INPUT 1 -i {sbc_if} -p udp --dport {RTP_PORTS} -m u32 --u32 '0>>22&0x3C@0&0x1=0' -j DROP")
    if name == "early_blocked":  # caller's firewall drops SBC media until the timed action opens it at 200 OK
        dc_exec(far, f"iptables -I INPUT 1 -p udp -s {HOSTS['sbc']} --sport {RTP_PORTS} -j DROP")
    if name in ("fw_in", "fw_both"):  # WhatsApp side -> SBC RTP dropped
        dc_exec("sbc", f"iptables -I INPUT 1 -i {sbc_if} -p udp --dport {RTP_PORTS} -j DROP")
    if name == "fw_both":  # SBC -> WhatsApp side RTP dropped as well
        dc_exec(far, f"iptables -I INPUT 1 -p udp -s {HOSTS['sbc']} --sport {RTP_PORTS} -j DROP")
    if name == "loss":  # 8 % random loss each way (netem works too where the kernel has sch_netem)
        dc_exec("sbc", f"iptables -I INPUT 1 -i {sbc_if} -p udp --dport {RTP_PORTS} -m statistic --mode random --probability 0.08 -j DROP")
        dc_exec(far, f"iptables -I INPUT 1 -p udp -s {HOSTS['sbc']} --sport {RTP_PORTS} -m statistic --mode random --probability 0.08 -j DROP")


def channel_stats(svc, path):
    dc_exec(svc, f"asterisk -rx 'pjsip show channelstats' > {path}", check=False)


SIPP_HEAD = """<?xml version="1.0" encoding="ISO-8859-1" ?>
<scenario name="{name}">
"""

INVITE = """  <send retrans="500">
    <![CDATA[
INVITE sip:[service]@[remote_ip]:[remote_port] SIP/2.0
Via: SIP/2.0/[transport] [local_ip]:[local_port];branch=[branch]
From: "WhatsApp" <sip:caller@[local_ip]:[local_port]>;tag=[pid]SIPpTag00[call_number]
To: <sip:[service]@[remote_ip]:[remote_port]>
Call-ID: [call_id]
CSeq: 1 INVITE
Contact: <sip:caller@[local_ip]:[local_port]>
Max-Forwards: 70
Content-Type: application/sdp
Content-Length: [len]

v=0
o=- 1 1 IN IP4 [local_ip]
s=-
c=IN IP4 [local_ip]
t=0 0
{media}
    ]]>
  </send>
"""

ACK_ERR = """  <send>
    <![CDATA[
ACK sip:[service]@[remote_ip]:[remote_port] SIP/2.0
Via: SIP/2.0/[transport] [local_ip]:[local_port];branch=[branch-1]
From: "WhatsApp" <sip:caller@[local_ip]:[local_port]>;tag=[pid]SIPpTag00[call_number]
[last_To:]
Call-ID: [call_id]
CSeq: 1 ACK
Max-Forwards: 70
Content-Length: 0

    ]]>
  </send>
"""

IN_DIALOG = """  <send{retrans}>
    <![CDATA[
{method} [next_url] SIP/2.0
Via: SIP/2.0/[transport] [local_ip]:[local_port];branch=[branch]
From: "WhatsApp" <sip:caller@[local_ip]:[local_port]>;tag=[pid]SIPpTag00[call_number]
To: <sip:[service]@[remote_ip]:[remote_port]>[peer_tag_param]
[routes]
Call-ID: [call_id]
CSeq: {cseq} {cseq_method}
Contact: <sip:caller@[local_ip]:[local_port]>
Max-Forwards: 70
{body}
    ]]>
  </send>
"""


def _body(media):
    if not media:
        return "Content-Length: 0\n"
    return ("Content-Type: application/sdp\nContent-Length: [len]\n\nv=0\no=- 1 2 IN IP4 [local_ip]\ns=-\n"
            "c=IN IP4 [local_ip]\nt=0 0\n" + media)


def sipp_offer_scenario(offer):
    media = OFFERS[offer].replace("[media_port]", "[media_port]").replace("\r\n", "\n")
    return (SIPP_HEAD.format(name="offer") + INVITE.format(media=media)
            + '  <recv response="100" optional="true"/>\n'
            + '  <recv response="488" optional="true" next="ack"/>\n'
            + '  <recv response="606" optional="true" next="ack"/>\n'
            + '  <recv response="415" optional="true" next="ack"/>\n'
            + '  <recv response="200" rrs="true" next="ok"/>\n'
            + '  <label id="ack"/>\n' + ACK_ERR + '  <nop next="end"/>\n'
            + '  <label id="ok"/>\n'
            + IN_DIALOG.format(retrans="", method="ACK", cseq=1, cseq_method="ACK", body=_body(None))
            + '  <pause milliseconds="2000"/>\n'
            + IN_DIALOG.format(retrans=' retrans="500"', method="BYE", cseq=2, cseq_method="BYE", body=_body(None))
            + '  <recv response="200" crlf="true"/>\n'
            + '  <label id="end"/>\n</scenario>\n')


def sipp_call_scenario(kind):
    pcmu = "m=audio [rtpstream_audio_port] RTP/AVP 0 101\na=rtpmap:0 PCMU/8000\na=rtpmap:101 telephone-event/8000\na=sendrecv\n"
    pt = 8 if kind in ("ptype", "two_faults") else 0
    x = SIPP_HEAD.format(name=kind) + INVITE.format(media=pcmu)
    x += '  <recv response="100" optional="true"/>\n  <recv response="180" optional="true"/>\n'
    x += '  <recv response="183" optional="true"/>\n  <recv response="200" rrs="true"/>\n'
    x += IN_DIALOG.format(retrans="", method="ACK", cseq=1, cseq_method="ACK", body=_body(None))
    if kind != "silent":
        x += f'  <nop><action><exec rtp_stream="/conf/sipp/tone-pcmu.wav,-1,{pt}"/></action></nop>\n'
    if kind in ("hold", "reinvite"):
        x += '  <pause milliseconds="5000"/>\n'
        if kind == "hold":
            media = "m=audio [rtpstream_audio_port] RTP/AVP 0 101\na=rtpmap:0 PCMU/8000\na=rtpmap:101 telephone-event/8000\na=inactive\n"
        else:
            media = "m=audio 39000 RTP/AVP 0 101\na=rtpmap:0 PCMU/8000\na=rtpmap:101 telephone-event/8000\na=sendrecv\n"
        x += IN_DIALOG.format(retrans=' retrans="500"', method="INVITE", cseq=2, cseq_method="INVITE", body=_body(media))
        x += '  <recv response="100" optional="true"/>\n  <recv response="200"/>\n'
        x += IN_DIALOG.format(retrans="", method="ACK", cseq=2, cseq_method="ACK", body=_body(None))
        if kind == "hold":
            x += '  <nop><action><exec rtp_stream="pause"/></action></nop>\n'
        x += f'  <pause milliseconds="{(CALL_SECONDS - 5) * 1000}"/>\n'
    else:
        x += f'  <pause milliseconds="{CALL_SECONDS * 1000}"/>\n'
    x += IN_DIALOG.format(retrans=' retrans="500"', method="BYE", cseq=3, cseq_method="BYE", body=_body(None))
    x += '  <recv response="200" crlf="true"/>\n</scenario>\n'
    return x


def sipp_pcap_scenario(kind):
    """SIPp call whose media is a prepared pcap (make_media.py), replayed as it is."""
    from make_media import KEY1, KEY2
    if kind == "dtmf_pt":
        media = "m=audio [media_port] RTP/AVP 0 101\na=rtpmap:0 PCMU/8000\na=rtpmap:101 telephone-event/8000\na=fmtp:101 0-16\na=sendrecv\n"
    else:
        media = ("m=audio [media_port] RTP/SAVP 0 101\na=rtpmap:0 PCMU/8000\na=rtpmap:101 telephone-event/8000\n"
                 f"a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:{KEY1}\na=sendrecv\n")
    x = SIPP_HEAD.format(name=kind) + INVITE.format(media=media)
    x += '  <recv response="100" optional="true"/>\n  <recv response="180" optional="true"/>\n'
    x += '  <recv response="183" optional="true"/>\n  <recv response="200" rrs="true"/>\n'
    x += IN_DIALOG.format(retrans="", method="ACK", cseq=1, cseq_method="ACK", body=_body(None))
    x += f'  <nop><action><exec play_pcap_audio="/runs/{kind}/media.pcap"/></action></nop>\n'
    if kind == "srtp_rekey":
        x += '  <pause milliseconds="5000"/>\n'
        x += IN_DIALOG.format(retrans=' retrans="500"', method="INVITE", cseq=2, cseq_method="INVITE",
                              body=_body(media.replace(KEY1, KEY2)))
        x += '  <recv response="100" optional="true"/>\n  <recv response="200"/>\n'
        x += IN_DIALOG.format(retrans="", method="ACK", cseq=2, cseq_method="ACK", body=_body(None))
        x += f'  <pause milliseconds="{(CALL_SECONDS - 5) * 1000}"/>\n'
    else:
        x += f'  <pause milliseconds="{CALL_SECONDS * 1000}"/>\n'
    x += IN_DIALOG.format(retrans=' retrans="500"', method="BYE", cseq=3, cseq_method="BYE", body=_body(None))
    x += '  <recv response="200" crlf="true"/>\n</scenario>\n'
    return x


def run(name, netem_ok=True):
    how, cause, sub, desc = SCENARIOS[name]
    base = base_name(name)
    if base == "jitter" and not netem_ok:
        print(f"{name:<16} SKIPPED (this Docker kernel has no sch_netem)")
        return
    out = RUNS / name
    out.mkdir(parents=True, exist_ok=True)
    for f in out.glob("*"):
        f.unlink()
    sbc_svc, sbc_ext, sbc_int = sbc_of(name)
    far = "sipp" if how.startswith("sipp") else "caller"
    for svc in ("sbc", "sbc2", far):
        reset_host(svc)
    reset_extra()
    apply_fault(name, far)
    start_capture(sbc_svc, f"/runs/{name}/sbc.pcap")
    start_capture(far, f"/runs/{name}/caller.pcap")
    log_file = "/var/log/asterisk/full" if sbc_svc == "sbc" else "/var/log/rtpengine.log"
    log_start = int(dc_exec(sbc_svc, f"wc -c < {log_file} 2>/dev/null || echo 0", capture=True).strip() or 0)
    time.sleep(1.5)

    t0 = time.time()
    pending = sorted(timed_actions(base, far))

    def sleep_through(t_end):
        while pending and pending[0][0] < t_end:
            time.sleep(max(0.0, pending[0][0] - (time.time() - t0)))
            _, svc, cmd = pending.pop(0)
            dc_exec(svc, cmd, check=False)
        time.sleep(max(0.0, t_end - (time.time() - t0)))

    stats = sbc_svc == "sbc"
    if how.startswith("ast:"):
        ep = how.split(":")[1]
        dc_exec("caller", f"asterisk -rx 'channel originate PJSIP/{name}@{ep} extension s@caller-play'")
        sleep_through(CALL_SECONDS - 1)
        if stats:
            channel_stats("sbc", f"/runs/{name}/sbc_stats.txt")
        channel_stats("caller", f"/runs/{name}/caller_stats.txt")
        sleep_through(CALL_SECONDS)
        dc_exec("caller", "asterisk -rx 'channel request hangup all'")
    else:
        _, mode, arg = how.split(":")
        if mode == "pcap":
            subprocess.run([sys.executable, str(HERE / "make_media.py"), arg, str(out / "media.pcap")], check=True)
            # play_pcap_audio only sends: something must listen on SIPp's media ports, as a phone would,
            # or every packet from the SBC draws an ICMP port unreachable.
            dc_exec("sipp", "timeout 40 python3 -c \"import socket,select\n"
                            "ss=[socket.socket(2,2) for _ in (0,1)]\n"
                            "[s.bind(('172.30.1.11',20000+i)) for i,s in enumerate(ss)]\n"
                            "while True:\n [s.recv(4096) for s in select.select(ss,[],[])[0]]\"", detach=True)
            xml = sipp_pcap_scenario(arg)
        else:
            xml = sipp_offer_scenario(arg) if mode == "offer" else sipp_call_scenario(arg)
        (out / "scenario.xml").write_text(xml)
        dc_exec("sipp", f"cd /tmp && sipp 172.30.1.5:5060 -sf /runs/{name}/scenario.xml -s {name} -m 1 "
                        f"-i 172.30.1.11 -mi 172.30.1.11 -min_rtp_port 20000 -max_rtp_port 20999 "
                        f"-timeout {CALL_SECONDS + 20}s -nostdin -bg >/dev/null 2>&1", check=False)
        if mode in ("call", "pcap"):
            sleep_through(CALL_SECONDS - 1)
            if stats:
                channel_stats("sbc", f"/runs/{name}/sbc_stats.txt")
            sleep_through(CALL_SECONDS + 4)
        else:
            sleep_through(5)
    time.sleep(2)
    for svc in (sbc_svc, far):
        dc_exec(svc, "pkill -INT tcpdump; true", check=False)
    dc_exec("sipp", "pkill sipp; true", check=False)
    time.sleep(1)
    dc_exec(sbc_svc, f"tail -c +{log_start + 1} {log_file} > /runs/{name}/sbc.log", check=False)
    # Approach 2, step 2 of the call-data doc: tshark's own view of every RTP stream in the SBC capture
    dc_exec(sbc_svc, f"tshark -r /runs/{name}/sbc.pcap -d udp.port==10000-10999,rtp -d udp.port==30000-30999,rtp "
                     f"-q -z rtp,streams > /runs/{name}/sbc_rtp_streams.txt 2>/dev/null", check=False)
    for svc in (sbc_svc, far):
        reset_host(svc)
    reset_extra()
    key_exchange = "dtls" if "dtls" in how else ("sdes" if ("sdes" in how or "nat" in how) else "none")
    meta = {
        "scenario": name, "description": desc,
        "expected": {"cause": cause, "sub_reason": sub, "also": [{"cause": c, "sub_reason": r} for c, r in ALSO.get(base, [])]},
        "channel": "whatsapp",
        "sbc": {"external_ip": sbc_ext, "internal_ip": sbc_int, "product": "asterisk" if sbc_svc == "sbc" else "kamailio+rtpengine"},
        "sip_source": "sbc_log" if name.startswith("tls_") else "capture",
        "sbc_profile": "sdes" if name.startswith("tls_") else None,
        "far_end_ip": HOSTS[far],
        "reachable_networks": {"external": ["172.30.1.0/24"], "internal": ["172.30.2.0/24"]},
        "tags": {"sbc": "lab-asterisk-20" if sbc_svc == "sbc" else "lab-kamailio-rtpengine", "site": "lab",
                 "endpoint": "asterisk-agent", "key_exchange": key_exchange,
                 "sip_transport": "tls" if name.startswith("tls_") else "udp"},
    }
    (out / "meta.json").write_text(json.dumps(meta, indent=2))
    print(f"{name:<16} done  ({desc})")


def preflight():
    """Fail early, with a clear message, if the lab is not up or the kernel lacks NFLOG."""
    up = sh("docker", "compose", "ps", "--services", "--status", "running", capture=True).split()
    missing = {"kamailio", "caller", "sipp", "sbc", "agent", "sbc2", "agent2"} - set(up)
    if missing:
        raise SystemExit(f"lab not running ({', '.join(sorted(missing))} down): run `docker compose up -d` first")
    rc = dc_exec("sbc", "iptables -A OUTPUT -o lo -j NFLOG --nflog-group 9 && iptables -D OUTPUT -o lo -j NFLOG --nflog-group 9",
                 check=False)
    if rc != 0:
        raise SystemExit("the Docker kernel has no NFLOG target, which the captures need. "
                         "Docker Desktop and Linux kernels normally have it; check `docker info` for the kernel version.")


def main(argv):
    preflight()
    names = argv or list(SCENARIOS)
    for n in names:
        if n not in SCENARIOS:
            raise SystemExit(f"unknown scenario {n}; choose from {', '.join(SCENARIOS)}")
    netem_ok = has_netem()
    for n in names:
        run(n, netem_ok)


if __name__ == "__main__":
    main(sys.argv[1:])
