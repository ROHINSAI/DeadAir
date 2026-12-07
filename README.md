# NET-01: telling apart the causes of dead air and SIP 488

Calls from WhatsApp and SIP connect but carry no audio, or fail with 488, and duration-only
analytics cannot say why. This repo has two parts:

- **`lab/`**: a Docker copy of the call path (WhatsApp-side caller, SIP proxy, SBC, agent) that runs a
  healthy call and switches on one fault at a time. It is the "no call data" plan (Approach 2 of that doc).
- **`sipdiag/`**: a tool that turns call data into one **call record** and gives each call a cause with
  evidence, following the layered order of the "call data" doc (Approach 1), plus the cluster report
  (Approach 3). The lab calls are its regression tests.

```
source (lab captures, SBC counters/logs, tshark, CDR...)  --adapter-->  CallRecord (JSON)  --rules-->  verdict
```

The rules read only the record, so real data needs a new adapter, not new rules.

## Quick start (Mac or Linux, Docker Desktop / Docker Engine with compose v2)

```bash
cd lab
docker compose build           # one image: Asterisk 20, Kamailio 5.7, rtpengine, SIPp 3.7, tshark (Ubuntu 24.04)
docker compose up -d
python3 run_lab.py             # all 34 scenarios, about 16 minutes; or: python3 run_lab.py fw_in badkey
cd ..
python3 -m sipdiag lab lab/runs/* --check      # verdict per call, compared with the known cause
python3 -m pytest -q tests                     # every lab call + unit and missing-data tests
```

Needs Python 3.10+ and the `cryptography` package (only for checking SDES-SRTP tags), plus `pytest` for the tests.

## Lab scenarios and what the tool says

All of them match on the runs in `lab/runs/`, from a clean rerun of the whole lab (`jitter` needs a
kernel with netem, such as Docker Desktop's; elsewhere it is skipped).

| Scenario | What is switched on | Verdict |
|---|---|---|
| healthy_sdes | Opus over SDES-SRTP to the SBC, G.711 to the agent | healthy |
| healthy_dtls | Opus over DTLS-SRTP + ICE (WhatsApp default) | healthy |
| codec | Opus-only offer to a G.711-only profile | unsupported_codec (488) |
| profile | RTP/SAVP offer to a plain-RTP profile | encryption_profile_mismatch (488) |
| fw_in | firewall drops RTP into the SBC | blocked_rtp / firewall, external in |
| fw_both | firewall drops RTP both ways | blocked_rtp / firewall, both streams |
| nat | caller advertises 192.168.77.10, SBC latching off | blocked_rtp / private_address, external out |
| silent | SBC answers and waits, caller sends nothing | blocked_rtp / nobody_sent (Meta's "business sends first") |
| badkey | proxy changes the caller's a=crypto key | srtp_key_mismatch / sdes_auth_failure, "a device between them changed the key" |
| badfp | proxy changes the caller's a=fingerprint | srtp_key_mismatch / dtls_fingerprint |
| badsetup | proxy makes both sides DTLS-passive | srtp_key_mismatch / dtls_handshake |
| ptype | negotiates PCMU (PT 0), sends PT 8 | payload_type_mismatch |
| loss | 8 % random loss each way | packet_loss |
| hold | re-INVITE with a=inactive, never resumed | media_direction / hold |
| reinvite | re-INVITE moves caller media to a dead port | reinvite_media_loss (ICMP unreachable comes back) |
| **Messier faults** | | |
| partial_loss | 50 % loss into the SBC from 3 s to 7 s only | packet_loss, external in |
| late_oneway | SBC -> caller blocked for the first 7 s, then opens | blocked_rtp / late_start, external out |
| jitter | netem 80 ms +/- 60 ms on the SBC's WhatsApp-side egress | packet_loss / jitter |
| nat_rebind | caller's NAT moves its RTP to a new port at 6 s; SBC has strictrtp=yes | blocked_rtp / nat_rebinding, external in (also: SBC -> caller lost) |
| two_faults | PT 8 instead of PT 0, and SBC -> caller blocked | payload_type_mismatch, also blocked_rtp / firewall |
| **SIP over TLS** (SIP read from the SBC log, not the capture) | | |
| tls_healthy_sdes | SDES-SRTP call, SIP over TLS on port 5061 | healthy |
| tls_codec | G.722-only offer over TLS | unsupported_codec (488) |
| tls_fw_in | fw_in, SIP over TLS | blocked_rtp / firewall, external in |
| tls_badkey | proxy changes the a=crypto key, then SIP over TLS to the SBC | srtp_key_mismatch / sdes_auth_failure |
| tls_badfp | proxy changes the a=fingerprint, then SIP over TLS to the SBC | srtp_key_mismatch / dtls_fingerprint |
| **SBC #2: Kamailio + rtpengine** (a proxy: one Call-ID on both legs) | | |
| s2_healthy_dtls | DTLS-SRTP + ICE to the SBC, plain RTP to the agent | healthy |
| s2_badfp | changed a=fingerprint | srtp_key_mismatch / dtls_fingerprint |
| s2_codec_port0 | Opus-only offer; the agent answers **200 OK with m=audio 0** instead of 488 | unsupported_codec, internal leg |
| **More causes** | | |
| dtmf_off | SBC profile has RFC 4733 DTMF off, so its answer drops telephone-event | dtmf / not_negotiated |
| dtmf_pt | digits sent as RFC 4733 events on PT 96 while the SDP maps telephone-event to 101 | dtmf / event_pt_mismatch |
| rtcp_only | firewall into the SBC drops even (RTP) ports, lets odd (RTCP) ports through | blocked_rtp / rtcp_only |
| early_blocked | SBC plays 4 s of early media after 183; the caller's firewall opens only at 200 OK | early_media / blocked_before_answer |
| srtp_roc | SDES-SRTP sender keeps its rollover counter at 0 when the sequence number wraps at ~5 s | srtp_key_mismatch / roc_drift (failures from 4.7 s) |
| srtp_rekey | re-INVITE at 5 s gives a new a=crypto key; the sender keeps the old one | srtp_key_mismatch / rekey_not_applied |

### What the lab showed about this equipment (Asterisk 20 as the SBC)

These are the kind of findings the lab exists for: the product does not do what the standards predict.

- **badfp**: the fingerprint did not match the certificate, but Asterisk kept the media up. RFC 5763 says
  it must tear it down. The tool still labels it `srtp_key_mismatch / dtls_fingerprint` and notes that the
  SBC did not enforce it. A real WhatsApp side would.
- **badsetup**: no DTLS handshake ever ran, yet RTP flowed both ways. Asterisk sends and accepts media
  without DTLS-SRTP keys in this state. WhatsApp would drop it, so the call would be silent there.
- **codec / profile**: Asterisk answers 488 **without a Warning header**, so only the SDP comparison
  against the settings-audit table (`lab/conf/capabilities.json`) can tell codec from profile. This is
  why the rules don't depend on Warning headers.
- **s2_badfp**: rtpengine also kept media up with a fingerprint that did not match. Neither SBC enforced
  RFC 5763 with its default settings, so the tool's own certificate check is what catches this.
- **s2_codec_port0**: the agent refused the codec with 200 OK and `m=audio 0`, and the proxy passed that
  back to the caller. Analytics that only look for 488 count this as an answered call. The tool treats a
  port-0 answer as a negotiation failure.
- **nat_rebind**: with strictrtp=yes, Asterisk kept dropping the caller's packets from the new port for the
  rest of the call, with no log line. Packets kept arriving; only the agent-side counter shows the drop.
- **fw_in / badkey / ptype**: the SBC sends nothing to the agent when the external leg is broken. The tool
  marks those agent-leg labels as consequences, and the call's cause stays on the external leg.

### How the lab differs from production

- Most scenarios run SIP over UDP so captures show it. The `tls_*` scenarios run it over TLS, as WhatsApp
  does, and the tool reads SIP from the SBC's log (Asterisk `res_pjsip_logger`) instead. Three of them go
  from the caller straight to the SBC. `tls_badkey` and `tls_badfp` pass through the tampering proxy first.
  Kamailio 5.7's own TLS client fails the handshake with OpenSSL 3, so the proxy hands those calls over TCP
  to a small relay beside it (`lab/conf/kamailio/tls_relay.py`), which carries them to the SBC over TLS.
- When the settings audit is missing, a 488 whose offer could be refused for its codec or for its security
  profile is reported as `insufficient_data / negotiation_unknown` rather than a guess.
- The firewall is iptables in the receiving container's INPUT chain, and captures use NFLOG after it. So
  each capture shows what got past the firewall, the same view as a capture behind an edge firewall.
- Loss uses iptables `statistic` instead of netem, because netem is missing in some kernels. netem works
  too where the kernel has `sch_netem`.
- There is no Meta ICE-lite peer, and Asterisk does full ICE on both ends. Test calls on the real path
  (Approach 3 of the no-data doc) cover that.
- It was built on Linux with Docker Engine 29. The first 15 scenarios, and later 28 of them, were also
  run on a Mac with Docker Desktop. The second Mac run found a real bug (an ICMP "port closed" at hangup
  hid media that had already arrived); after the fix all 28 matched. A third Mac run of all 34
  scenarios (including jitter, which needs netem) matched 34 of 34, with 109 tests passing. `run_lab.py` checks first and stops with a clear
  message if the lab is down or the kernel has no NFLOG.

Behind a TLS-inspecting proxy, build with `--build-arg APT_HTTPS_PROXY=...` and put the proxy CA in `lab/docker/extra-ca/`.

## The call record (what real data must be turned into)

`sipdiag/record.py`. One record per call, with one `Leg` per side of the SBC (`external` = WhatsApp/carrier,
`internal` = agent). A leg is one Call-ID on one side of the SBC, so both B2BUA SBCs (new Call-ID per leg,
linked by a header such as X-Orig-Call-ID) and proxy SBCs (same Call-ID on both sides) fit. Each leg has:

- signaling: final status of the INVITE that carried the call (after 401/407), Warning headers, offer/answer SDP, ACK, re-INVITEs
- `answerer_capabilities` from the settings audit, and `reachable_networks`
- `ice` and `dtls` results
- two streams seen from the SBC, `in` (far end -> SBC) and `out` (SBC -> far end). Each has `sent`
  (the sender's own count), `received`, loss, SRTP checks and failures, payload types, first and last
  packet, destination and ICMP unreachable. An optional `windows` list splits each stream at re-INVITEs.

Unknown is `null`, never `0`, so "sent nothing" and "not measured" stay different.
See `examples/records/` for the lab calls (keys redacted) and a hand-written counters-only example.

## Adapters

| Adapter | Source | Status |
|---|---|---|
| `adapters/capture.py` | pcap at the SBC (+ far end), SIP from the capture or from logs | done, used by the lab |
| `adapters/asterisk.py` | Asterisk `pjsip show channelstats` + log (SRTP auth failures, DTLS errors, and SIP from `res_pjsip_logger` when SIP is TLS) | done |
| `adapters/tshark.py` | `tshark -q -z rtp,streams` output | done |
| `adapters/lab.py` | a lab run directory (combines the three above) | done |
| JSON record | anything that emits the record format (SBC log pipeline, CDR job) | done (`sipdiag classify`) |
| `adapters/cdr.py` FreeSWITCH | XML CDRs (mod_xml_cdr) and the sofia SIP trace in freeswitch.log | done, sample in `examples/cdr/` |
| `adapters/cdr.py` AudioCodes | SBC syslog CDRs (CALL_END + MEDIA_END, default titles from the Mediant manual) | done, sample in `examples/cdr/` |
| `adapters/cdr.py` Oracle SBC | RADIUS Stop records (FreeRADIUS detail files, or CSV with Acme-* names as the header) | done, sample in `examples/cdr/` |
| `adapters/cdr.py` Ribbon SBC Core | positional CSV CDRs through a field map you fill from your release's field list | template in `examples/field_maps/` |
| your SBC / CDR | write one function that fills the record | for anything else |

The vendor samples in `examples/cdr/` are written by hand from the vendors' public field descriptions,
not taken from real devices, so check the first real export against them. CDRs carry counts but no
payload types or SRTP checks, so a call whose counts look fine comes out as `insufficient_data /
partial_checks`, never `healthy`. Ribbon's CDR field reference needs a Ribbon login, so that adapter
reads a field map (column number per field) instead of guessing positions.

## Rules and config

`sipdiag/rules.py` runs the order from the call-data doc. Setup comes first. Then, for each leg
(external first) and each stream: ICE, DTLS, direction, packets arrived, SRTP auth, payload type,
media stopped early (hold / re-INVITE / timeout), loss and jitter, then early media and DTMF (these
leave the answered call's audio working, so they rank last). SRTP is checked with the rollover counter
the sequence numbers imply and the key in force after each re-INVITE, so a ROC that did not advance or
a re-key that was never applied is told apart from a wrong key. A record too malformed to read gives
`insufficient_data / malformed_record`, never a crash. Each stream gets a label, and the call
takes the first one. Thresholds live in `sipdiag/default_config.json`. Override them with
`--config my.json`. Set `loss_pct_threshold` from your own healthy calls.

## Commands

```bash
python3 -m sipdiag lab lab/runs/* [--check] [--json]
python3 -m sipdiag classify records.json|records.jsonl [--report]   # report: causes, hot spots by tag, 20 s / 32 s spikes
python3 -m sipdiag capture --sbc-pcap sbc.pcap --sbc-external-ip 203.0.113.20 --sbc-internal-ip 10.0.0.5 [--far-pcap ...] [--emit-record]
python3 -m sipdiag cdr --format freeswitch|freeswitch-log|audiocodes|oracle|ribbon FILES [--field-map ...] [--sbc-ip ...]
python3 -m sipdiag redact records.json        # strip a=crypto keys before storing
python3 -m sipdiag ui [--port 8765]           # local web page: drop in pcaps, logs, CDRs or records
```

Every command also takes `--csv calls.csv` (one row per call) and `--html report.html` (summary,
causes, hot spots and every call with its evidence, in one self-contained page).

### The UI

`python3 -m sipdiag ui`, then open http://127.0.0.1:8765. Drop in the SBC capture (first .pcap), the
far-end capture (second .pcap, optional), an Asterisk or FreeSWITCH SIP log (for SIP over TLS), vendor
CDRs, or JSON records. It guesses the SBC's addresses from the SIP if you leave them empty and says so.
It listens on 127.0.0.1 only, and files go to a temporary folder that is removed after each request.

### Tests

`python3 -m pytest -q tests`: every lab call, unit tests, missing-data tests, vendor adapters, and
`tests/test_robustness.py` (fuzzed SDP, SIP, records and captures; 47-minute SRTP calls across two
sequence wraps; a one-hour call through the whole pipeline). `SIPDIAG_FUZZ_N=5000` runs more fuzz cases.
