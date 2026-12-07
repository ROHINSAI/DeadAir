"""A small local web page: drop in captures, logs, CDRs or call records and see each call's cause.

    python3 -m sipdiag ui            # then open http://127.0.0.1:8765

Runs on your machine only (binds 127.0.0.1). Files are read in memory and a temporary folder that
is removed after each request; nothing is sent anywhere. Standard library only.
"""
from __future__ import annotations

import base64
import json
import re
import shutil
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .config import load_config
from .record import CallRecord
from .redact import redact_record
from .rules import classify

MAX_BYTES = 200 * 1024 * 1024


def detect(name: str, data: bytes) -> str:
    head = data[:4096]
    if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        return "pcap"
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        return "pcapng"
    text = head.decode("utf-8", "replace")
    if "<cdr" in text and "<variables>" in data[:200000].decode("utf-8", "replace"):
        return "freeswitch"
    if re.search(r"(recv|send) \d+ bytes (from|to) \w+/", text):
        return "freeswitch-log"
    if "res_pjsip_logger" in text or "<--- Received SIP" in text or "<--- Transmitting SIP" in text:
        return "asterisk-log"
    if "Acme-" in text:
        return "oracle"
    if "CALL_END" in text or "|SIPCallId" in text or "MEDIA_END" in text:
        return "audiocodes"
    if text.lstrip()[:1] in ("{", "["):
        return "records"
    return "unknown"


def _guess_sbc_ips(pcap: str):
    """External SBC address = where the first initial INVITE went; internal = other addresses the SBC sends INVITEs from."""
    from .adapters.capture import _sip_from_packets
    from .adapters.pcap import read_pcap
    msgs = _sip_from_packets(read_pcap(pcap), set())
    invites = [m for m in msgs if m.method == "INVITE" and not m.to_tag]
    if not invites:
        return [], []
    ext = invites[0].dst.rsplit(":", 1)[0]
    internal = sorted({m.src.rsplit(":", 1)[0] for m in invites if m.call_id != invites[0].call_id
                       and m.src.rsplit(":", 1)[0] != ext and m.dst.rsplit(":", 1)[0] != ext})
    return [ext], internal[:1]


def analyse(files: list[dict], opts: dict) -> dict:
    """files: [{name, data (bytes)}]. Returns {"calls": [verdict dicts], "notes": [...]}"""
    from .adapters import cdr
    from .adapters.asterisk import sip_from_pjsip_log, subnet_matcher
    from .adapters.capture import record_from_captures
    cfg = load_config()
    tmp = Path(tempfile.mkdtemp(prefix="sipdiag-ui-"))
    notes, records = [], []
    try:
        kinds: dict[str, list[Path]] = {}
        for f in files:
            p = tmp / re.sub(r"[^\w.-]", "_", f["name"])[:80]
            p.write_bytes(f["data"])
            k = detect(f["name"], f["data"])
            kinds.setdefault(k, []).append(p)
            notes.append(f"{f['name']}: read as {k}")
        ext = [x.strip() for x in (opts.get("sbc_external_ip") or "").split(",") if x.strip()]
        internal = [x.strip() for x in (opts.get("sbc_internal_ip") or "").split(",") if x.strip()]
        if "pcapng" in kinds:
            notes.append("pcapng is not read: save as pcap (Wireshark: File > Save As > pcap, or editcap -F pcap)")
        pcaps = kinds.get("pcap", [])
        if pcaps:
            sbc, far = pcaps[0], (pcaps[1] if len(pcaps) > 1 else None)
            if not ext:
                ext, guess_int = _guess_sbc_ips(str(sbc))
                internal = internal or guess_int
                notes.append(f"SBC addresses guessed from the SIP in the capture: external {ext or '?'}, internal {internal or '-'}"
                             " (type them in if this is wrong)")
            if ext:
                log_msgs = None
                if "asterisk-log" in kinds:
                    log_msgs = [m for p in kinds.pop("asterisk-log") for m in
                                sip_from_pjsip_log(p.read_text(errors="replace"), subnet_matcher(ext + internal))]
                    notes.append("SIP taken from the Asterisk log (for SIP over TLS)")
                records.append(record_from_captures(str(sbc), ext, internal, far_pcap=str(far) if far else None,
                                                    channel=opts.get("channel", "sip"), sip_messages=log_msgs,
                                                    sip_from_pcap=log_msgs is None))
                if far:
                    notes.append(f"{far.name} used as the far-end capture")
            else:
                notes.append("no SIP INVITE in the capture: give the SBC's external IP")
        if kinds.get("freeswitch"):
            records += cdr.freeswitch_xml_cdrs([str(p) for p in kinds["freeswitch"]])
        if kinds.get("audiocodes"):
            records += cdr.audiocodes_cdrs([str(p) for p in kinds["audiocodes"]])
        if kinds.get("oracle"):
            records += cdr.oracle_cdrs([str(p) for p in kinds["oracle"]], opts.get("external_side", "calling"))
        for k, fn in (("freeswitch-log", cdr.sip_from_freeswitch_log), ("asterisk-log", sip_from_pjsip_log)):
            if kinds.get(k):
                if not ext:
                    notes.append(f"{k}: give the SBC's external IP to tell the legs apart")
                    continue
                msgs = [m for p in kinds[k] for m in fn(p.read_text(errors="replace"), subnet_matcher(ext + internal))]
                records += cdr.records_from_sip(msgs, ext)
        for p in kinds.get("records", []):
            text = p.read_text(errors="replace")
            data = [json.loads(l) for l in text.splitlines() if l.strip()] if p.suffix == ".jsonl" else json.loads(text)
            records += [CallRecord.from_dict(d) for d in (data if isinstance(data, list) else [data])]
        for p in kinds.get("unknown", []):
            notes.append(f"{p.name}: not a format sipdiag reads (pcap, FreeSWITCH/AudioCodes/Oracle CDR, SBC log, JSON records)")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    out = []
    for r in records:
        v = classify(r, cfg).to_dict()
        v["record"] = redact_record(r).to_dict()
        out.append(v)
    return {"calls": out, "notes": notes}


PAGE = r"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>sipdiag</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{--fg:#1d1d1f;--muted:#6e6e73;--line:#e3e3e8;--bg:#fff;--card:#f7f7f9;--acc:#4a6fa5;--ok:#2e7d32;--bad:#c62828;--warn:#b26a00}
@media (prefers-color-scheme:dark){:root{--fg:#ececf0;--muted:#a0a0a8;--line:#33333a;--bg:#151518;--card:#1e1e23;--acc:#7a9cd1;--ok:#81c784;--bad:#ef9a9a;--warn:#ffb74d}}
body{font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;color:var(--fg);background:var(--bg);max-width:980px;margin:0 auto;padding:24px}
h1{font-size:22px;margin:0}.muted{color:var(--muted)}
#drop{border:2px dashed var(--line);border-radius:12px;padding:36px;text-align:center;margin:18px 0;cursor:pointer}
#drop.hover{border-color:var(--acc);background:var(--card)}
.row{display:flex;gap:12px;flex-wrap:wrap;align-items:end}.row label{display:flex;flex-direction:column;font-size:12px;color:var(--muted)}
input,select,button{font:inherit;padding:6px 8px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg)}
button{background:var(--acc);color:#fff;border:none;padding:8px 16px;cursor:pointer}button:disabled{opacity:.5}
.card{background:var(--card);border-radius:10px;padding:14px 16px;margin:12px 0}
.cause{font-size:17px;font-weight:600}.healthy{color:var(--ok)}.fault{color:var(--bad)}.unknown{color:var(--warn)}
ul{margin:6px 0 6px 18px;padding:0}pre{white-space:pre-wrap;font-size:12px;max-height:320px;overflow:auto}
#files li{list-style:none}
</style></head><body>
<h1>sipdiag</h1><div class="muted">Why did this call have no audio, or fail with 488? Drop in what you have.</div>
<div id="drop">Drop files here, or click to choose<br><span class="muted">SBC capture (.pcap), far-end capture as a second .pcap, Asterisk or FreeSWITCH SIP log,
FreeSWITCH XML CDRs, AudioCodes syslog CDRs, Oracle SBC RADIUS CDRs, or sipdiag JSON records</span></div>
<input type="file" id="pick" multiple hidden>
<ul id="files"></ul>
<div class="row">
<label>SBC external IP (WhatsApp/carrier side)<input id="ext" placeholder="guessed from the capture"></label>
<label>SBC internal IP (agent side)<input id="int" placeholder="optional"></label>
<label>Channel<select id="chan"><option value="whatsapp">WhatsApp</option><option value="sip">SIP</option></select></label>
<button id="go" disabled>Diagnose</button>
</div>
<div id="notes" class="muted"></div><div id="out"></div>
<script>
let files=[];const $=id=>document.getElementById(id);
function show(){ $('files').innerHTML=files.map(f=>'<li>&#128196; '+esc(f.name)+' <span class="muted">('+Math.round(f.size/1024)+' KB)</span></li>').join(''); $('go').disabled=!files.length}
function esc(s){return String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
const d=$('drop');d.onclick=()=>$('pick').click();$('pick').onchange=e=>{files=files.concat([...e.target.files]);show()};
['dragenter','dragover'].forEach(t=>d.addEventListener(t,e=>{e.preventDefault();d.classList.add('hover')}));
['dragleave','drop'].forEach(t=>d.addEventListener(t,e=>{e.preventDefault();d.classList.remove('hover')}));
d.addEventListener('drop',e=>{files=files.concat([...e.dataTransfer.files]);show()});
function b64(buf){let s='',b=new Uint8Array(buf);for(let i=0;i<b.length;i+=32768)s+=String.fromCharCode.apply(null,b.subarray(i,i+32768));return btoa(s)}
function cls(c){return c==='healthy'?'healthy':(c==='insufficient_data'||c==='outside_net01'?'unknown':'fault')}
$('go').onclick=async()=>{ $('go').disabled=true;$('out').innerHTML='<p class="muted">Working…</p>';
 const payload={files:[],options:{sbc_external_ip:$('ext').value,sbc_internal_ip:$('int').value,channel:$('chan').value}};
 for(const f of files) payload.files.push({name:f.name,data:b64(await f.arrayBuffer())});
 try{const r=await fetch('/analyse',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
  const j=await r.json(); if(j.error) throw new Error(j.error);
  $('notes').innerHTML=(j.notes||[]).map(n=>'<div>'+esc(n)+'</div>').join('');
  $('out').innerHTML=j.calls.length?j.calls.map(v=>{const where=[v.leg,v.direction].filter(Boolean).join(' ');
   const also=(v.streams||[]).slice(1).map(s=>'<div class="muted">also: '+esc(s.leg+' '+s.direction+': '+s.cause+(s.sub_reason?' / '+s.sub_reason:''))+'</div>').join('');
   return '<div class="card"><div class="muted">'+esc(v.call_id)+'</div><div class="cause '+cls(v.cause)+'">'+esc(v.cause+(v.sub_reason?' / '+v.sub_reason:''))+
   ' <span class="muted" style="font-size:13px;font-weight:400">'+esc(v.confidence)+' confidence'+(where?' · '+esc(where):'')+'</span></div><div>'+esc(v.summary)+'</div><ul>'+
   v.evidence.map(e=>'<li>'+esc(e)+'</li>').join('')+'</ul>'+(v.fix?'<div><b>Fix:</b> '+esc(v.fix)+'</div>':'')+also+
   (v.warnings||[]).map(w=>'<div class="unknown">note: '+esc(w)+'</div>').join('')+
   '<details><summary class="muted">Call record (keys redacted)</summary><pre>'+esc(JSON.stringify(v.record,null,1))+'</pre></details></div>'}).join(''):'<p>No calls found in these files.</p>';
 }catch(e){$('out').innerHTML='<div class="card fault">'+esc(e.message)+'</div>'}
 $('go').disabled=false};
</script></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body: bytes, ctype: str):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._send(200, PAGE.encode(), "text/html; charset=utf-8")
        else:
            self._send(404, b"not found", "text/plain")

    def do_POST(self):
        if self.path != "/analyse":
            return self._send(404, b"not found", "text/plain")
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_BYTES * 4 // 3 + 4096:
            return self._send(413, json.dumps({"error": "files too large (200 MB max)"}).encode(), "application/json")
        try:
            req = json.loads(self.rfile.read(n))
            files = [{"name": f["name"], "data": base64.b64decode(f["data"])} for f in req.get("files", [])]
            res = analyse(files, req.get("options") or {})
            self._send(200, json.dumps(res).encode(), "application/json")
        except Exception as e:  # report, never crash the server
            self._send(200, json.dumps({"error": f"{type(e).__name__}: {e}"}).encode(), "application/json")

    def log_message(self, fmt, *args):
        pass


def serve(port: int = 8765, host: str = "127.0.0.1"):
    srv = ThreadingHTTPServer((host, port), Handler)
    print(f"sipdiag UI on http://{host}:{port}  (Ctrl-C to stop; files stay on this machine)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
