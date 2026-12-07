#!/bin/bash
# SBC #2: Kamailio (SIP proxy, keeps the Call-ID) + rtpengine (media relay, userspace, strict DTLS).
rtpengine --foreground --table=-1 --log-stderr --log-level=6 \
  --interface=ext/172.30.1.21 --interface=int/172.30.2.21 \
  --listen-ng=127.0.0.1:2223 --port-min=30000 --port-max=30999 \
  > /var/log/rtpengine.log 2>&1 &
sleep 1
exec kamailio -DD -E -f /conf/sbc2/kamailio.cfg
