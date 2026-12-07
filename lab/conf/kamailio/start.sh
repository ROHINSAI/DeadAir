#!/bin/bash
# Lab SIP proxy. tls_* calls leave it over TCP to a local relay that speaks TLS to the SBC
# (Kamailio 5.7's own TLS client fails the handshake with OpenSSL 3).
python3 /conf/kamailio/tls_relay.py 5062 172.30.1.20 5061 &
exec kamailio -DD -E -f /conf/kamailio/kamailio.cfg
