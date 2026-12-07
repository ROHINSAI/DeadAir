#!/bin/bash
# Start Asterisk with one role's config files laid over the packaged defaults.
role="$1"
cp /conf/$role/*.conf /etc/asterisk/
cp /conf/common/*.conf /etc/asterisk/
mkdir -p /var/log/asterisk /var/spool/asterisk /var/run/asterisk /etc/asterisk/keys
if [ "$role" = "sbc" ]; then  # certificate for the TLS transport (lab only, self-signed)
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj /CN=lab-sbc \
    -keyout /etc/asterisk/keys/sbc.key -out /etc/asterisk/keys/sbc.crt >/dev/null 2>&1
fi
exec asterisk -f
