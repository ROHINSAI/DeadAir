# One image for every lab role: Asterisk (caller, SBC, agent), Kamailio, SIPp, tshark/tcpdump, tc/iptables.
FROM ubuntu:24.04
ARG APT_HTTPS_PROXY=""
ENV DEBIAN_FRONTEND=noninteractive
# Optional: extra CA certificates for networks with a TLS-inspecting proxy (leave the folder empty on a Mac).
COPY extra-ca/ /tmp/extra-ca/
RUN set -e; \
    if ls /tmp/extra-ca/*.crt >/dev/null 2>&1; then mkdir -p /etc/ssl/certs && cat /tmp/extra-ca/*.crt > /etc/ssl/certs/ca-certificates.crt; fi; \
    if [ -n "$APT_HTTPS_PROXY" ]; then \
      sed -i 's#http://#https://#g' /etc/apt/sources.list.d/ubuntu.sources; \
      echo "Acquire::https::Proxy \"$APT_HTTPS_PROXY\";" > /etc/apt/apt.conf.d/99proxy; fi; \
    apt-get update; \
    apt-get install -y --no-install-recommends asterisk asterisk-modules kamailio sip-tester \
        tshark tcpdump iproute2 iptables python3 procps conntrack openssl \
        kamailio-tls-modules kamailio-extra-modules rtpengine-daemon; \
    rm -rf /var/lib/apt/lists/* /etc/apt/apt.conf.d/99proxy
