FROM python:3.12-slim

# Tools for sniffing, ARP spoofing and replaying:
#   tcpdump            -> capture .pcap files (TP deliverable)
#   iproute2, net-tools, iputils-ping, arp -> inspect the LAN
#   mosquitto-clients  -> mosquitto_pub/sub for the replay attack
RUN apt-get update && apt-get install -y --no-install-recommends \
        tcpdump iproute2 net-tools iputils-ping mosquitto-clients \
        iptables \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir scapy==2.5.0 paho-mqtt==2.1.0

WORKDIR /attacker
# Scripts are bind-mounted from ./attacker, so edits on the host apply live.
CMD ["sleep", "infinity"]
