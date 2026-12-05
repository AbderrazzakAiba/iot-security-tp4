#!/usr/bin/env bash
# TP4 Part A defense - generate a private CA and a broker server certificate.
# Clients (sensor, lock, phone) ship ca.crt and verify the broker against it.
#
# We ALSO generate a *rogue* CA + cert for the attacker, used only to show that
# a client which skips certificate validation can still be MITM'd (step A4b).
#
# Run on the host (OpenSSL):  bash gen_certs.sh
set -e
cd "$(dirname "$0")"

BROKER_IP="172.30.0.10"
DAYS=825

echo "[certs] 1) our trusted CA"
openssl genrsa -out ca.key 2048
openssl req -new -x509 -days $DAYS -key ca.key -out ca.crt \
    -subj "/C=DZ/O=TP4-Lab/CN=TP4 Lab Root CA"

echo "[certs] 2) broker server key + CSR (SAN = IP:$BROKER_IP)"
openssl genrsa -out broker.key 2048
openssl req -new -key broker.key -out broker.csr \
    -subj "/C=DZ/O=TP4-Lab/CN=$BROKER_IP"
cat > broker.ext <<EOF
subjectAltName = IP:$BROKER_IP
EOF
openssl x509 -req -in broker.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -days $DAYS -extfile broker.ext -out broker.crt

echo "[certs] 3) ROGUE CA + cert (the attacker's own, NOT trusted by clients)"
openssl genrsa -out rogue_ca.key 2048
openssl req -new -x509 -days $DAYS -key rogue_ca.key -out rogue_ca.crt \
    -subj "/C=DZ/O=Evil/CN=Evil Root CA"
openssl genrsa -out rogue.key 2048
openssl req -new -key rogue.key -out rogue.csr \
    -subj "/C=DZ/O=Evil/CN=$BROKER_IP"
openssl x509 -req -in rogue.csr -CA rogue_ca.crt -CAkey rogue_ca.key \
    -CAcreateserial -days $DAYS -extfile broker.ext -out rogue.crt

rm -f *.csr *.ext *.srl
echo "[certs] done:"
ls -1 *.crt *.key
