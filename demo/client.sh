#!/bin/sh
# Runs inside the compose network (service "client"). Talks to nginx ("lab").
#   sh demo/client.sh normal    -> handshakes + mTLS requests
#   sh demo/client.sh revoked   -> same PQC client after its cert was revoked
set -u
C=/demo-out
mode=${1:-normal}

section() { printf '\n===== %s =====\n' "$1"; }

handshake() { # $1 = family, $2 = port, $3 = groups
  openssl s_client -connect "lab:$2" -servername lab -groups "$3" \
    -cert "$C/$1/client.crt" -key "$C/$1/client.key" -CAfile "$C/$1/root.pem" \
    -verify_return_error -brief </dev/null 2>&1 | grep -v -E '^(DONE|CONNECTION ESTABLISHED|Requested Signature Algorithms:.*|Connecting to .*)$'
}

request() { # $1 = family, $2 = port, extra curl args...
  fam=$1; port=$2; shift 2
  curl -sS "$@" --cacert "$C/$fam/root.pem" \
    --cert "$C/$fam/client.crt" --key "$C/$fam/client.key" "https://lab:$port/"
}

if [ "$mode" = "normal" ]; then
  section "1. PQC endpoint (:8443) - TLS handshake (openssl s_client -brief)"
  handshake pqc 8443 X25519MLKEM768

  section "2. PQC endpoint (:8443) - HTTP over mutual TLS (curl)"
  request pqc 8443 --curves X25519MLKEM768

  section "3. Classical endpoint (:8444) - TLS handshake"
  handshake classical 8444 X25519

  section "4. Classical endpoint (:8444) - HTTP over mutual TLS"
  request classical 8444

  section "5. PQC endpoint without a client certificate -> must be rejected"
  printf 'HTTP status: '
  curl -s -o /dev/null -w '%{http_code}\n' --cacert "$C/pqc/root.pem" https://lab:8443/
else
  section "7. PQC endpoint with the REVOKED client certificate -> must be rejected"
  printf 'HTTP status: '
  request pqc 8443 -o /dev/null -w '%{http_code}\n'
  printf 'Body       : '
  request pqc 8443 | grep -o '<title>[^<]*</title>'
fi
