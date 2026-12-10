#!/bin/sh
# Generates the private CA and the certificate used by the primary and the
# secondaries on the TLS side channel (--tls)
#

set -e
cd "$(dirname "$0")"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout ca.key -out ca.crt -days 3650 \
    -subj "/CN=multiend side-channel CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign"

openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout side.key -out side.csr -subj "/CN=multiend-side"

printf '%s\n' \
    "basicConstraints=CA:FALSE" \
    "extendedKeyUsage=serverAuth,clientAuth" \
    "subjectAltName=DNS:multiend-side" > side.ext

openssl x509 -req -in side.csr -CA ca.crt -CAkey ca.key -days 3650 \
    -out side.crt -extfile side.ext

rm side.csr side.ext
