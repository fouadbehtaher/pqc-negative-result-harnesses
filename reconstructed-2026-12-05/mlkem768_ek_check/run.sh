#!/bin/bash
# Usage: PQCLEAN=/path/to/PQClean LIBOQS_BUILD=/path/to/liboqs/build ./run.sh
# PQClean at 0586a824fc0d49df0b6b6e9179d8d15d06d0974f, liboqs at 43f2367590aa50d3b21737a3f294e085f9cb66cb.
set -e
: "${PQCLEAN:?}"; : "${LIBOQS_BUILD:?}"
D=$PQCLEAN/crypto_kem/ml-kem-768/clean
gcc -O1 -g -fsanitize=address,undefined -I"$D" -I"$PQCLEAN/common" pqclean_ek_check.c "$D"/*.c \
  "$PQCLEAN/common/fips202.c" "$PQCLEAN/common/randombytes.c" -o /tmp/pqclean_ek_check
gcc -O1 -g -I"$LIBOQS_BUILD/include" liboqs_ek_check.c "$LIBOQS_BUILD/lib/liboqs.a" -lpthread -o /tmp/liboqs_ek_check
mkdir -p /tmp/goek && cp go_ek_check.go /tmp/goek/main.go && (cd /tmp/goek && { [ -f go.mod ] || go mod init goek >/dev/null 2>&1; } && go build -o /tmp/go_ek_check .)
/tmp/pqclean_ek_check; /tmp/liboqs_ek_check; /tmp/go_ek_check
