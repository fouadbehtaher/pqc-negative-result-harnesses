#!/bin/bash
# Usage: PQCLEAN=/path/to/PQClean LIBOQS_BUILD=/path/to/liboqs/build ./run.sh   (needs kyber-py==1.2.0 importable)
set -e
: "${PQCLEAN:?}"; : "${LIBOQS_BUILD:?}"
D=$PQCLEAN/crypto_kem/ml-kem-768/clean
python3 gen_vectors.py > /tmp/vectors.txt
gcc -O1 -DIMPL_PQCLEAN -I"$D" -I"$PQCLEAN/common" decaps_c.c "$D"/*.c "$PQCLEAN/common/fips202.c" "$PQCLEAN/common/randombytes.c" -o /tmp/decaps_pqclean
gcc -O1 -DIMPL_LIBOQS -I"$LIBOQS_BUILD/include" decaps_c.c "$LIBOQS_BUILD/lib/liboqs.a" -lpthread -o /tmp/decaps_liboqs
mkdir -p /tmp/godec && cp decaps_go.go /tmp/godec/main.go && (cd /tmp/godec && { [ -f go.mod ] || go mod init godec >/dev/null 2>&1; } && go build -o /tmp/decaps_go .)
/tmp/decaps_pqclean /tmp/vectors.txt > /tmp/pqclean.out
/tmp/decaps_liboqs /tmp/vectors.txt > /tmp/liboqs.out
/tmp/decaps_go /tmp/vectors.txt > /tmp/go.out
python3 compare.py /tmp/vectors.txt /tmp/pqclean.out /tmp/liboqs.out /tmp/go.out
