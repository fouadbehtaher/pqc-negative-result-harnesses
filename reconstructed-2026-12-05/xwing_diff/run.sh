#!/bin/bash
# Usage: CIRCL=/path/to/circl-source-at-31be93db ./run.sh ; needs Go, Node, and `npm i @noble/post-quantum@0.7.1` in this directory.
set -e
: "${CIRCL:?}"
W=/tmp/xwing_gen; mkdir -p $W && cp xwing_gen.go $W/main.go
cd $W && [ -f go.mod ] || { go mod init xwinggen >/dev/null 2>&1; go mod edit -require github.com/cloudflare/circl@v1.0.0 -replace github.com/cloudflare/circl="$CIRCL"; go mod tidy >/dev/null 2>&1 || true; }
go build -o $W/gen . && cd - >/dev/null
$W/gen > /tmp/xwing_cases.jsonl
node compare_noble.mjs < /tmp/xwing_cases.jsonl
