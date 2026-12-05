#!/bin/bash
# Usage: ROSENPASS=/path/to/rosenpass-source-at-e8356f65 ./apply.sh
set -e
: "${ROSENPASS:?}"
cp mutation_harness.rs "$ROSENPASS/rosenpass/src/protocol/mutation_harness.rs"
grep -q mutation_harness "$ROSENPASS/rosenpass/src/protocol/mod.rs" || printf '\n#[cfg(test)]\nmod mutation_harness;\n' >> "$ROSENPASS/rosenpass/src/protocol/mod.rs"
cd "$ROSENPASS"
cargo test --release -p rosenpass --lib mutation_harness -- --nocapture --test-threads=1
