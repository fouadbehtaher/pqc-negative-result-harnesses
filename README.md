# PQC negative-result harnesses (December 2026)

Harness sources, reconstructions and version checks behind the deposit *A Bounded Negative-Result Study of
Post-Quantum Cryptography Implementations: Coverage-Guided Fuzzing, Differential Testing and a Constant-Time
Screen (December 2026)* by Fouad Taher (ORCID [0009-0007-8703-1449](https://orcid.org/0009-0007-8703-1449)).

The work these harnesses support found no new vulnerability. Every crash artifact produced was traced to a
toolchain or harness effect and ruled out. Three behaviours that diverge between implementations were
reproduced and each turned out to be already publicly known. This repository is the harness material for the
Part B (single-core ecosystem) part of that study. The Part A fuzzing campaign's harnesses are not here; they
are in `pqc-fuzz-bundle-20261204e.tar.gz` and `pqc-results-20261204T095738Z.tar.gz` in the same deposit.

## Contents

| Directory | What it is |
|---|---|
| `original-2026-12-03/` | Six Part B harness source files written on 3 December 2026, unmodified. The original code. |
| `reconstructed-2026-12-05/` | Four Part B checks whose original code did not survive, rewritten on 2026-12-05 from the descriptions in the document and run once. Not the original code. |
| `version-check-2026-12-06/` | A check of the npm package `mlkem` across four versions, described below. |

## original-2026-12-03/ — the original code, unmodified

Six files, written on 3 December 2026, recovered from the author's Drive folder "PQC adjacent-ecosystem audit
(Dec 3 2026)" and included byte for byte.

| File | Bytes | SHA-256 | What it is |
|---|---|---|---|
| harnesses_pqclean_circl.md | 10,470 | fcb906e2c83fb9fcb2e1434b910bd84537fef15a25c913712195446aef82a587 | PQClean ASan harness generator (`gen.py`) and build+run wrapper (`run.sh`), dudect-style timing generator (`dud.py`), ML-DSA differential checker (`diff.c`), Falcon encoding test (`fal.c`) |
| harnesses_circl_provider_rust.md | 18,320 | 76d4d8e4db2d87fd14a8dc9301aa3deb6007242379a965c814c32d1db6c4f299 | CIRCL fuzz target and vector generator, oqs-provider harnesses h/h2/h3, TLS key_share fuzz, Go `crypto/mlkem` oracle, fips205 Rust harness |
| harnesses_deepening.md | 6,092 | d2ef39e348582ec37e44edc8098c25867488f44e30b84d83870ce26d1ddc5e95 | CIRCL native Go coverage-guided fuzz targets including `FuzzXwing` and `FuzzMLDSAUnpack`, ML-DSA structured-mutation helper, signature check, fips205 Rust harness |
| harnesses_coverage_pqclean.md | 4,695 | 1ea8ebe155ec9ed4bce1eca779ceff3800cdbc614a80d72df9ae2eb49c2d38eb | PQClean coverage-feedback mutation driver (`drv.c`, `mk.py`, `build.sh`) on `gcc -fsanitize-coverage=trace-pc` |
| harnesses_young_js.md | 6,958 | d4ec1cc8196949084df93bc92228d0c1effc8199183cb67683cda80585808029 | Go ML-KEM-768 implicit-rejection oracle, `@noble/post-quantum` + `mlkem` differential against it (`js/t.mjs`), noble Falcon differential, ML-DSA and signing checks |
| harnesses_python_pqc.md | 1,937 | 6f621ce3e9eff3e7411f561d44dae35ce3c017208df71d7235b565c4b8cb21dd | kyber-py 1.2.0 against the Go ML-KEM oracle (`kp.py`), dilithium-py checks (`dp.py`) |

One byte-level note: the copy of `harnesses_pqclean_circl.md` in this repository is 10,469 bytes, sha256
006ce93b9bc7950550680e77cdf16c0996ac6a474d727720725238336121c233, one trailing newline shorter than the original
10,470 bytes above, because the GitHub web editor drops a final blank line. The tarball in the deposit carries the
original bytes and the hash in the table.

Each block inside a file is a separate source file, headed by the path it ran from and a one-line run
instruction. Together these cover the CIRCL and PQClean malformed-input sweeps, the PQClean coverage driver,
the oqs-provider and TLS harnesses, the Rust, Python and JavaScript lanes, and the dudect-style timing test.

## reconstructed-2026-12-05/ — not the original code

Four checks whose source did not survive. They were written on 2026-12-05 from the descriptions in the
document (Section 5.4 and the Part B tables), then built and run once against the pinned revisions. The output
of that run is stored beside each harness as `expected_output_observed_2026-12-05.txt`.

| Directory | Reconstructs | Result on 2026-12-05 |
|---|---|---|
| mlkem768_ek_check | ML-KEM-768 non-canonical encapsulation key (coefficient 3329 and 4095) across PQClean, liboqs and Go | PQClean encapsulates with both values (return 0), liboqs returns -1, Go returns an error; coefficient 3328 and an unmodified key are accepted by all three |
| mlkem768_decaps_diff | ML-KEM-768 decapsulation differential, PQClean, liboqs and Go against kyber-py | 189 cases, 0 disagreements, 189 distinct reference shared secrets |
| xwing_diff | X-Wing differential, CIRCL against `@noble/post-quantum` | 249 comparisons; disagreement only on the three all-zero ciphertexts (CIRCL returns a key, noble throws) |
| rosenpass_mutation | Rosenpass handshake mutation, every byte of each message, V02 and V03 | 2,464 mutants per version, 0 panics; 19 RespHello byte flips return "Message seal broken!" and the genuine RespHello is then rejected |

A reconstruction that reproduces the recorded behaviour supports the behaviour. It does not show what the
original code did, and the counts differ from the original record in places.

## version-check-2026-12-06/ — the npm package mlkem

The 3 December run installed `mlkem` (maintainer dajiaji) unpinned (`npm i @noble/post-quantum mlkem
crystals-kyber-js`, 2026-12-03T10:02Z), so npm resolved whatever the registry's `latest` tag pointed at, and
the resolved version was not recorded in the run notes. The registry then held 2.7.1 (2026-11-17), 3.0.0
(2026-11-22) and 2.7.2 (2026-11-22); 3.1.0 was published 2026-12-04T22:15Z, after the run, and is excluded.

Rather than assert a version, the JavaScript differential that survives in
`original-2026-12-03/harnesses_young_js.md` (`gom/main.go` and `js/t.mjs`) was re-run on 2026-12-06 against
mlkem 2.7.1, 2.7.2, 3.0.0 and 3.1.0, each with `@noble/post-quantum` 0.7.1 and a fresh go1.26.6 oracle over
3,000 vectors: **0 differences in all four cases**. The reported outcome does not depend on which version npm
resolved. The outputs are in this directory with the SHA-256 of the vector file used.

## What is missing

No source survives for four checks: the ML-KEM-768 encapsulation-key check across PQClean, liboqs and Go; the
ML-KEM-768 decapsulation differential against kyber-py; the X-Wing differential between CIRCL and
`@noble/post-quantum`; and the Rosenpass handshake mutation test. Those four are the reconstructions above.

The JavaScript lane's ML-KEM differential (noble and mlkem against the Go oracle) is not one of them: its
source survives as `js/t.mjs` inside `original-2026-12-03/harnesses_young_js.md`, and it is the check re-run in
`version-check-2026-12-06/`.

Part B results outside these checks and the six originals cannot be reproduced from this material.

## Running

Each reconstruction directory has a `run.sh` (or `apply.sh`) with the environment variables it needs. Source
trees are fetched at the pinned commits, for example from
`https://codeload.github.com/<owner>/<repo>/tar.gz/<commit>`.

- `mlkem768_*`: `PQCLEAN=<PQClean tree> LIBOQS_BUILD=<liboqs build dir> ./run.sh`. liboqs was configured with
  `cmake .. -DCMAKE_BUILD_TYPE=Release -DOQS_MINIMAL_BUILD="KEM_ml_kem_768" -DOQS_USE_OPENSSL=OFF
  -DOQS_BUILD_ONLY_LIB=ON -DOQS_DIST_BUILD=ON -DBUILD_SHARED_LIBS=OFF`.

## Deposit and licence

The study itself, with the Part A fuzz bundle, results and corpora, is deposited at Zenodo; the DOI will be
added here when the record is published. The text of the study is released under CC BY 4.0 and the harness and
tool code under the MIT licence (`LICENSE`).
