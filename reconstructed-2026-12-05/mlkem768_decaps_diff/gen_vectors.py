#!/usr/bin/env python3
"""RECONSTRUCTION (written 2026-12-05 for the deposit; not the original Dec 4 file).
Reference side of the ML-KEM-768 decapsulation differential. Uses kyber-py 1.2.0 (a pure-Python FIPS 203
implementation) as the reference. For each of 3 keys (derived from fixed 64-byte seeds) it writes:
  honest ciphertext, 60 single-bit flips at random positions, all-zero ciphertext, all-0xff ciphertext
= 63 cases per key, 189 in total. Each line: seed_hex dk_hex ct_hex reference_shared_secret_hex.
Usage: gen_vectors.py > vectors.txt"""
import random, sys
from kyber_py.ml_kem import ML_KEM_768 as K

rng = random.Random(20261204)
CT = 1088
for k in range(3):
    seed = bytes(rng.randrange(256) for _ in range(64))
    ek, dk = K.key_derive(seed)
    ss0, ct0 = K.encaps(ek)
    cts = [ct0]
    for pos in rng.sample(range(CT * 8), 60):   # 60 distinct bit positions
        b = bytearray(ct0)
        b[pos // 8] ^= 1 << (pos % 8)
        cts.append(bytes(b))
    cts.append(bytes(CT))
    cts.append(b"\xff" * CT)
    for ct in cts:
        print(seed.hex(), dk.hex(), ct.hex(), K.decaps(dk, ct).hex())
