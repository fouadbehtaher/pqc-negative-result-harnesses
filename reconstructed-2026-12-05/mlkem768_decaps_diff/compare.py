#!/usr/bin/env python3
"""RECONSTRUCTION (written 2026-12-05). Compares the per-line shared secrets of the implementations
with the kyber-py reference in vectors.txt. Usage: compare.py vectors.txt pqclean.out liboqs.out go.out"""
import sys
vec = [l.split() for l in open(sys.argv[1]) if l.strip()]
ref = [v[3] for v in vec]
names = sys.argv[2:]
bad = 0
for n in names:
    out = [l.strip() for l in open(n)]
    d = sum(1 for a, b in zip(ref, out) if a != b) + abs(len(ref) - len(out))
    print(f"{n}: {len(out)} results, {d} disagree with the reference")
    bad += d
print(f"cases: {len(ref)}, distinct reference shared secrets: {len(set(ref))}")
sys.exit(1 if bad else 0)
