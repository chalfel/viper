#!/usr/bin/env python3
"""Writes src/generator_table.rs: d * 16^w * G for w below 64 and d from 1 to 15."""
P = 2**256 - 2**32 - 977
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return None
        slope = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (slope * slope - a[0] - b[0]) % P
    return (x, (slope * (a[0] - x) - a[1]) % P)


def limbs(value):
    return [(value >> (64 * i)) & (2**64 - 1) for i in range(4)]


rows = []
base = G
for _ in range(64):
    multiple = None
    for _ in range(15):
        multiple = add(multiple, base)
        rows.append(limbs(multiple[0]) + limbs(multiple[1]))
    base = add(multiple, base)

lines = [
    "//! Multiples of the generator, so that multiplying it takes 64 additions and no doubling.",
    "//! `tools/generator_table.py` writes this file.",
    "",
    "/// `d * 16^w * G` at `w * 15 + d - 1`, for `w` below 64 and `d` from 1 to 15: the four limbs of",
    "/// `x`, then those of `y`, the least significant first.",
    "pub const TABLE: [[u64; 8]; 960] = [",
]
lines += ["    [" + ", ".join("0x%016x" % limb for limb in row) + "]," for row in rows]
lines.append("];")
open("src/generator_table.rs", "w").write("\n".join(lines) + "\n")
