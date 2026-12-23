#!/usr/bin/env python3
"""Generate a synthetic payload.bin + expected images for testing the Rust
ota-extractor. Exercises REPLACE, REPLACE_BZ, REPLACE_XZ, ZERO, DISCARD,
SOURCE_COPY, SOURCE_BSDIFF (BSDIFF40/bzip2), BROTLI_BSDIFF (BSDF2/brotli),
sparse-hole dst extents, dm-verity hash tree (multi-level) and FEC.

Usage: make_test_payload.py <output-dir>
Creates: <output-dir>/payload.bin, expected/<name>.img, input/<name>.img
"""
import bz2
import hashlib
import lzma
import os
import struct
import sys

import brotli

BLOCK = 4096


# --- protobuf encoding helpers ---------------------------------------------
def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def f_varint(field, n):
    return varint(field << 3) + varint(n)


def f_bytes(field, data):
    return varint((field << 3) | 2) + varint(len(data)) + data


def extent(start, num):
    return f_varint(1, start) + f_varint(2, num)


def partition_info(image):
    return f_varint(1, len(image)) + f_bytes(2, hashlib.sha256(image).digest())


# --- bsdiff patch generation (single control triple) ------------------------
def offtin(value):
    v = abs(value)
    if value < 0:
        v |= 1 << 63
    return struct.pack("<Q", v)


def bsdiff_patch(old, new, brotli_streams=False):
    diff = bytes((n - o) & 0xFF for n, o in zip(new, old))
    ctrl = offtin(len(new)) + offtin(0) + offtin(0)
    if brotli_streams:
        header = b"BSDF2" + bytes([2, 2, 2])
        compress = brotli.compress
    else:
        header = b"BSDIFF40"
        compress = bz2.compress
    ctrl_c, diff_c, extra_c = compress(ctrl), compress(diff), compress(b"")
    return (
        header
        + offtin(len(ctrl_c))
        + offtin(len(diff_c))
        + offtin(len(new))
        + ctrl_c
        + diff_c
        + extra_c
    )


# --- verity hash tree + FEC (independent reimplementation) ------------------
def hash_tree(data, salt):
    levels = []
    current = b"".join(
        hashlib.sha256(salt + data[i : i + BLOCK]).digest()
        for i in range(0, len(data), BLOCK)
    )
    while True:
        current += b"\0" * (-len(current) % BLOCK)
        levels.append(current)
        if len(current) <= BLOCK:
            break
        current = b"".join(
            hashlib.sha256(salt + current[i : i + BLOCK]).digest()
            for i in range(0, len(current), BLOCK)
        )
    return b"".join(reversed(levels))  # top-down on disk


GF_EXP = [0] * 512
GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    GF_EXP[_i] = _x
    GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    GF_EXP[_i] = GF_EXP[_i - 255]


def gf_mul(a, b):
    return 0 if a == 0 or b == 0 else GF_EXP[GF_LOG[a] + GF_LOG[b]]


def rs_parity(data, roots):
    gen = [1]
    for i in range(roots):  # roots alpha^0 .. alpha^(roots-1), fcr=0, prim=1
        root = GF_EXP[i]
        nxt = [0] * (len(gen) + 1)
        for j, coef in enumerate(gen):
            nxt[j] ^= coef
            nxt[j + 1] ^= gf_mul(coef, root)
        gen = nxt
    remainder = [0] * roots
    for byte in data:
        factor = byte ^ remainder[0]
        remainder = remainder[1:] + [0]
        if factor:
            for i in range(roots):
                remainder[i] ^= gf_mul(gen[i + 1], factor)
    return bytes(remainder)


def fec_data(data, roots):
    rs_n = 255 - roots
    rounds = -(-(len(data) // BLOCK) // rs_n)
    out = bytearray()
    for rnd in range(rounds):
        blocks = []
        for j in range(rs_n):
            # fec_ecc_interleave(offset, rs_n, rounds)
            offset = ((rnd * rs_n * BLOCK + j) // rs_n) + (
                (rnd * rs_n * BLOCK + j) % rs_n
            ) * rounds * BLOCK
            if offset >= len(data):
                blocks.append(b"\0" * BLOCK)
            else:
                blocks.append(data[offset : offset + BLOCK])
        for k in range(BLOCK):
            out += rs_parity(bytes(block[k] for block in blocks), roots)
    return bytes(out)


def pattern(seed, size):
    return bytes(((seed + i * 31 + (i >> 8)) & 0xFF) for i in range(size))


def main():
    out_dir = sys.argv[1]
    os.makedirs(os.path.join(out_dir, "expected"), exist_ok=True)
    os.makedirs(os.path.join(out_dir, "input"), exist_ok=True)

    blobs = bytearray()
    partitions = []

    def add_op(part_ops, op_type, blob=b"", src=(), dst=(), src_hash_of=None):
        offset = len(blobs)
        blobs.extend(blob)
        op = f_varint(1, op_type)
        if blob:
            op += f_varint(2, offset) + f_varint(3, len(blob))
            op += f_bytes(8, hashlib.sha256(blob).digest())
        for s, n in src:
            op += f_bytes(4, extent(s, n))
        for s, n in dst:
            op += f_bytes(6, extent(s, n))
        if src_hash_of is not None:
            op += f_bytes(9, hashlib.sha256(src_hash_of).digest())
        part_ops.append(op)

    def add_partition(name, expected, ops, old_image=None, extra=b""):
        part = f_bytes(1, name.encode())
        if old_image is not None:
            part += f_bytes(6, partition_info(old_image))
            with open(os.path.join(out_dir, "input", name + ".img"), "wb") as f:
                f.write(old_image)
        part += f_bytes(7, partition_info(expected))
        for op in ops:
            part += f_bytes(8, op)
        part += extra
        partitions.append(part)
        with open(os.path.join(out_dir, "expected", name + ".img"), "wb") as f:
            f.write(expected)
        print(f"{name}: {len(expected)} bytes sha256={hashlib.sha256(expected).hexdigest()}")

    REPLACE, REPLACE_BZ, SOURCE_COPY = 0, 1, 4
    SOURCE_BSDIFF, ZERO, DISCARD, REPLACE_XZ, BROTLI_BSDIFF = 5, 6, 7, 8, 10

    # boot: REPLACE_XZ (2 blocks) + REPLACE (partial last block), truncated
    boot = pattern(1, 2 * BLOCK) + pattern(2, 100) + b"\0" * (BLOCK - 100)
    boot = boot[:12000]
    ops = []
    xz = lzma.compress(pattern(1, 2 * BLOCK), format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32)
    add_op(ops, REPLACE_XZ, xz, dst=[(0, 2)])
    add_op(ops, REPLACE, pattern(2, 100), dst=[(2, 1)])
    add_partition("boot", boot, ops)

    # vendor: REPLACE_BZ + ZERO + DISCARD
    vendor = pattern(3, 2 * BLOCK) + b"\0" * (2 * BLOCK)
    ops = []
    add_op(ops, REPLACE_BZ, bz2.compress(pattern(3, 2 * BLOCK)), dst=[(0, 2)])
    add_op(ops, ZERO, dst=[(2, 1)])
    add_op(ops, DISCARD, dst=[(3, 1)])
    add_partition("vendor", vendor, ops)

    # dtbo: sparse-hole dst extent in the middle
    dtbo = pattern(4, BLOCK) + b"\0" * BLOCK + pattern(5, BLOCK)
    ops = []
    add_op(
        ops,
        REPLACE,
        pattern(4, BLOCK) + pattern(9, BLOCK) + pattern(5, BLOCK),
        dst=[(0, 1), (2**64 - 1, 1), (2, 1)],
    )
    add_partition("dtbo", dtbo, ops)

    # system: 300 data blocks + multi-level hash tree (4 blocks) + FEC (4)
    salt = bytes(range(32))
    system_data = pattern(6, 300 * BLOCK)
    tree = hash_tree(system_data, salt)
    assert len(tree) == 4 * BLOCK, len(tree)
    fec = fec_data(system_data + tree, roots=2)
    assert len(fec) == 4 * BLOCK, len(fec)
    system = system_data + tree + fec
    ops = []
    xz = lzma.compress(system_data, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32)
    add_op(ops, REPLACE_XZ, xz, dst=[(0, 300)])
    extra = (
        f_bytes(10, extent(0, 300))          # hash_tree_data_extent
        + f_bytes(11, extent(300, 4))        # hash_tree_extent
        + f_bytes(12, b"sha256")             # hash_tree_algorithm
        + f_bytes(13, salt)                  # hash_tree_salt
        + f_bytes(14, extent(0, 304))        # fec_data_extent
        + f_bytes(15, extent(304, 4))        # fec_extent
        + f_varint(16, 2)                    # fec_roots
    )
    add_partition("system", system, ops, extra=extra)

    # odm (incremental): SOURCE_COPY + SOURCE_BSDIFF
    odm_old = pattern(7, 2 * BLOCK)
    odm_new = odm_old[:BLOCK] + pattern(8, BLOCK)
    ops = []
    add_op(ops, SOURCE_COPY, src=[(0, 1)], dst=[(0, 1)], src_hash_of=odm_old[:BLOCK])
    patch = bsdiff_patch(odm_old[BLOCK:], odm_new[BLOCK:])
    add_op(
        ops,
        SOURCE_BSDIFF,
        patch,
        src=[(1, 1)],
        dst=[(1, 1)],
        src_hash_of=odm_old[BLOCK:],
    )
    add_partition("odm", odm_new, ops, old_image=odm_old)

    # product (incremental): BROTLI_BSDIFF (BSDF2)
    prod_old = pattern(10, BLOCK)
    prod_new = pattern(11, BLOCK)
    ops = []
    patch = bsdiff_patch(prod_old, prod_new, brotli_streams=True)
    add_op(ops, BROTLI_BSDIFF, patch, src=[(0, 1)], dst=[(0, 1)], src_hash_of=prod_old)
    add_partition("product", prod_new, ops, old_image=prod_old)

    manifest = f_varint(3, BLOCK) + f_varint(12, 9)  # block_size, minor_version
    for part in partitions:
        manifest += f_bytes(13, part)

    signature = b"\x00" * 16  # dummy metadata signature message
    payload = (
        b"CrAU"
        + struct.pack(">Q", 2)               # major version
        + struct.pack(">Q", len(manifest))   # manifest size
        + struct.pack(">I", len(signature))  # metadata signature size
        + manifest
        + signature
        + bytes(blobs)
    )
    with open(os.path.join(out_dir, "payload.bin"), "wb") as f:
        f.write(payload)
    print(f"payload.bin: {len(payload)} bytes, manifest {len(manifest)} bytes")


if __name__ == "__main__":
    main()
