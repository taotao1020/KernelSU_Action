#!/usr/bin/env python3
"""Fail the build if the KPM-patched Image is an empty-shell patch.

Checks: ARM64 B at offset 0x04 jumps inside the file to non-zero bytes,
a KP11 KernelPatch payload is present, the image grew vs the raw kernel,
and IKCFG_ST carries the required configs.
"""
import gzip
import struct
import sys

REQUIRED = [
    "CONFIG_CFI_ICALL_NORMALIZE_INTEGERS=y",
    "CONFIG_EXTENDED_MODVERSIONS=y",
    "CONFIG_KSU=y",
    "CONFIG_KSU_SUSFS=y",
    "CONFIG_KPM=y",
]


def fail(msg):
    print(f"verify_kpm: FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def main():
    image_path, raw_path = sys.argv[1], sys.argv[2]
    data = open(image_path, "rb").read()
    raw = open(raw_path, "rb").read()
    if len(data) < 64:
        fail(f"image too small: {len(data)} bytes")
    code1 = struct.unpack_from("<I", data, 4)[0]
    if code1 & 0x7C000000 != 0x14000000:
        fail(f"offset 0x04 is not an ARM64 B instruction: {code1:#010x}")
    imm26 = code1 & 0x03FFFFFF
    if imm26 & 0x02000000:
        imm26 -= 0x04000000
    target = 4 + imm26 * 4
    if not 0 <= target < len(data):
        fail(f"B target {target:#x} outside image size {len(data):#x}")
    if not any(data[target:target + 64]):
        fail(f"B target {target:#x} points at zero bytes")
    if b"KP11" not in data:
        fail("no KP11 KernelPatch payload in image")
    growth = len(data) - len(raw)
    if growth < 16384:
        fail(f"image grew only {growth} bytes vs raw (kpimg missing?)")
    start = data.find(b"IKCFG_ST")
    end = data.find(b"IKCFG_ED")
    if start < 0 or end < 0 or end <= start:
        fail("IKCFG_ST/IKCFG_ED markers not found")
    try:
        config = gzip.decompress(data[start + 8:end]).decode(errors="replace")
    except Exception as exc:
        fail(f"IKCFG decompress failed: {exc}")
    lines = set(config.splitlines())
    missing = [c for c in REQUIRED if c not in lines]
    if missing:
        fail(f"IKCFG missing: {', '.join(missing)}")
    print(f"verify_kpm: OK size={len(data)} raw={len(raw)} growth={growth} "
          f"B_target={target:#x} KP11 at {data.find(b'KP11'):#x}")


if __name__ == "__main__":
    main()
