#!/usr/bin/env python3
"""把 .ko 的 __versions 段大小清零，让内核跳过 modversions CRC 校验。

用法: empty_versions.py kernelsu.ko
"""
import struct
import sys


def main(path: str) -> int:
    with open(path, "rb") as f:
        data = bytearray(f.read())

    if data[:4] != b"\x7fELF" or data[4] != 2:
        print("not an ELF64 file", file=sys.stderr)
        return 1

    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", data, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", data, 0x3C)[0]
    e_shstrndx = struct.unpack_from("<H", data, 0x3E)[0]

    def sh_name_off(i: int) -> int:
        return struct.unpack_from("<I", data, e_shoff + i * e_shentsize)[0]

    strtab_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 0x18)[0]

    hit = 0
    for i in range(e_shnum):
        noff = strtab_off + sh_name_off(i)
        end = data.index(b"\0", noff)
        name = data[noff:end].decode(errors="replace")
        if name in ("__versions", ".__versions"):
            # sh_size 在 ELF64 section header 偏移 0x20
            struct.pack_into("<Q", data, e_shoff + i * e_shentsize + 0x20, 0)
            hit += 1
            print(f"emptied section {name} (index {i})")

    if not hit:
        print("__versions not found (nothing to do)", file=sys.stderr)

    with open(path, "wb") as f:
        f.write(data)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
