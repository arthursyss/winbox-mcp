#!/usr/bin/env python3
"""Verify release artifacts (static ELF / PE system-only imports) and write SHA256SUMS.txt.

Uses only the Python standard library so it can run in stripped CI environments.
"""
import hashlib
import struct
import sys
from pathlib import Path

FORBIDDEN_PE_PREFIXES = (
    "msvcr", "vcruntime", "msvcp", "python", "node", "libstdc++", "libgcc", "libwinpthread",
)


def verify_elf(path: Path) -> list[str]:
    data = path.read_bytes()
    assert len(data) > 64 and data[:4] == b"\x7fELF", f"{path}: not an ELF binary"
    assert data[4] == 2 and data[5] == 1, f"{path}: expected 64-bit little-endian ELF"
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    assert e_machine == 62, f"{path}: expected x86_64 machine=62, got {e_machine}"
    assert e_type in (2, 3), f"{path}: expected EXEC/ET_DYN static binary, got e_type={e_type}"
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    interp_headers = []
    needed = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type = struct.unpack_from("<I", data, off)[0]
        if p_type == 3:  # PT_INTERP -> dynamic loader path embedded
            p_offset, p_filesz = struct.unpack_from("<QQ", data, off + 8)[0], struct.unpack_from("<Q", data, off + 32)[0]
            interp_headers.append(data[p_offset:p_offset + p_filesz].rstrip(b"\x00").decode("utf-8", "replace"))
        if p_type == 2:  # PT_DYNAMIC: verify DT_NEEDED == 0
            p_offset = struct.unpack_from("<Q", data, off + 8)[0]
            p_filesz = struct.unpack_from("<Q", data, off + 32)[0]
            cur = p_offset
            while cur + 16 <= p_offset + p_filesz:
                tag, val = struct.unpack_from("<QQ", data, cur)
                if tag == 0:
                    break
                if tag == 1:
                    needed.append(val)
                cur += 16
    assert not interp_headers, f"{path}: dynamic loader PT_INTERP present: {interp_headers}"
    assert not needed, f"{path}: DT_NEEDED shared library dependencies present: {needed}"
    return [f"ELF static verified: {path.name} ({len(data)} bytes, e_type={e_type}, PT_INTERP=none, DT_NEEDED=none)"]


def verify_pe(path: Path) -> list[str]:
    data = path.read_bytes()
    assert data[:2] == b"MZ", f"{path}: missing MZ header"
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    assert data[pe_off:pe_off + 4] == b"PE\x00\x00", f"{path}: missing PE signature"
    machine, num_sections, _, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", data, pe_off + 4)
    assert machine == 0x8664, f"{path}: expected x86-64 machine 0x8664, got {machine:#x}"
    opt_off = pe_off + 24
    magic = struct.unpack_from("<H", data, opt_off)[0]
    assert magic == 0x20B, f"{path}: expected PE32+ (64-bit), got magic {magic:#x}"
    imp_rva, imp_size = struct.unpack_from("<II", data, opt_off + 112 + 8)
    sec_off = opt_off + opt_size
    sections = []
    for i in range(num_sections):
        so = sec_off + i * 40
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, so + 8)
        sections.append((vaddr, max(vsize, raw_size), raw_ptr))

    def rva_to_off(rva: int) -> int:
        for vaddr, span, raw_ptr in sections:
            if vaddr <= rva < vaddr + span:
                return raw_ptr + (rva - vaddr)
        raise AssertionError(f"{path}: RVA {rva:#x} not mapped by any section")

    def read_cstr(off: int) -> str:
        end = data.index(b"\x00", off)
        return data[off:end].decode("ascii", "replace")

    dlls = []
    if imp_rva:
        cur = rva_to_off(imp_rva)
        limit = cur + max(imp_size, 20)
        while cur + 20 <= min(limit + 20, len(data)):
            oft, _ts, _fwd, name_rva, ft = struct.unpack_from("<IIIII", data, cur)
            if oft == 0 and name_rva == 0 and ft == 0:
                break
            if name_rva:
                dlls.append(read_cstr(rva_to_off(name_rva)).lower())
            cur += 20
    forbidden = [d for d in dlls if any(d.startswith(p) for p in FORBIDDEN_PE_PREFIXES)]
    assert not forbidden, f"{path}: redistributable/runtime DLL imports found: {forbidden}"
    return [f"PE verified: {path.name} ({len(data)} bytes, machine=0x8664, imported DLLs={sorted(set(dlls))})"]


def write_checksums(directory: Path, files: list[Path], out: Path) -> None:
    lines = []
    for f in files:
        h = hashlib.sha256()
        with f.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        lines.append(f"{h.hexdigest()}  {f.name}")
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(out.read_text(encoding="utf-8"), end="")


def main() -> None:
    mode = sys.argv[1]
    if mode == "verify-linux":
        for line in verify_elf(Path(sys.argv[2])): print(line)
    elif mode == "verify-windows":
        for line in verify_pe(Path(sys.argv[2])): print(line)
    elif mode == "checksums":
        directory = Path(sys.argv[2])
        files = [Path(p) for p in sys.argv[3:]]
        write_checksums(directory, files, directory / "SHA256SUMS.txt")
    else:
        raise SystemExit(f"unknown mode {mode}")


if __name__ == "__main__":
    main()
