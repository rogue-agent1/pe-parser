#!/usr/bin/env python3
"""pe_parser - Parse PE executable headers."""
import argparse, struct, sys

MACHINE = {0x14c:"i386",0x8664:"AMD64",0xaa64:"ARM64"}
SUBSYSTEM = {1:"NATIVE",2:"GUI",3:"CONSOLE",7:"POSIX",10:"EFI_APP"}

def parse_pe(path):
    with open(path, "rb") as f: data = f.read()
    if data[:2] != b"MZ": print("Not a PE file (no MZ header)"); return
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off:pe_off+4] != b"PE\x00\x00": print("Invalid PE signature"); return
    # COFF header
    machine = struct.unpack_from("<H", data, pe_off+4)[0]
    n_sections = struct.unpack_from("<H", data, pe_off+6)[0]
    timestamp = struct.unpack_from("<I", data, pe_off+8)[0]
    opt_size = struct.unpack_from("<H", data, pe_off+20)[0]
    characteristics = struct.unpack_from("<H", data, pe_off+22)[0]
    print(f"Machine: {MACHINE.get(machine, hex(machine))}")
    print(f"Sections: {n_sections}")
    import time
    print(f"Timestamp: {time.strftime('%Y-%m-%d %H:%M', time.gmtime(timestamp))}")
    # Optional header
    opt_off = pe_off + 24
    magic = struct.unpack_from("<H", data, opt_off)[0]
    pe32plus = magic == 0x20B
    print(f"Format: {'PE32+' if pe32plus else 'PE32'}")
    if pe32plus:
        entry = struct.unpack_from("<I", data, opt_off+16)[0]
        image_base = struct.unpack_from("<Q", data, opt_off+24)[0]
        subsystem = struct.unpack_from("<H", data, opt_off+68)[0]
    else:
        entry = struct.unpack_from("<I", data, opt_off+16)[0]
        image_base = struct.unpack_from("<I", data, opt_off+28)[0]
        subsystem = struct.unpack_from("<H", data, opt_off+68)[0]
    print(f"Entry point: 0x{entry:x}")
    print(f"Image base: 0x{image_base:x}")
    print(f"Subsystem: {SUBSYSTEM.get(subsystem, subsystem)}")
    # Sections
    sec_off = opt_off + opt_size
    print(f"\n{'Name':<10} {'VirtAddr':<12} {'VirtSize':<12} {'RawSize':<12} {'Chars'}")
    print("-" * 58)
    for i in range(n_sections):
        off = sec_off + i * 40
        name = data[off:off+8].rstrip(b"\x00").decode("ascii", errors="replace")
        vsize = struct.unpack_from("<I", data, off+8)[0]
        vaddr = struct.unpack_from("<I", data, off+12)[0]
        rsize = struct.unpack_from("<I", data, off+16)[0]
        chars = struct.unpack_from("<I", data, off+36)[0]
        flags = []
        if chars & 0x20: flags.append("CODE")
        if chars & 0x40: flags.append("DATA")
        if chars & 0x20000000: flags.append("X")
        if chars & 0x40000000: flags.append("R")
        if chars & 0x80000000: flags.append("W")
        print(f"{name:<10} 0x{vaddr:<10x} 0x{vsize:<10x} 0x{rsize:<10x} {','.join(flags)}")

def main():
    p = argparse.ArgumentParser(description="PE parser")
    p.add_argument("file")
    a = p.parse_args()
    parse_pe(a.file)

if __name__ == "__main__": main()
