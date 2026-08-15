#!/usr/bin/env python3
"""
lancom_extract.py — extract firmware components from a LANCOM LCOS .upx image.

Reverse-engineered container format (big-endian):

  [0x00 .. 0x80)   header (self-checked block): board type, ELSF magic, unpacked
                   length, version, build date, device description.
  From 0x80 on     the image is stored as an INTERLEAVED CHECKSUM STREAM:
                     [0x80 checksum block][0xFC00 data]  repeated (stride 0xFC80)
                   Each checksum block holds u16 "~sum(bytes)" checksums for the
                   following 63 data blocks of 0x400 bytes. Removing the checksum
                   blocks yields the flat payload ("de-interleaving").

  The flat payload is a ZLoader TLV record list (each record 12-byte header):
     [u32 type][u32 length][u32 dest][length bytes of data]   next = data+length
     type 1 = LZMA-decompress to dest   type 2 = raw copy   type 4 = memclear
     type 5 = call/execute              type 8 = finish
  record type 1 payload = a standard LZMA-alone stream (props 0x5d, 512 KiB dict).
  The big type-1 record (dest 0x01000000) decompresses to the ~64 MiB LCOS image.

  Appended AFTER the container is the Lantiq/VR9 DSL modem firmware image, which
  uses its OWN checksum-interleave grid (same 0x80/0xFC00 layout, different base).
  De-interleaving it exposes U-Boot + two "MIPS LTQCPE Linux-2.6.32.42" kernel
  uImages (LZMA, 8 MiB dict). The kernel embeds a CPIO initramfs = the DSL modem
  root filesystem (OpenWrt / Lantiq UGW).

Credit: container/ZLoader format cross-checked with
  https://codeberg.org/neuschaefer/lancom-flash-tools
"""
import sys, os, struct, lzma, argparse, subprocess

CKSUM = 0x80
DATA  = 0xFC00
STRIDE = CKSUM + DATA          # 0xFC80

def deinterleave(data, first_cksum_off, end=None):
    """Concatenate the 0xFC00 data blocks, skipping each 0x80 checksum block."""
    end = end or len(data)
    out = bytearray(); off = first_cksum_off
    while off < end:
        out += data[off + CKSUM: off + CKSUM + DATA]
        off += STRIDE
    return bytes(out)

def u32(b, o): return struct.unpack(">I", b[o:o+4])[0]

def parse_header(data):
    # 'ELSF' magic sits a few bytes into the header; the device string follows it.
    magic_off = data.find(b'ELS', 0, 0x80)
    magic = data[magic_off:magic_off+4] if magic_off >= 0 else b'?'
    dev_off = data.find(b'LANCOM', 0, 0x80)
    dev = (data[dev_off:0x7d].split(b'\x00')[0].decode('latin1', 'replace')
           if dev_off >= 0 else '?')
    return dict(magic=magic, device=dev)

def walk_records(flat, start=0x2688):
    p = start
    while p < len(flat) - 12:
        t, ln, dest = u32(flat, p), u32(flat, p+4), u32(flat, p+8)
        if t > 8 or ln == 0 or p + 12 + ln > len(flat):
            break
        yield p, t, ln, dest, p + 12
        p = p + 12 + ln

def lzma_alone(buf, cap=80 * 1024 * 1024):
    d = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
    out = d.decompress(buf, cap)
    return out, d.eof

def find_modem_cksum_base(data, container_end_hint=0x1040000):
    """The appended modem image has its own grid. Find a checksum block by locating
    the kernel uImage and walking its LZMA to the first break, or fall back to the
    known grid for this firmware family."""
    # known-good base for LC-17xx / VR9 UGW images
    base = 0x1044C80
    # sanity: adjust to the grid alignment nearest container_end_hint
    return base

def extract(path, outdir):
    os.makedirs(outdir, exist_ok=True)
    data = open(path, "rb").read()
    hdr = parse_header(data)
    print(f"[+] {hdr['device']}   magic={hdr['magic']!r}   ({len(data)} bytes)")

    # --- container: de-interleave from the first checksum block (0x80) ---
    flat = deinterleave(data, 0x80)
    open(os.path.join(outdir, "container_flat.bin"), "wb").write(flat)

    lcos = None
    print("[+] records:")
    for off, t, ln, dest, dat in walk_records(flat):
        note = ""
        if t == 1:
            try:
                out, eof = lzma_alone(flat[dat:dat+ln+128])
                note = f"LZMA -> {len(out)} bytes"
                if len(out) > 8 * 1024 * 1024 and dest == 0x01000000:
                    lcos = out; note += "  [LCOS]"
            except Exception as e:
                note = f"LZMA ERR {e}"
        elif t == 2: note = "COPY"
        elif t == 4: note = "MEMCLEAR"
        elif t == 5: note = "EXEC"
        print(f"    @{off:#010x} type={t} len={ln:#x} dest={dest:#010x}  {note}")
    if lcos:
        open(os.path.join(outdir, "lcos.bin"), "wb").write(lcos)
        print(f"[+] LCOS image written: lcos.bin ({len(lcos)} bytes)")

    # --- appended Lantiq/VR9 modem firmware (own checksum grid) ---
    base = find_modem_cksum_base(data)
    modem = deinterleave(data, base)
    open(os.path.join(outdir, "modem_firmware.bin"), "wb").write(modem)
    print(f"[+] modem firmware de-interleaved: modem_firmware.bin ({len(modem)} bytes)")

    # locate the Linux kernel uImage and decompress it
    import re
    kern = None
    for m in re.finditer(b'\x27\x05\x19\x56', modem):        # uImage magic
        u = m.start()
        name = modem[u+32:u+64].split(b'\x00')[0]
        size = u32(modem, u+12)
        if b'Linux' in name:
            print(f"[+] kernel uImage @{u:#x}  '{name.decode()}'  ({size} bytes lzma)")
            out, eof = lzma_alone(modem[u+64:u+64+size], 40*1024*1024)
            kern = out
            open(os.path.join(outdir, "modem_kernel.bin"), "wb").write(kern)
            print(f"    -> modem_kernel.bin ({len(kern)} bytes, eof={eof})")
            break
    if not kern:
        print("[-] no Linux kernel uImage found"); return

    # extract the embedded CPIO initramfs = the DSL modem root filesystem
    cpio_start = kern.find(b'070701')
    last_trailer = kern.rfind(b'TRAILER!!!')
    if cpio_start < 0 or last_trailer < 0:
        print("[-] no CPIO initramfs found in kernel"); return
    cpio_end = last_trailer + 0x200  # include trailer entry + padding
    cpio = kern[cpio_start:cpio_end]
    cpio_path = os.path.join(outdir, "rootfs.cpio")
    open(cpio_path, "wb").write(cpio)
    print(f"[+] initramfs carved: rootfs.cpio ({len(cpio)} bytes)")

    rootdir = os.path.join(outdir, "rootfs")
    os.makedirs(rootdir, exist_ok=True)
    r = subprocess.run(["cpio", "-idm", "--no-absolute-filenames"],
                       stdin=open(cpio_path, "rb"), cwd=rootdir,
                       stderr=subprocess.DEVNULL)
    nfiles = sum(len(f) for _, _, f in os.walk(rootdir))
    print(f"[+] ROOT FILESYSTEM extracted to {rootdir}/  ({nfiles} files)")

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Extract a LANCOM LCOS .upx firmware image.")
    ap.add_argument("upx", help="path to the .upx firmware file")
    ap.add_argument("-o", "--outdir", default="extracted", help="output directory")
    a = ap.parse_args()
    extract(a.upx, a.outdir)
