# LANCOM LCOS `.upx` format — reverse‑engineering notes

Target sample: `LC-1781VA-10.80.1378-RU16.upx` (26 060 800 bytes).
All multi‑byte integers are **big‑endian**.

## 1. Header (`0x00 – 0x80`)

Self‑checked block. Relevant fields observed:

| Offset | Meaning |
|-------:|---------|
| `0x00` | `0xEE "EQVER"` marker |
| `0x34` | unpacked length (u32) |
| `0x3e` | `ELSF` magic |
| `0x48` | release type/number |
| `0x49` | build date (days since 1990‑01‑01, u16) |
| `0x4e` | version string |
| `0x51` | device string, e.g. `LANCOM_1781VA_(over_[POTS;ISDN])` |

## 2. Checksum‑interleaved stream (the crucial part)

From `0x80` onward the image is **not** a flat blob. It is:

```
[0x80  checksum block][0xFC00  data]  [0x80  checksum block][0xFC00  data] ...
        stride = 0xFC80
```

* A checksum block is `0x80` bytes: a self‑check `u16` at its start, then `u16`
  checksums for the following **63** data blocks of `0x400` (1024) bytes each
  (`63 × 0x400 = 0xFC00`).
* Checksum formula: `u16 = (~sum(block_bytes)) & 0xFFFF`. Verified: the `~sum`
  of the data block at `0x100` equals the u16 stored at `0x82` (i.e. right after
  the checksum block’s own self‑check word).
* **De‑interleaving** = concatenate all `0xFC00` data blocks, dropping every
  `0x80` checksum block. On the device this is done transparently by an L2
  boot‑service “read UPX stream” callback (function `0x51`).

This interleaving is why every standard LZMA decoder (`liblzma`, `xz`, `7z`)
fails a few hundred KB into the stream: a checksum block lands inside the
compressed data and looks like corruption. After de‑interleaving, the exact
same bytes decode cleanly to EOF.

## 3. ZLoader TLV records (in the de‑interleaved payload)

A small PowerPC loader stub (linked at `0x0ff00018`) walks a linked list of
records starting at flat offset `0x2688`:

```
struct record { u32 type; u32 length; u32 dest; u8 data[length]; };   // next = &data[length]
```

Dispatch table at `0x0ff02620`:

| type | action |
|-----:|--------|
| 0,3,6,7 | skip |
| **1** | LZMA‑decompress `data` → `dest` |
| 2 | `memcpy(dest, data, length)` |
| 4 | `memclear` |
| 5 | call `dest`, continue at returned address |
| 8 | finish |

Records in the sample:

| offset | type | len | dest | result |
|-------:|-----:|----:|-----:|--------|
| `0x2688` | 1 | `0x28` | `0x00100000` | 4096 B |
| `0x26bc` | 1 | `0xf2ced0` | `0x01000000` | **67 108 864 B = LCOS** |
| `0xf2f598` | 4 | 8 | `0x05001000` | memclear |
| `0xf2f5ac` | 1 | `0x70` | `0x05081000` | 12 288 B |
| `0xf2f628` | 1 | `0x107248` | `0x05084000` | 5 228 264 B (LCOS config data) |
| `0x103687c` | 1 | `0xa64` | `0x055806e8` | 5 202 B |
| `0x10372ec…` | 4 | 8 | `0x0558…/0x0559…` | memclear |

`type 1` payload is a standard **LZMA‑alone** stream: props `0x5d`
(lc=3, lp=0, pb=2), dict `0x80000` (512 KiB). The LCOS record decompresses to a
64 MiB PowerPC image (real LCOS: `lcos/gre/ip_tunnel/IpTunnel.cpp`, config
templates, provider lists, web UI strings …).

## 4. Appended DSL‑modem firmware (Lantiq/VR9)

After the container records comes the Lantiq CPE firmware image, stored with its
**own** checksum‑interleave grid (same `0x80`/`0xFC00`/`0xFC80` geometry, base
`0x1044C80` in the sample — *not* aligned to the container grid, and its
checksums do **not** validate on the container grid).

De‑interleaving that region (≈ 8.98 MB) exposes a standard Lantiq layout:

* U‑Boot `2010.06-LANTIQ` (with the `mtdparts` / `rootfstype=squashfs` env)
* uImage `GPHY Firmware`
* two uImages `MIPS LTQCPE Linux-2.6.32.42` (LZMA, **8 MiB** dict), load
  `0x80002000`

The main kernel decompresses to 14 662 880 bytes and **embeds a CPIO (newc)
initramfs** — 1382 entries, `TRAILER!!!` at kernel offset `0xdf9e92`. That
initramfs is the DSL‑modem root filesystem: **Lantiq UGW‑5.4 on XRX288**,
OpenWrt‑based (`/etc/openwrt_release`, busybox MIPS32, `/www`, ppp, tr69, ipsec,
voip, …). A coincidental `hsqs` byte sequence appears in the kernel but is *not*
a valid squashfs superblock — the real rootfs is the CPIO initramfs.

## 5. Dead ends (recorded so nobody repeats them)

* The compression is **plain LZMA‑alone**, not a custom LZMA dialect. Brute‑forcing
  LZMA parameters is pointless — the only issue was the interleaved checksum blocks.
* The PowerPC loader / decompressor was fully emulated (Unicorn, e500v2/MPC8548
  CPU model because of the `isel` instruction) and reproduced the first stream
  byte‑exact, which *confirmed* it is standard LZMA before the real cause
  (checksum interleaving) was identified via `lancom-flash-tools`.
* The container grid and the modem‑firmware grid are **independent**; do not try
  to de‑interleave the whole file with one grid.
