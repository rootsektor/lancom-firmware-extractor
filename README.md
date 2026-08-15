# LANCOM Firmware Extractor

Unpacks LANCOM **LCOS `.upx`** firmware images and extracts the embedded
**DSL‑modem Linux root filesystem** (Lantiq/VR9 CPE, OpenWrt‑based).

## Tested with

| | |
|---|---|
| **Firmware file** | `LC-1781VA-10.80.1378-RU16.upx` |
| **Device** | LANCOM 1781VA (`LANCOM_1781VA_(over_[POTS;ISDN])`) |
| **LCOS version** | 10.80.1378 RU16 |
| **Image size** | 26 060 800 bytes |
| **SoC (DSL modem)** | Lantiq/Infineon VR9 / XRX288 |
| **Modem OS** | Lantiq UGW‑5.4, Linux 2.6.32.42 (OpenWrt‑based) |

Firmware obtained from the official archive
<https://ftp.lancom.de/LANCOM-Archive/LC-1781VA/>.

Other LC‑17xx VR9 devices of the same generation (LCOS 10.x) are expected to
work; older LCOS (8.x/9.x) and different SoCs use different offsets/grids and
would need parameter adjustment.

## What it produces

Running the tool on the firmware above yields:

- `lcos.bin` — the decompressed **~64 MiB LCOS image** (PowerPC RTOS)
- `modem_kernel.bin` — the decompressed Lantiq MIPS kernel (`Linux‑2.6.32.42`, 14 662 880 bytes)
- `rootfs.cpio` + `rootfs/` — the **complete DSL‑modem root filesystem**
  (~1280 files: busybox MIPS32, `/etc` with dsl_api/ppp/hostapd/tr69/ipsec/voip/snmp,
  the web UI in `/www`, `/init`, …)

## Usage

```bash
python3 lancom_extract.py LC-1781VA-10.80.1378-RU16.upx -o extracted
```

Requirements: Python 3 (stdlib `lzma`) and the `cpio` binary. No third‑party
Python packages.

The root filesystem is a **CPIO initramfs** built into the modem kernel — it is
*not* a mountable squashfs. `lancom_extract.py` already unpacks it into
`extracted/rootfs/`. To repeat that step manually:

```bash
mkdir -p rootfs && cd rootfs
cpio -idmv --no-absolute-filenames < ../extracted/rootfs.cpio
```

## The `.upx` format (short version)

Big‑endian throughout. See [`docs/FORMAT.md`](docs/FORMAT.md) for the full
write‑up and how it was reverse‑engineered.

1. **Header** (`0x00–0x80`): board type, `ELSF` magic, unpacked length, version.
2. **Checksum‑interleaved stream** from `0x80` on: repeating
   `[0x80 checksum block][0xFC00 data]` (stride `0xFC80`). Each checksum block
   holds `u16 = ~sum(bytes)` for the following 63 × `0x400`‑byte data blocks.
   *De‑interleaving* (dropping the checksum blocks) yields the flat payload.
   **This interleaving is what makes naive LZMA decoding fail** — the checksum
   blocks land in the middle of the compressed stream.
3. **ZLoader TLV records** in the flat payload: `[u32 type][u32 len][u32 dest][data]`.
   `type 1 = LZMA‑decompress`, `2 = copy`, `4 = memclear`, `5 = exec`, `8 = end`.
   The big `type 1` record (dest `0x01000000`) → the 64 MiB LCOS image.
4. **Appended DSL‑modem firmware** after the container, with its **own**
   checksum‑interleave grid. De‑interleaving it exposes U‑Boot + two
   `MIPS LTQCPE Linux‑2.6.32.42` kernel uImages (LZMA). The kernel embeds a
   CPIO initramfs = the modem root filesystem.

## Credits

Container / ZLoader TLV format cross‑checked against
[`neuschaefer/lancom-flash-tools`](https://codeberg.org/neuschaefer/lancom-flash-tools),
whose documentation of the **0x400‑block checksum interleaving** and the
boot‑service stream reader was the key to correct decompression.

GPL note: the Lantiq/OpenWrt components in the extracted root filesystem are
covered by their respective licenses; LANCOM provides GPL sources on request
(`gpl@lancom.de`).
