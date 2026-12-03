"""Damage a handful of DTS fields in an MPEG-TS, the way a real disc does.

Reproduces exactly what was measured on a menu-loop clip: an isolated packet
whose 33-bit DTS has wrapped near the top of its range, sitting between two
healthy neighbours, with the PTS left correct.  Everything else is untouched.
"""
import sys

def dts_bytes(v, prefix):
    return bytes([
        prefix | ((v >> 29) & 0x0E) | 1,
        (v >> 22) & 0xFF,
        ((v >> 14) & 0xFE) | 1,
        (v >> 7) & 0xFF,
        ((v << 1) & 0xFE) | 1,
    ])

src, dst, want_pid, every = sys.argv[1], sys.argv[2], int(sys.argv[3], 0), int(sys.argv[4])
d = bytearray(open(src, 'rb').read())
seen = broken = 0
for off in range(0, len(d) - 187, 188):
    if d[off] != 0x47:
        continue
    if not (d[off + 1] & 0x40):          # payload_unit_start_indicator
        continue
    pid = ((d[off + 1] & 0x1F) << 8) | d[off + 2]
    if pid != want_pid:
        continue
    p = off + 4
    if d[off + 3] & 0x20:                # adaptation field present
        p += 1 + d[p]
    if d[p:p + 3] != b'\x00\x00\x01':
        continue
    if (d[p + 7] >> 6) != 0b11:          # PTS and DTS both present
        continue
    seen += 1
    if seen % every:
        continue
    # 2**33 - 4500000: the top of the 33-bit counter.  ffmpeg wrap-corrects it
    # to about -50 s, which is outside Matroska's +/-32.767 s cluster range.
    d[p + 14:p + 19] = dts_bytes(4546593000, 0x10)
    broken += 1
open(dst, 'wb').write(bytes(d))
print(f"{seen} PES packets with a DTS on pid {want_pid:#x}; {broken} damaged")
