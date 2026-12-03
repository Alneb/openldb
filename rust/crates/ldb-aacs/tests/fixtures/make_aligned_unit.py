#!/usr/bin/env python3
"""Build the AACS content-layer fixture — WITHOUT using this project's code.

# Why this script exists

The constant audit (`docs/CONSTANT-AUDIT.md`) found that mutating
`AACS_CONTENT_IV` — one byte of the constant that was actually WRONG in
session-038 and corrupted every Blu-ray this project decrypted — leaves all 312
tests passing. The reason is not that the IV was untested. It is that the test
which touches it, `validate_unit_key_answers_yes_or_no_and_returns_no_content`,
**builds its own fixture by encrypting with `AACS_CONTENT_IV` and then decrypts
with `AACS_CONTENT_IV`**. Both sides move together, so the test is a statement
about self-consistency and says nothing whatever about the value. The same is
true of `ALIGNED_UNIT`, `SOURCE_PACKET` and `TS_SYNC`: the fixture is generated
from the very constants under test.

(The doc comment on the constant also cites a regression test
`iv_is_the_one_recovered_from_real_discs` "in tests/aacs.rs". No such test
exists anywhere in the repository.)

A fixture generated at test time from the constants can never fail. So this
fixture is generated ONCE, here, and committed as frozen bytes:

  * the AES comes from python-`cryptography`, a **third-party implementation**,
    not from `ldb-aacs`;
  * the IV is read out of the bytes of **`/lib64/libaacs.so.0`**, not copied
    from our source — an external artefact that agrees with the value
    session-038 recovered arithmetically from real discs, and with MakeMKV's own
    container IV in `sdf.bin`. Three independent sightings;
  * the plaintext is built to a shape fixed here, so `SOURCE_PACKET` and
    `TS_SYNC` are pinned by the fixture rather than by themselves.

Change any constant in `ldb-aacs` afterwards and the committed ciphertext no
longer decrypts to the committed plaintext. That is the whole point.

Usage:  python3 make_aligned_unit.py        (rewrites the .bin and prints the digests)
"""

import hashlib
import pathlib
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HERE = pathlib.Path(__file__).resolve().parent

# The scheme, from AACS "Common Cryptographic Elements" — restated here in full
# so this file does not depend on reading the Rust:
#
#   seed  = plain[0:16]                      (cleartext prefix, passes through)
#   kb    = AES-128-E(unit_key, seed) XOR seed          (the block key)
#   body  = AES-128-CBC(kb, IV=AACS_CONTENT_IV) over plain[16:]
#   unit  = seed || body
ALIGNED_UNIT = 6144
SOURCE_PACKET = 192
TS_SYNC = 0x47
CLEAR_PREFIX = 16

LIBAACS = "/lib64/libaacs.so.0"

# The value as session-038 recovered it, used ONLY to locate the same bytes
# inside libaacs and prove the two agree. The fixture uses what libaacs holds.
IV_CLAIMED = bytes.fromhex("0ba0f8ddfea61fb3d8df9f566a050f78")


def iv_from_libaacs() -> bytes:
    """Take the IV out of libaacs's own .rodata, or fail loudly.

    Reading it from a third-party binary rather than from our own source is the
    entire reason this fixture is worth more than the one it replaces.
    """
    blob = pathlib.Path(LIBAACS).read_bytes()
    at = blob.find(IV_CLAIMED)
    if at < 0:
        raise SystemExit(
            f"{LIBAACS} does not contain the claimed content IV. Either the value is "
            f"wrong or this libaacs is built differently -- do NOT regenerate the "
            f"fixture until that is understood."
        )
    print(f"[fixture] IV found in {LIBAACS} at 0x{at:x}: {IV_CLAIMED.hex()}")
    return blob[at:at + 16]


def plaintext() -> bytes:
    """One Aligned Unit of plausible MPEG-2 TS.

    A sync byte at offset 4 of every 192-byte source packet (the 4 bytes before
    it are the BDAV timestamp), and a deterministic filler everywhere else so
    the unit is not mostly zeroes — a fixture of zeroes would decrypt "correctly"
    under a surprising number of wrong assumptions.
    """
    buf = bytearray(ALIGNED_UNIT)
    st = 0x1234_5678
    for i in range(ALIGNED_UNIT):
        st = (st * 1_103_515_245 + 12345) & 0xFFFF_FFFF
        buf[i] = (st >> 16) & 0xFF
    for k in range(ALIGNED_UNIT // SOURCE_PACKET):
        buf[k * SOURCE_PACKET + 4] = TS_SYNC
    return bytes(buf)


def main() -> int:
    iv = iv_from_libaacs()
    unit_key = bytes.fromhex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a")
    plain = plaintext()

    seed = plain[:CLEAR_PREFIX]
    enc = Cipher(algorithms.AES(unit_key), modes.ECB()).encryptor()
    kb = bytes(a ^ b for a, b in zip(enc.update(seed) + enc.finalize(), seed))

    cbc = Cipher(algorithms.AES(kb), modes.CBC(iv)).encryptor()
    body = cbc.update(plain[CLEAR_PREFIX:]) + cbc.finalize()
    unit = seed + body
    assert len(unit) == ALIGNED_UNIT

    (HERE / "aligned_unit.cipher.bin").write_bytes(unit)

    # -- the Verify Media Key Record [CE 3.2.5] ---------------------------
    #
    # A correct Media Key satisfies MSB_64(AES-128D(Km, Dv)) == the
    # verification prefix. To freeze that, pick a Km, pick a plaintext whose
    # first 8 bytes ARE the prefix, and encrypt it: Dv = AES-128E(Km, P).
    # Decrypting Dv then yields P by construction, and the check passes -- but
    # only while the prefix constant still says what it says here.
    media_key = bytes.fromhex("e474aa0d1e2f3a4b5c6d7e8f90a1b2c3")
    prefix = bytes.fromhex("0123456789abcdef")
    verify_plain = prefix + bytes.fromhex("00112233445566 77".replace(" ", ""))
    e = Cipher(algorithms.AES(media_key), modes.ECB()).encryptor()
    dv = e.update(verify_plain) + e.finalize()
    (HERE / "verify_media_key.bin").write_bytes(media_key + dv)
    print(f"[fixture] media key  {media_key.hex()}")
    print(f"[fixture] Dv         {dv.hex()}")
    print(f"[fixture] wrote verify_media_key.bin (16 B Km || 16 B Dv)")
    print(f"[fixture] unit key   {unit_key.hex()}")
    print(f"[fixture] ciphertext {hashlib.sha256(unit).hexdigest()}")
    print(f"[fixture] plaintext  {hashlib.sha256(plain).hexdigest()}")
    print(f"[fixture] wrote aligned_unit.cipher.bin ({len(unit)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
