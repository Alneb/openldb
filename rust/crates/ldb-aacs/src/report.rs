//! makemkvcon's queued MKB report archive, reproduced offline.
//!
//! On an MKB it cannot resolve, makemkvcon queues a dump for the user to
//! submit (decomp `func_5a1540.c`: the name builder at :415-499, the member
//! write at :503+; MSG:3348 "The %1 dump file %2 was successfully sent for
//! analysis" points at a `file://` URL — **the dump stays on the machine**;
//! there is no upload path in the binary). This module builds the same
//! artifact: a gzip of a ustar tar whose member is `AACS/MKB_RO.inf` holding
//! the raw MKB exactly as it sat on the disc, named
//! `MKB<type>_v<version>_<volume>.tgz`.
//!
//! The `_%04X.tgz` suffix the app stamps on live queues is a 16-bit hash of
//! two fields of its own drive/disc objects (decomp: `*(u32*)(a+0x10) ^
//! *(u32*)(b+0x19c)`, low 16 bits, OR'd with the vendor range-table flag,
//! XOR 2 for AACS 2.0). Reproducing it needs the vendor range table
//! (`DAT_003a3cc0`) and those object layouts, so an offline build writes the
//! hash-less form — which is the branch the decomp itself takes when the
//! disc object is absent (`param_9 == NULL`).

use crate::mkb::MkbInfo;

/// The dump file name, exactly the decomp's template table.
///
/// `MKB_RO.inf`'s Type-and-Version record carries a 4-byte MKB type word;
/// `& 0xffffff` selects the template (`0x31003`/`0x41003` → `MKB_v`,
/// `0xa1003` → `MKB12_v`, else `MKB%02u_v` with the type byte), and the
/// version is a separate field of the same record.
pub fn dump_name(info: &MkbInfo, volume: &str) -> String {
    let word = info.mkb_type.unwrap_or(0);
    let version = info.version.unwrap_or(0);
    let base = match word & 0x00ff_ffff {
        0x31003 | 0x41003 => format!("MKB_v{version}_"),
        0xa1003 => format!("MKB12_v{version}_"),
        _ => format!("MKB{:02}_v{version}_", (word >> 16) & 0xff),
    };
    format!("{base}{volume}.tgz")
}

/// Write `members` as one gzip of a ustar tar at `path`.
///
/// Hand-rolled ustar, like the store's hand-rolled zip reader: headers are
/// 512 bytes with the octal checksum, two zero blocks close the archive.
/// `mtime`, uid and gid are zeroed so the same input writes the same bytes —
/// a report that round-trips to the same sha1 every time is one a human can
/// diff before submitting.
pub fn write_ustar_gz(path: &std::path::Path, members: &[(&str, &[u8])]) -> std::io::Result<()> {
    let mut tar = Vec::new();
    for (name, body) in members {
        let mut hdr = [0u8; 512];
        let name_b = name.as_bytes();
        if name_b.len() > 100 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("member name {name} exceeds the 100-byte ustar field"),
            ));
        }
        hdr[..name_b.len()].copy_from_slice(name_b);
        put_octal(&mut hdr[100..], 0o644, 8); // mode
        put_octal(&mut hdr[108..], 0, 8); // uid
        put_octal(&mut hdr[116..], 0, 8); // gid
        put_octal(&mut hdr[124..], body.len() as u64, 12); // size
        put_octal(&mut hdr[136..], 0, 12); // mtime
        hdr[148..156].copy_from_slice(b"        "); // checksum blanks itself
        hdr[156] = b'0'; // typeflag: regular file
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let sum: u32 = hdr.iter().map(|&b| b as u32).sum();
        put_octal(&mut hdr[148..], sum as u64, 8);
        put_last_byte_space(&mut hdr[155]);
        tar.extend_from_slice(&hdr);
        tar.extend_from_slice(body);
        let pad = (512 - body.len() % 512) % 512;
        tar.resize(tar.len() + pad, 0);
    }
    tar.extend_from_slice(&[0u8; 1024]);

    let file = std::fs::File::create(path)?;
    let mut enc = flate2::write::GzEncoder::new(file, flate2::Compression::default());
    std::io::Write::write_all(&mut enc, &tar)?;
    enc.finish()?;
    Ok(())
}

/// Write an unsigned octal field with a trailing NUL, ustar style.
fn put_octal(field: &mut [u8], value: u64, width: usize) {
    let digits = format!("{:0width$o}", value, width = width - 1);
    field[..width - 1].copy_from_slice(&digits.as_bytes()[..width - 1]);
    field[width - 1] = 0;
}

/// The checksum field's last byte is a space, not NUL (ustar spec).
fn put_last_byte_space(field: &mut u8) {
    *field = b' ';
}
