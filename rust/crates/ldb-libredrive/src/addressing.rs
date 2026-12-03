//! How a record is addressed: by per-type seed, or by name.
//!
//! Ported from `libredrive.py:332-462`. A record is reachable **two** ways and a
//! consumer that knows only one has a blind spot it cannot see.

use ldb_openldb::{OpenLdbError, Record, Sdf};
use sha1::{Digest, Sha1};

use crate::LibreDriveError;

/// makemkvcon `0x830756` — a per-type seed becomes a tag and a key mask.
///
/// The seed is `[u16be payload_len][payload]`; the hash covers the payload
/// preceded by one domain-separator byte, which **physically overwrites** the
/// seed's own low length byte (0 for the tag, 1 for the mask).
pub fn seed_to_tag(seed: &[u8]) -> Result<([u8; 16], [u8; 16]), LibreDriveError> {
    let n = seed.len();
    if n < 2 {
        return Err(LibreDriveError::Seed(format!("malformed seed: {n} B")));
    }
    let declared = usize::from(u16::from_be_bytes([seed[0], seed[1]]));
    if declared + 2 != n || !(2..=0x200).contains(&n) {
        return Err(LibreDriveError::Seed(format!(
            "malformed seed: {n} B, declares {declared}"
        )));
    }
    let mut buf = seed.to_vec();
    buf[1] = 0;
    let tag = first16(&Sha1::digest(&buf[1..n]));
    buf[1] = 1;
    let keymask = first16(&Sha1::digest(&buf[1..n]));
    Ok((tag, keymask))
}

fn first16(d: &[u8]) -> [u8; 16] {
    let mut o = [0u8; 16];
    o.copy_from_slice(&d[..16]);
    o
}

/// The front-door names, **read from makemkvcon** — not guessed (session-021).
///
/// This used to be a seven-entry list described in its own docstring as "a
/// CANDIDATE list, not a proven one". Four of the seven were invented, which is
/// exactly the kind of path the original does not have.
///
/// Ground truth: `FUN_0068cb30` is the SDF record runner (it verifies the magic
/// with `cmp DWORD PTR [r8],0x30464453` = `"SDF0"`) and its **second** argument
/// is the front-door name. It has three call sites and their `esi` values are
/// the whole list:
///
/// ```text
/// 0x6b6f8d   mov esi,0x20bca4   -> .rodata "auto"
/// 0x6c548d   mov esi,0x20e1d5   -> .rodata "id"
/// 0x6b6d0a   mov esi,0x0        -> NULL
/// 0x6c53d1   mov esi,0x0        -> NULL
/// ```
///
/// and a NULL name becomes the EMPTY string inside the runner (`0x68cb69`).
pub const SDF_USER_NAMES: [&str; 3] = ["auto", "", "id"];

/// Record key types whose SEED program only ever reads.
///
/// This is the SAFETY classification, not a list of what a container holds --
/// ask [`present_record_types`] for that. `libredrive.py:71-73`.
pub const READ_ONLY_TYPES: [u16; 2] = [1, 2];

/// Record key types whose seed program statically contains a vendor WRITE
/// BUFFER beside its microcode-window read.
///
/// On the Pioneer that branch is measurably not taken, but "not taken on one
/// drive" is not "cannot happen", so type 5 stays opt-in: **default-deny on a
/// branch we cannot prove is never reached.**
pub const DRIVE_WRITING_TYPES: [u16; 1] = [5];

/// The names makemkvcon tries for `buf = SHA1(name)[0..16] || salt`, in order
/// (1.18.4 `0x826540`): the whole buffer, then the buffer cut at each `':'`
/// from the right, then the bare 16-byte hash.
///
/// On a miss the engine strips the buffer back to the previous `':'` and
/// retries, so a drive matches by the **longest prefix** of its autodetect
/// string that has a record. That is how one container serves many models.
/// The bare hash is what finds records that belong to no drive at all.
pub fn salt_prefixes(buf: &[u8]) -> Vec<&[u8]> {
    // The binary never cuts shorter than 17 bytes: a 0x3A inside the hash, or
    // as the salt's first byte, is not a separator.
    const SHORTEST_CUT: usize = NAME_HASH_LEN + 1;
    let mut out = vec![buf];
    let mut i = buf.len();
    while i > SHORTEST_CUT {
        let Some(j) = buf[SHORTEST_CUT..i].iter().rposition(|b| *b == b':') else {
            break;
        };
        i = SHORTEST_CUT + j;
        out.push(&buf[..i]);
    }
    if buf.len() > NAME_HASH_LEN {
        out.push(&buf[..NAME_HASH_LEN]);
    }
    out
}

/// Bytes of `SHA1(name)` that open a lookup buffer.
pub const NAME_HASH_LEN: usize = 16;

/// One record reached by the name route.
pub struct NamedHit {
    pub index: i32,
    pub key: u16,
    pub payload: Vec<u8>,
    pub aes_key: [u8; 16],
    pub user_name: String,
    pub salt_prefix: Vec<u8>,
}

/// The record key of a name-addressed row.
pub const NAMED_RECORD_KEY: u16 = 0x003;

/// Every record the name salt addresses directly, decrypted.
///
/// `name = SHA1(user_name)[0:16] || autodetect_string`, with the `':'`-prefix
/// fallback. Established in session-003, re-proved in session-010.
pub fn unseal_for_salt(sdf: &Sdf, salt: &[u8]) -> Vec<NamedHit> {
    let mut out = Vec::new();
    for uname in SDF_USER_NAMES {
        out.extend(unseal_by_name(sdf, uname, salt));
    }
    out
}

/// One name -> every record that name addresses, decrypted.
///
/// Generalized out of [`unseal_for_salt`] because not every name route starts
/// from `SDF_USER_NAMES`: record #1020 — the `0x2008` host service — is
/// addressed by the bare `SHA-1("makemkvcon")` with **no drive salt appended**
/// (makemkvcon 1.18.4 `0x830310`, the final step of its name chain). Same
/// lookup mechanics, different name and an empty salt.
pub fn unseal_by_name(sdf: &Sdf, uname: &str, salt: &[u8]) -> Vec<NamedHit> {
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut base = first16(&Sha1::digest(uname.as_bytes())).to_vec();
    base.extend_from_slice(salt);
    for cand in salt_prefixes(&base) {
        let (tag, keymask) = Sdf::name_tag_and_keymask(cand);
        for (index, aes_key, payload) in
            unseal_matching(sdf, NAMED_RECORD_KEY, &tag, &keymask, &mut seen)
        {
            out.push(NamedHit {
                index,
                key: NAMED_RECORD_KEY,
                payload,
                aes_key,
                user_name: uname.to_string(),
                salt_prefix: cand[16..].to_vec(),
            });
        }
    }
    out
}

/// The one implementation of "a tag and key mask address a record": filter by
/// record key and tag, unwrap the key, decrypt — a tag collision is stepped
/// over, not fatal. Every addressing route (name, seed) scans its records
/// through this, so the unwrap-and-decrypt discipline cannot drift between
/// them.
///
/// `seen` dedups across the caller's candidate iterations (a record two
/// prefixes both reach is reported once); a route with a single tag passes a
/// fresh set, which dedups nothing and costs a lookup per hit.
///
/// Returns `(index, aes_key, payload)`; callers build their own hit types on
/// it.
pub(crate) fn unseal_matching(
    sdf: &Sdf,
    key: u16,
    tag: &[u8; 16],
    keymask: &[u8; 16],
    seen: &mut std::collections::BTreeSet<i32>,
) -> Vec<(i32, [u8; 16], Vec<u8>)> {
    let mut out = Vec::new();
    for rec in &sdf.records {
        if rec.key() != key || rec.tag.as_ref() != Some(tag) || seen.contains(&rec.index) {
            continue;
        }
        let Some(wrapped) = rec.wrapped else { continue };
        // A tag match that does not open is skipped, not fatal: makemkvcon's
        // seeded (1.18.4 `0x826210`) and named (`0x826660`) lookups both keep
        // scanning.
        let Ok(aes_key) = Sdf::unwrap_key(&wrapped, keymask) else {
            continue;
        };
        let Ok((payload, _)) = sdf.get(rec, &aes_key) else {
            continue;
        };
        seen.insert(rec.index);
        out.push((rec.index, aes_key, payload));
    }
    out
}

/// One record a seed addressed: its index, the AES key that opened it, and the
/// decrypted payload.
pub type SeedHit = (i32, [u8; 16], Vec<u8>);

/// A seed -> every record it addresses, decrypted.
///
/// The one implementation of "a seed names a record and unwraps its key", so the
/// report path and the unlock path cannot drift into two versions of the same
/// three lines.
pub fn unseal_for_seed(sdf: &Sdf, key: u16, seed: &[u8]) -> Result<Vec<SeedHit>, LibreDriveError> {
    let (tag, keymask) = seed_to_tag(seed)?;
    let mut seen = std::collections::BTreeSet::new();
    Ok(unseal_matching(sdf, key, &tag, &keymask, &mut seen))
}

/// Which record key types this container actually holds.
///
/// Asked rather than hardcoded: on the LG BU40N the type-5 seed returns
/// `0xFF09E002` while types 1 and 2 answer; on the Pioneer it is the other way
/// round. Neither drive is special — the container knows.
pub fn present_record_types(sdf: &Sdf) -> Vec<u16> {
    let mut types: Vec<u16> = sdf.records.iter().map(Record::key).collect();
    types.sort_unstable();
    types.dedup();
    types
}

impl From<OpenLdbError> for LibreDriveError {
    fn from(e: OpenLdbError) -> Self {
        LibreDriveError::Dataset(e.to_string())
    }
}

#[cfg(test)]
mod salt_prefix_tests {
    use super::*;

    #[test]
    fn cuts_only_in_the_salt_and_ends_with_the_bare_hash() {
        // A ':' inside the hash and one as the salt's first byte: neither is a cut.
        let mut buf = vec![b'h'; 16];
        buf[5] = b':';
        buf.extend_from_slice(b":PIONEER:BD-RW:UD04");
        let got: Vec<usize> = salt_prefixes(&buf).iter().map(|c| c.len()).collect();
        assert_eq!(got, vec![35, 30, 24, 16]);
    }

    #[test]
    fn a_bare_hash_is_tried_once() {
        assert_eq!(salt_prefixes(&[7u8; 16]).len(), 1);
    }
}
