#![cfg(feature = "walk17-blobs")]
use ldb_wb::walk17::{Engine17, ABSORB};

#[test]
fn pre_walk_matches_oracle() {
    let want = match std::fs::read("/tmp/oracle_pre.bin") {
        Ok(w) => w,
        Err(e) => {
            if std::env::var_os("LDB_STRICT_FIXTURES").is_some() {
                panic!("MISSING FIXTURE: /tmp/oracle_pre.bin ({e})");
            }
            eprintln!(
                "SKIPPED: /tmp/oracle_pre.bin ({e}); set LDB_STRICT_FIXTURES=1 to make this a failure"
            );
            return;
        }
    };
    let payload = <[u8; 16]>::try_from(
        (0..16)
            .map(|i| {
                u8::from_str_radix(&"63678037263d9bd54f172daedb50eca6"[2 * i..2 * i + 2], 16)
                    .unwrap()
            })
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let w = u32::from_le_bytes(payload[0..4].try_into().unwrap());
    let mut e = Engine17::new();
    e.prime_out(w);
    let got = e.pre_walk(ABSORB, 0, w);
    let diffs: Vec<usize> = (0..0x310).filter(|&i| got[i] != want[i]).collect();
    eprintln!(
        "diff bytes: {} {:?}",
        diffs.len(),
        &diffs[..diffs.len().min(24)]
    );
    assert!(diffs.is_empty());
}
