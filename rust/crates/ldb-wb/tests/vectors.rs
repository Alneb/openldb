//! 1.18.4 warm-vector validation through the NATIVE replay harness
//! (WHITEBOX s23/s24): the static port model cannot reproduce the gate's
//! stage-2 walk (it pivots through real app functions - see lib.rs), so
//! the offline decoder is `whitebox/wb_replay184.c`, LD_PRELOADed into
//! the real 1.18.4 makemkvcon. At app exit the keyed singleton replays
//! the banked recipes; this test checks the outputs against
//! whitebox/wb_vectors_184.json.
//!
//! Skips (like the Idaho fixture) when the binary, harness, warm state or
//! vectors are absent from this machine.

use std::process::Command;

fn hex_dec(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Missing licensed artefacts and warm state are a documented `SKIPPED` by
/// default, so a fresh clone tests clean. The maintainer gate exports
/// `LDB_STRICT_FIXTURES=1` and gets the old failure instead.
fn missing(what: &str) {
    if std::env::var_os("LDB_STRICT_FIXTURES").is_some() {
        panic!("MISSING FIXTURE: {what} (LDB_STRICT_FIXTURES is set)");
    }
    eprintln!("SKIPPED: {what}; set LDB_STRICT_FIXTURES=1 to make this a failure");
}

fn repo(rel: &str) -> Option<std::path::PathBuf> {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .join(rel);
    p.exists().then_some(p)
}

fn require_all() -> Option<(
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
    serde_json::Value,
)> {
    let bin = repo("makemkv/1.18.4/bin/makemkvcon")?;
    let so = repo("whitebox/wb_replay184.so")?;
    let warm =
        std::path::PathBuf::from(std::env::var("HOME").ok()?).join(".cache/mkv-warm-cores/warm184");
    if !warm.join("warm184_obj.bin").exists() || !warm.join("warm184_buf.bin").exists() {
        return None;
    }
    let vj = repo("whitebox/wb_vectors_184.json")?;
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&vj).unwrap()).unwrap();
    Some((bin, so, warm, v))
}

/// Build the flat job file + parse the results file (WSR1 format, see
/// wb_replay184.c).
fn run_replay(
    bin: &std::path::Path,
    so: &std::path::Path,
    warm: &std::path::Path,
    v: &serde_json::Value,
) -> Option<Vec<(u8, [u8; 16])>> {
    let mut jobs: Vec<u8> = Vec::new();
    let push_job = |ty: u8, mid_id: i32, blk: &[u8], jobs: &mut Vec<u8>| {
        jobs.push(ty);
        jobs.extend_from_slice(&mid_id.to_le_bytes());
        jobs.extend_from_slice(blk);
    };
    for rec in v["decode_synth"].as_array().unwrap() {
        push_job(0, -2, &hex_dec(rec["payload"].as_str().unwrap()), &mut jobs);
    }
    for rec in v["unwrap"].as_array().unwrap() {
        let mut blk = Vec::new();
        blk.extend(hex_dec(rec["rec"].as_str().unwrap()));
        blk.extend(hex_dec(rec["ctx_a"].as_str().unwrap()));
        blk.extend(hex_dec(rec["ctx_b"].as_str().unwrap()));
        push_job(1, -2, &blk, &mut jobs);
    }
    let n: u32 = (v["decode_synth"].as_array().unwrap().len()
        + v["unwrap"].as_array().unwrap().len()) as u32;

    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "wb_replay184_test-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let inp = dir.join("jobs.bin");
    let outp = dir.join("results.bin");
    let mut f = vec![0x57, 0x53, 0x52, 0x31]; // WSR1 LE
    f.extend_from_slice(&n.to_le_bytes());
    f.extend_from_slice(&jobs);
    std::fs::write(&inp, f).unwrap();

    let home = dir.join("home");
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    // the version-check keying consumes the app key from the settings
    // record; without it the app skips the dispatcher entirely and the
    // singleton never keys (measured, session-060 cont.17). Sandbox the
    // real config dir like the capture recipe does.
    if let Ok(real) = std::env::var("HOME") {
        let src = std::path::Path::new(&real).join(".MakeMKV");
        if src.exists() {
            let status = Command::new("cp")
                .args([
                    "-r",
                    &src.to_string_lossy(),
                    &home.join(".MakeMKV").to_string_lossy(),
                ])
                .status()
                .expect("cp config");
            assert!(status.success());
        }
    }
    let settings = home.join(".MakeMKV/settings.conf");
    if !settings.exists() {
        missing("~/.MakeMKV/settings.conf is absent; the replay needs the app_Key (license) in it");
        return None;
    }
    let settings_len = std::fs::metadata(&settings).map(|m| m.len()).unwrap_or(0);
    if settings_len == 0 {
        missing(
            "~/.MakeMKV/settings.conf is empty; the replay needs the app_Key (license) in it \
             (restore the upstream copy or run a licensed makemkvcon once)",
        );
        return None;
    }

    let out = Command::new(bin)
        .args(["-r", "info", "file:/tmp/nonexistent"])
        .env("LD_PRELOAD", so)
        .env("WB_REPLAY_IN", &inp)
        .env("WB_REPLAY_OUT", &outp)
        .env("WB_WARM_DIR", warm)
        .env("HOME", &home)
        .env(
            "LD_LIBRARY_PATH",
            format!(
                "{}:{}",
                bin.parent()
                    .unwrap()
                    .parent()
                    .unwrap()
                    .join("lib")
                    .display(),
                bin.parent()
                    .unwrap()
                    .parent()
                    .unwrap()
                    .join("runtime-lib")
                    .display()
            ),
        )
        .output()
        .expect("spawn makemkvcon");
    assert!(
        outp.exists(),
        "replay produced no results (stderr: {})",
        String::from_utf8_lossy(&out.stderr)
    );

    let r = std::fs::read(&outp).unwrap();
    assert!(
        r.len() >= 8,
        "replay wrote {} byte(s) (status {}): stderr:\n{}",
        r.len(),
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(&r[..4], b"WSR1");
    let n = u32::from_le_bytes(r[4..8].try_into().unwrap());
    assert_eq!(n as usize, (r.len() - 8) / 17, "result count mismatch");
    Some(
        (8..r.len())
            .step_by(17)
            .map(|i| {
                (
                    r[i],
                    [
                        r[i + 1],
                        r[i + 2],
                        r[i + 3],
                        r[i + 4],
                        r[i + 5],
                        r[i + 6],
                        r[i + 7],
                        r[i + 8],
                        r[i + 9],
                        r[i + 10],
                        r[i + 11],
                        r[i + 12],
                        r[i + 13],
                        r[i + 14],
                        r[i + 15],
                        r[i + 16],
                    ],
                )
            })
            .collect(),
    )
}

#[test]
fn replay_decode_vectors() {
    let Some((bin, so, warm, v)) = require_all() else {
        missing("the 1.18.4 binary, replay harness, warm state or vector file is absent");
        return;
    };
    let Some(res) = run_replay(&bin, &so, &warm, &v) else {
        return;
    };
    let dec = &v["decode_synth"];
    for (i, rec) in dec.as_array().unwrap().iter().enumerate() {
        let (status, out) = res[i];
        let want = &rec["out"];
        if want.is_null() {
            assert_eq!(status, 0, "decode[{i}] expected fail");
        } else {
            assert_eq!(status, 1, "decode[{i}] expected pass");
            assert_eq!(
                &out[..],
                &hex_dec(want.as_str().unwrap())[..],
                "decode[{i}] mismatch"
            );
        }
    }
    assert_eq!(
        res.len(),
        dec.as_array().unwrap().len() + v["unwrap"].as_array().unwrap().len()
    );
}

#[test]
fn replay_unwrap_vectors() {
    let Some((bin, so, warm, v)) = require_all() else {
        missing("the 1.18.4 binary, replay harness, warm state or vector file is absent");
        return;
    };
    let Some(res) = run_replay(&bin, &so, &warm, &v) else {
        return;
    };
    let ndec = v["decode_synth"].as_array().unwrap().len();
    for (i, rec) in v["unwrap"].as_array().unwrap().iter().enumerate() {
        let (status, masked) = res[ndec + i];
        let want = &rec["uk"];
        if want.is_null() {
            assert_eq!(status, 0, "unwrap[{i}] expected fail");
        } else {
            assert_eq!(status, 1, "unwrap[{i}] expected pass");
            let uk = ldb_wb::lane_unmask(&masked);
            assert_eq!(
                &uk[..],
                &hex_dec(want.as_str().unwrap())[..],
                "unwrap[{i}] mismatch"
            );
        }
    }
}
