//! Replay a live 1.18.4 dispatcher capture (WBL3) through the walk184 gate.
//!
//! The capture (`whitebox/wb_live_disp.c`) records every `0x38de60` entry
//! (tag/a3/a4/flag/out/obj) and every internal indirect call. This example
//! feeds the recorded entries into the VM in order, starting from a caller
//! supplied index, and lets `WB_GATE_DISP` dump the VM's dispatch trace for
//! a diff against the live trace.
//!
//! ```text
//! WB_GATE_DISP=/tmp/vmtr.bin cargo run -p ldb-wb --release \
//!   --features walk184gate-blobs --example live_replay -- CAPTURE.bin --from N --to M
//! ```

use ldb_wb::{Engine, Obj};

fn hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn warm_obj() -> Option<Box<[u8; 0x310]>> {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../whitebox/wb_vectors_184.json");
    let s = std::fs::read_to_string(p).ok()?;
    let v: serde_json::Value = serde_json::from_str(&s).ok()?;
    let b = hex(v["meta"]["warm_obj_hex"].as_str()?)?;
    <[u8; 0x310]>::try_from(b).ok().map(Box::new)
}

fn u32_at(d: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(d[off..off + 4].try_into().unwrap())
}

fn main() {
    let mut path = None;
    let mut from = 0usize;
    let mut to = usize::MAX;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--from" => from = args.next().and_then(|v| v.parse().ok()).unwrap_or(from),
            "--to" => to = args.next().and_then(|v| v.parse().ok()).unwrap_or(to),
            _ => path = Some(a),
        }
    }
    let path = path.expect("capture path");
    let d = std::fs::read(&path).expect("read capture");
    assert_eq!(&d[..4], b"WBL3", "not a WBL3 capture");
    let n_ent = u32_at(&d, 4) as usize;
    let mut ents = Vec::with_capacity(n_ent);
    for i in 0..n_ent {
        let o = 8 + 36 * i;
        ents.push((
            u32_at(&d, o),
            u32_at(&d, o + 4),
            u32_at(&d, o + 8),
            u32_at(&d, o + 12),
            u32_at(&d, o + 16),
        ));
    }

    #[cfg(not(feature = "walk184gate-blobs"))]
    let eng = Engine::new();
    #[cfg(feature = "walk184gate-blobs")]
    let eng = Engine::new().with_walk184gate();
    let outsnap = std::env::var_os("WB_GATE_OUTSNAP").map(|p| {
        let b = std::fs::read(p).expect("out snapshot");
        assert_eq!(b.len(), n_ent * 0x20, "out snapshot size");
        b
    });
    let mut obj = match std::env::var_os("WB_GATE_OBJ") {
        Some(p) => {
            let b = std::fs::read(p).expect("object snapshot");
            assert_eq!(b.len(), 0x310, "object snapshot must be 0x310 bytes");
            let mut o = Obj(Box::new([0u8; 0x310]));
            o.0.copy_from_slice(&b);
            o
        }
        None => {
            let Some(warm) = warm_obj() else {
                eprintln!("SKIPPED: 1.18.4 warm object missing");
                return;
            };
            Obj(warm.clone())
        }
    };
    let to = to.min(ents.len());
    let mut panics = 0usize;
    for i in from..to {
        let (_, tag, a3, a4, flag) = ents[i];
        if let Some(s) = &outsnap {
            eng.set_out_init(&s[i * 0x20..(i + 1) * 0x20]);
        }
        let mut out = 0u32;
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            eng.call6(&mut obj, &mut out, tag, a3, a4, flag)
        }));
        match r {
            Ok(rc) => println!("RC {i} tag={tag:#x} a3={a3:#x} a4={a4:#x} flag={flag} rc={rc:#x} out={out:#x}"),
            Err(_) => {
                panics += 1;
                println!("PANIC {i} tag={tag:#x} a3={a3:#x} a4={a4:#x}");
            }
        }
    }
    println!("done from={from} to={to} panics={panics}");
}
