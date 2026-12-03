//! Debug: replay warm decode vector 0 through the port, print per-call rc/out.
use ldb_wb::{
    mid_args, Engine, Obj, ABSORB, ABSORB_BASE, DECODE_MID_ID, MID, SQUEEZE_WORD, SQZ_ARG, SQZ_BASE,
};

fn main() {
    let v: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../whitebox/wb_vectors_184.json"
        ))
        .unwrap(),
    )
    .unwrap();
    let hex = |s: &str| -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };
    let objhex = v["meta"]["warm_obj_hex"].as_str().unwrap();
    let ob: Vec<u8> = hex(objhex);
    let rec = &v["decode_synth"][0];
    let payload = hex(rec["payload"].as_str().unwrap());
    println!("payload {:02x?}", payload,);
    println!("want out {:?}", rec["out"]);
    let mut o = Box::new([0u8; ldb_wb::OBJ_LEN]);
    o.copy_from_slice(&ob[..0x310]);
    let mut obj = Obj(o);
    let eng = match std::fs::read(
        std::path::PathBuf::from(std::env::var("HOME").unwrap_or_default())
            .join(".cache/mkv-warm-cores/warm184/banks_keyed.bin"),
    )
    .ok()
    .and_then(|d| ldb_wb::Banks::from_keyed(&d))
    {
        Some(b) => Engine::with_banks(b),
        None => Engine::new(),
    };
    let mut out = 0u32;
    for i in 0..4u32 {
        let w = u32::from_le_bytes(
            payload[i as usize * 4..i as usize * 4 + 4]
                .try_into()
                .unwrap(),
        );
        out = w;
        let rc = eng.call(&mut obj, &mut out, ABSORB, ABSORB_BASE + i, w);
        println!(
            "absorb {} w={:08x} base={:08x} rc={} out={:08x}",
            i,
            w,
            ABSORB_BASE + i,
            rc,
            out
        );
        if rc == 0 {
            return;
        }
    }
    let (lo, hi) = mid_args(DECODE_MID_ID);
    let rc = eng.call(&mut obj, &mut out, MID, lo, hi);
    println!("mid lo={:08x} hi={:08x} rc={} out={:08x}", lo, hi, rc, out);
    if rc == 0 || out == 0 {
        return;
    }
    for i in 0..4u32 {
        eng.call(&mut obj, &mut out, SQUEEZE_WORD, SQZ_BASE + i, SQZ_ARG);
        println!("squeeze {} out={:08x}", i, out);
    }
    // print obj head
    println!("obj head {:02x?}", &obj.0[..32]);
}
