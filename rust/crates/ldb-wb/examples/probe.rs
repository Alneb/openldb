use ldb_wb::{
    consts16, decode, kt64, mid_args, Engine, Obj, ABSORB, ABSORB_BASE, DECODE_MID_ID, MID,
};

fn hex_dec(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn main() {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../whitebox/wb_vectors_184.json");
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let warm = hex_dec(v["meta"]["warm_obj_hex"].as_str().unwrap());
    let mut obj = Obj::default();
    obj.0.copy_from_slice(&warm);
    let eng = Engine::new();
    let rec = &v["decode_synth"][0];
    let payload: [u8; 16] = hex_dec(rec["payload"].as_str().unwrap())
        .try_into()
        .unwrap();
    let rows = rec["rows"].as_array().unwrap();
    for (i, row) in rows.iter().enumerate().take(4) {
        let w = u32le(&payload, i * 4);
        eng.store_folds(&mut obj.0[..], ABSORB, w, ABSORB_BASE + i as u32);
        let g = eng.walk_gate(&obj.0[..]);
        let d = eng.final_digest(&obj.0[..]);
        println!(
            "absorb {i}: want ret {} rax 1; got digest {d} gate {g}",
            row["ret"]
        );
    }
    let (lo, hi) = mid_args(DECODE_MID_ID);
    eng.store_folds(&mut obj.0[..], MID, lo, hi);
    println!(
        "mid: gate {} digest {}",
        eng.walk_gate(&obj.0[..]),
        eng.final_digest(&obj.0[..])
    );
    println!("want gate {} ", rows[4]["gate"]);
    // print obj slots after full recipe from decode
    let mut o2 = Obj::default();
    o2.0.copy_from_slice(&warm);
    let got = decode(&eng, &mut o2, &payload);
    println!(
        "decode -> {:?}",
        got.map(|b| b.iter().map(|x| format!("{:02x}", x)).collect::<String>())
    );
    println!("want {} out", rec["out"]);
    let _ = (consts16(0x1f5efc), kt64(0x1f6030));
}
