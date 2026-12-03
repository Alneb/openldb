//! Debug: run one ABSORB call from the pristine obj and print intermediates
//! (post-fold obj, gate, digest) for diffing against the Python model.
use ldb_wb::{Engine, Obj, ABSORB};

fn main() {
    let eng = Engine::new();
    let mut obj = Obj::default();
    println!(
        "pristine {}",
        obj.0
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<String>()
    );

    eng.store_folds(&mut obj.0[..], ABSORB, 0, 1_001_066_277);
    println!(
        "postfold {}",
        obj.0
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<String>()
    );
    println!(
        "iv_b4 {}",
        obj.0[0xb4..0xc0]
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<String>()
    );
    println!(
        "seed_6c {}",
        obj.0[0x6c..0x78]
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<String>()
    );

    let gate = eng.walk_gate(&obj.0[..]);
    let dig = eng.final_digest(&obj.0[..]);
    println!("gate {} digest {}", gate, dig);

    let mut o = Obj::default();
    let mut out = 0u32;
    let rc = eng.call(&mut o, &mut out, ABSORB, 0, 1_001_066_277);
    println!("call rc {} out {}", rc, out);
}
