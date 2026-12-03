use ldb_wb::{consts16, feistel, obj0::PRISTINE_OBJ, prep, Banks, Variant};
fn main() {
    let banks = Banks::new();
    let hex = "63678037263d9bd54f172daedb50eca6";
    let w0 = u32::from_le_bytes([0x63, 0x67, 0x80, 0x37]);
    let _ = hex;
    // hypothesis A: IV@0x18 = fold(prep(val), consts16(sel), kt(fkt)) for step0
    let p = prep(w0);
    let salt = consts16(0x1f5efc);
    let acc = feistel(Variant::Fold, &banks, &p, &salt, &ldb_wb::kt64(0x1f6030));
    println!(
        "A acc12 = {}",
        acc.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    let real: Vec<u8> = std::fs::read("/tmp/wbdiff/real_1.bin").unwrap();
    println!(
        "real@0x18    = {}",
        real[0x18..0x24]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    println!(
        "real@0x30    = {}",
        real[0x30..0x3c]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    println!(
        "prist@0x18   = {}",
        PRISTINE_OBJ[0x18..0x24]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    println!(
        "prist@0x30   = {}",
        PRISTINE_OBJ[0x30..0x3c]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    // hypothesis B: IV@0x18 = core(slot0_pristine, acc)?
    let mut slot0 = [0u8; 16];
    slot0.copy_from_slice(&PRISTINE_OBJ[0x30..0x40]);
    let mut acc16 = [0u8; 16];
    acc16[..12].copy_from_slice(&acc);
    let co = feistel(
        Variant::Core,
        &banks,
        &slot0,
        &acc16,
        &ldb_wb::kt64(0x1f6070),
    );
    println!(
        "B core out12 = {}",
        co.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
}
