//! Decode ONE record and print the result or the exact error -- the debugging
//! front end for the sweep's ERR lines.
//!
//! ```text
//! unwrap_one <ct-hex> [encUK-hex]
//! ```

use ldb_unwrap::Unwrapper;

fn hex16(s: &str) -> [u8; 16] {
    let mut a = [0u8; 16];
    for (i, b) in a.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
    }
    a
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let rec = hex16(&a[1]);
    let ctx = if a.len() > 2 { hex16(&a[2]) } else { [0u8; 16] };
    let mut uw = Unwrapper::open_dir(ldb_unwrap::default_core_dir().unwrap()).unwrap();
    // First decode on the fresh machine, then a second after reset: the pair
    // distinguishes "this record fails" from "the machine was spent".
    let r1 = uw.decode_and_unwrap(&rec, &ctx, &[0u8; 16]);
    println!("fresh:    {:?}", r1.map(|(p, k)| (hex(&p), hex(&k))));
    uw.reset();
    let r2 = uw.decode_and_unwrap(&rec, &ctx, &[0u8; 16]);
    println!("after reset: {:?}", r2.map(|(p, k)| (hex(&p), hex(&k))));
    uw.reset();
    let zero16 = [0u8; 16];
    let r3 = uw.decode_record(&zero16);
    println!("zero record: {:?}", r3.map(|k| hex(&k)));
}

fn hex(b: &[u8; 16]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
