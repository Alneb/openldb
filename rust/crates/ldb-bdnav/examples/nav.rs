//! Smoke test: open a disc directory, start it as a player, pump the loop.
//!
//! Prints what the disc's own navigation says. Run against a decrypted dump, or
//! against a structure-only tree to exercise BD-J with no video present.
fn main() {
    let dir = std::env::args()
        .nth(1)
        .expect("usage: nav <disc dir> [--vfs]");
    if let Some(j) = ldb_bdnav::use_a_jvm_bdj_supports() {
        println!("[nav] BD-J needs Java <= 17; using {j}");
    }
    // `--vfs` routes the SAME tree through our own bd_open_files callbacks
    // instead of letting libbluray open it directly. Comparing the two isolates
    // the shim: identical behaviour means the callbacks are right, and any
    // difference is ours and not libbluray's.
    let via_vfs = std::env::args().any(|a| a == "--vfs");
    let opened = if via_vfs {
        println!("[nav] serving the tree through our own filesystem callbacks");
        ldb_bdnav::Disc::open_files(std::sync::Arc::new(ldb_bdnav::DirSource::new(&dir)))
    } else {
        ldb_bdnav::Disc::open_dir(std::path::Path::new(&dir))
    };
    let mut disc = match opened {
        Ok(d) => d,
        Err(e) => {
            eprintln!("[nav] {e}");
            std::process::exit(1);
        }
    };
    println!("[nav] titles libbluray offers: {}", disc.titles(0));
    if let Err(e) = disc.play() {
        eprintln!("[nav] {e}");
        std::process::exit(1);
    }
    // A menu spends most of its life producing events and no bytes, so the loop
    // is bounded by ITERATIONS rather than by bytes read.
    let mut buf = vec![0u8; 6144 * 16];
    let mut bytes = 0usize;
    for _ in 0..2000 {
        match disc.read(&mut buf) {
            Ok(r) => {
                bytes += r.bytes;
                match r.event {
                    ldb_bdnav::Event::None => {}
                    e => println!("[nav] {e:?}"),
                }
            }
            Err(e) => {
                println!("[nav] read stopped: {e}");
                break;
            }
        }
    }
    println!("[nav] {bytes} stream byte(s) read");
}
