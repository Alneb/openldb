//! The live path belongs to mpv, and mpv owns the window.
//!
//! Two things are worth a process-level test because they are properties of the
//! *binary*, not of a function:
//!
//! * It must not link X11 (or Wayland) itself. The user's directive is a
//!   Wayland-only design with no X11 path anywhere; a check that reads the
//!   dynamic section is the only one that would notice a dependency creeping
//!   back in through a crate.
//! * `--mpv-socket` must fail with a message that names mpv when nothing is
//!   listening. "No such file or directory" from a Unix socket is the least
//!   useful thing to print at someone who forgot `--input-ipc-server`.

use std::path::Path;
use std::process::Command;

#[test]
fn the_player_links_neither_x11_nor_wayland() {
    let exe = env!("CARGO_BIN_EXE_openldb-play");
    let Ok(out) = Command::new("ldd").arg(exe).output() else {
        eprintln!("SKIPPED: no ldd on this system");
        return;
    };
    let linked = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
    for library in ["libx11", "libxcb", "libwayland", "libxkbcommon"] {
        assert!(
            !linked.contains(library),
            "openldb-play links {library}; the window belongs to mpv:\n{linked}"
        );
    }
}

#[test]
fn a_missing_mpv_socket_is_a_named_error() {
    let disc = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../data/disc/discs/bdj-mini");
    let missing = std::env::temp_dir().join("openldb-no-such-mpv.sock");
    let _ = std::fs::remove_file(&missing);

    let out = Command::new(env!("CARGO_BIN_EXE_openldb-play"))
        .arg("--disc-dir")
        .arg(&disc)
        .arg("--mpv-socket")
        .arg(&missing)
        .arg("--seconds")
        .arg("1")
        .output()
        .expect("openldb-play runs");

    assert!(
        !out.status.success(),
        "a missing mpv socket must fail, not play to nobody"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("mpv is not listening") && err.contains("--input-ipc-server"),
        "the error must name mpv and the flag that fixes it:\n{err}"
    );
}
