//! Link libbluray through pkg-config, and say so when it is missing.
//!
//! No `pkg-config` crate dependency: the one thing needed here is a link flag,
//! and shelling out to `pkg-config` is four lines against a build-dependency
//! that would have to be vendored into every offline build of this workspace.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let out = std::process::Command::new("pkg-config")
        .args(["--libs", "libbluray"])
        .output();
    match out {
        Ok(o) if o.status.success() => {
            for flag in String::from_utf8_lossy(&o.stdout).split_whitespace() {
                if let Some(lib) = flag.strip_prefix("-l") {
                    println!("cargo:rustc-link-lib={lib}");
                } else if let Some(dir) = flag.strip_prefix("-L") {
                    println!("cargo:rustc-link-search=native={dir}");
                }
            }
        }
        // Named rather than a bare link failure three screens later: the fix is
        // installing a package, and that is worth saying in the words a person
        // would type.
        _ => panic!(
            "libbluray not found by pkg-config. It is what implements BD-J and the \
             menus; install its development package (Fedora: libbluray-devel)."
        ),
    }
}
