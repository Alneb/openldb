//! Disassemble a `MovieObject.bdmv`, for investigating a real disc.
//!
//! Runs on the committed ALIEN skeleton; `$LDB_TREE` names another disc's dump.
//! It exists so a disc's navigation can be read without a drive attached, and
//! it asserts only that the file parses and every command disassembles.

mod common;

#[test]
fn dump_movie_objects() {
    let Some(tree) = common::Tree::investigated() else {
        return;
    };
    let path = tree.movie_object();
    let bytes = std::fs::read(&path).expect("the file must be readable");
    let mobj = ldb_disc::mobj::parse(&bytes).expect("MOBJ magic");
    assert!(
        !mobj.objects.is_empty(),
        "{} holds no movie object",
        path.display()
    );
    eprintln!(
        "[mobj]   {} object(s) in {}",
        mobj.objects.len(),
        path.display()
    );
    let only: Option<usize> = std::env::var("LDB_MOBJ_ONLY")
        .ok()
        .and_then(|s| s.parse().ok());
    for (i, o) in mobj.objects.iter().enumerate() {
        if only.is_some_and(|w| w != i) {
            continue;
        }
        eprintln!(
            "[mobj]   ---- object {i}: {} command(s) ----",
            o.commands.len()
        );
        for (at, cmd) in o.commands.iter().enumerate() {
            eprintln!("[mobj]   {at:>4}  {}", cmd.disassemble());
        }
    }
}
