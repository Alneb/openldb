//! Rules of the closed container pinned on the real `sdf.bin`, with no MakeMKV
//! binary needed. Each was established by running makemkvcon's own routine
//! (`python/dynamic/oracle_sdf_open.py`); these keep it from regressing.

mod common;

use ldb_openldb::{OpenLdbError, Sdf};

fn real_sdf() -> Option<Vec<u8>> {
    common::read(&common::container_path())
}

/// makemkvcon 1.18.4 `0x8267d0` scans `[split, count)` only, and the loader
/// (`0x825ce0`) takes `split = count - u16be@0x10`. Declaring zero
/// name-addressed rows therefore hides every dictionary, though no row changed.
#[test]
fn a_dictionary_before_the_split_is_not_a_dictionary() {
    let Some(data) = real_sdf() else { return };
    let sdf = Sdf::parse(data.clone()).expect("the real container parses");
    assert!(
        sdf.named_rows() > 0,
        "the real container has name-addressed rows"
    );
    let dict = sdf
        .dictionary(0)
        .expect("dictionary 0 opens in the real container");
    assert!(!dict.is_empty());

    let mut none_named = data;
    none_named[0x10] = 0;
    none_named[0x11] = 0;
    let sdf = Sdf::parse(none_named).expect("still a well-formed container");
    assert_eq!(
        sdf.named_split(),
        Some(sdf.records.len()),
        "the split is now past the last row"
    );
    assert!(
        matches!(sdf.dictionary(0), Err(OpenLdbError::NoDictionary(0))),
        "a type-4 row before the split must not be found"
    );
}
