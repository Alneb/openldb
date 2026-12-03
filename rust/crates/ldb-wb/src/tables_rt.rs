//! Runtime source of the vendor-derived whitebox tables.
//!
//! The 24 ANF-reduced banks, the consts blob and the output salt are
//! MakeMKV-derived `.rodata`; none of them is shipped in the repository. This
//! module asks `ldb-wbgen` for them once per process: it reads the cache pack
//! (`$LDB_WB_TABLES`, else `$XDG_CACHE_HOME/openldb/whitebox-tables-v1.bin`),
//! and if that is absent it extracts and verifies them from a discovered
//! `makemkvcon`, then caches the pack atomically.
//!
//! Failure is explicit: callers get the generator's message, which names the
//! three ways to supply the tables. Nothing silently substitutes empty banks.

use std::sync::LazyLock;

/// One ANF-reduced bank in owned form (the generator's `const` form is
/// compile-time data; this is the runtime equivalent).
pub struct AnfTable {
    /// Live index-cube width, `mask+1` entries.
    pub bits: u32,
    /// Nonzero-monomial bitmap over the live cube, 64 monomials per word.
    pub nz: Box<[u64]>,
    /// Coefficients in ascending monomial order.
    pub coeffs: Box<[u32]>,
}

/// Everything the engine needs from the generator, loaded once.
pub struct Tables {
    pub banks: Vec<AnfTable>,
    pub consts: Box<[u8]>,
    pub out_salt: [u8; 16],
}

static TABLES: LazyLock<Result<Tables, String>> = LazyLock::new(load);

fn load() -> Result<Tables, String> {
    let t = ldb_wbgen::load_or_generate().map_err(|e| e.to_string())?;
    if t.reduced.len() != 24 {
        return Err(format!(
            "table pack has {} banks, expected 24",
            t.reduced.len()
        ));
    }
    Ok(Tables {
        banks: t
            .reduced
            .into_iter()
            .map(|r| AnfTable {
                bits: r.bits,
                nz: r.nz.into_boxed_slice(),
                coeffs: r.coeffs.into_boxed_slice(),
            })
            .collect(),
        consts: t.consts.into_boxed_slice(),
        out_salt: t.out_salt,
    })
}

/// Load the tables, or report why they are unavailable.
pub fn get() -> Result<&'static Tables, String> {
    TABLES.as_ref().map_err(|e| e.clone())
}

/// The loaded tables; panics with the generator's message if unavailable.
/// Used only by infallible legacy entry points (`Banks::new`, `consts16`);
/// new code should call [`get`].
pub fn tables() -> &'static Tables {
    get().unwrap_or_else(|e| panic!("ldb-wb: whitebox tables unavailable: {e}"))
}

pub fn consts() -> &'static [u8] {
    &tables().consts
}

pub fn out_salt() -> &'static [u8; 16] {
    &tables().out_salt
}
