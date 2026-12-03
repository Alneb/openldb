//! `ldb-net`: download and unwrap MakeMKV's update files. The same command is
//! `openldb store fetch`; both run `ldb_net_cli::main_with`.

use clap::Parser;

fn main() -> std::process::ExitCode {
    ldb_net_cli::main_with(ldb_net_cli::Args::parse(), false)
}
