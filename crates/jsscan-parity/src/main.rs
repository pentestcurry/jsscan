//! Compare two implementations of the platform.
//!
//! Every phase in `docs/RUST_PORT.md` closes on a gate, and every gate that can
//! be mechanical runs through this binary:
//!
//! - `store-diff` — two store copies, every table, ordered rows.
//!
//! The `corpus` and `extract` subcommands were phase-2/3 scaffolding for a
//! second implementation. After the cutover there is no second extractor to
//! compare against, and the self-bench harness lives in `jsscan-secrets`' own
//! test suite; the stubs were retired rather than duplicated.
//!
//! Exit codes: 0 identical, 1 differences found, 2 the comparison could not run.

use std::process::ExitCode;

mod store_diff;

#[derive(clap::Parser)]
#[command(
    name = "jsscan-parity",
    about = "Compare the Go and Rust implementations of the Attack Surface Platform",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Subcommand)]
enum Command {
    /// Row-level diff of every table in two store copies.
    StoreDiff(store_diff::Args),
}

fn main() -> ExitCode {
    let cli = <Cli as clap::Parser>::parse();
    match cli.command {
        Command::StoreDiff(args) => store_diff::run(&args),
    }
}
