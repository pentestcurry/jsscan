//! Compare two implementations of the platform.
//!
//! Every phase in `docs/RUST_PORT.md` closes on a gate, and every gate that can
//! be mechanical runs through this binary. Three subcommands, one per kind of
//! comparison:
//!
//! - `store-diff` — two store copies, every table, ordered rows.
//! - `corpus`     — the labelled secret corpus, both extractors (phase 2).
//! - `extract`    — JS route/param/label extraction, both parsers (phase 3).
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
    /// Secret-detector parity over a labelled CSV.
    Corpus {
        /// Labelled corpus, e.g. crates/jsscan-secrets/testdata/bench_self.csv
        #[arg(long)]
        csv: String,
    },
    /// JS extraction parity over a directory of bundles.
    Extract {
        /// Directory of .js files to extract from.
        #[arg(long)]
        dir: String,
    },
}

fn main() -> ExitCode {
    let cli = <Cli as clap::Parser>::parse();
    match cli.command {
        Command::StoreDiff(args) => store_diff::run(&args),
        Command::Corpus { csv } => not_yet("corpus", "phase 2", &csv),
        Command::Extract { dir } => not_yet("extract", "phase 3", &dir),
    }
}

fn not_yet(what: &str, phase: &str, arg: &str) -> ExitCode {
    eprintln!("jsscan-parity {what}: not available until {phase} (argument was {arg})");
    ExitCode::from(2)
}
