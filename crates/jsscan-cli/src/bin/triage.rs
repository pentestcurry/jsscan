//! `jsscan-triage` — the offline triage CLI over the ported store and policy.
//!
//! Works on a store copy by convention. `introspect` writes only
//! `policy_status`/`token_meta_json`, the two columns `internal/policy` owns in
//! the Go tree; every other subcommand is read-only.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use jsscan_policy::{Finding, Meta, Peer};
use jsscan_store::Store;

const DEFAULT_BENCH: &str = "crates/jsscan-secrets/testdata/bench_self.csv";

#[derive(Parser)]
#[command(
    name = "jsscan-triage",
    version,
    about = "Offline triage over a scanner store"
)]
struct Cli {
    /// The store file (use a copy; the server holds the live one open).
    #[arg(long, default_value = "data/scans.db")]
    db: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// One-line funnel: total, demoted, needs-bind, escalated, invalid, unclassified.
    Status,
    /// Funnel + bound endpoints + blast radius + unbound audit + sink census.
    Correlate {
        #[arg(long, default_value_t = 60)]
        limit: i64,
    },
    /// Per-type field report, with verbatim samples.
    Dossier {
        #[arg(long)]
        scan: String,
        #[arg(long = "type")]
        type_name: Option<String>,
        #[arg(long, default_value_t = 5)]
        samples: usize,
    },
    /// Append one labelled row to the self-bench corpus.
    Record {
        #[arg(long)]
        label: String,
        #[arg(long)]
        category: String,
        #[arg(long, default_value = "plain")]
        context: String,
        #[arg(long)]
        value: String,
        #[arg(long, default_value = DEFAULT_BENCH)]
        bench: PathBuf,
    },
    /// Classify every stored secret and write policy_status/token_meta_json.
    Introspect {
        #[arg(long)]
        scan: String,
    },
    /// Counts of detector types, verifiable types and self-bench rows.
    Registry {
        /// Print the detector type names, one per line, instead of counts.
        #[arg(long)]
        types: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("jsscan-triage: {error}");
            ExitCode::from(1)
        }
    }
}

fn open_store(path: &Path) -> Result<Store, String> {
    if std::env::var_os("JSSCAN_WORK_DIR").is_some() && path.to_string_lossy().starts_with("/mnt/")
    {
        return Err(
            "JSSCAN_WORK_DIR is set and the store path is under /mnt: the open would be \
             redirected and your writes would not reach this file. Unset it or pass an ext4 copy."
                .to_string(),
        );
    }
    Store::open(path).map_err(|error| format!("open {}: {error}", path.display()))
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Registry { types } => {
            if types {
                let mut names: Vec<&str> = jsscan_secrets::registry()
                    .iter()
                    .map(|pattern| pattern.type_name)
                    .collect();
                names.sort_unstable();
                names.dedup();
                for name in names {
                    println!("{name}");
                }
                return Ok(());
            }
            let stats = jsscan_secrets::registry_stats();
            let bench = std::fs::read_to_string(DEFAULT_BENCH)
                .map(|text| {
                    text.lines()
                        .skip(1)
                        .filter(|line| !line.trim().is_empty())
                        .count()
                })
                .unwrap_or(0);
            println!(
                "detector_types={} pattern_rows={} verifiable={} bench_rows={bench}",
                stats.detector_types, stats.pattern_rows, stats.verifiable
            );
            Ok(())
        }
        Command::Status => {
            let store = open_store(&cli.db)?;
            let stats = jsscan_correlate::funnel(&store).map_err(|e| e.to_string())?;
            println!(
                "total={} demoted={} needs_bind={} escalated={} invalid={} unclassified={}",
                stats.total,
                stats.demoted,
                stats.needs_bind,
                stats.escalated,
                stats.invalid,
                stats.unclassified
            );
            Ok(())
        }
        Command::Correlate { limit } => {
            let store = open_store(&cli.db)?;
            let stats = jsscan_correlate::funnel(&store).map_err(|e| e.to_string())?;
            println!(
                "funnel: total={} demoted={} needs_bind={} escalated={} invalid={} unclassified={}",
                stats.total,
                stats.demoted,
                stats.needs_bind,
                stats.escalated,
                stats.invalid,
                stats.unclassified
            );
            let bound =
                jsscan_correlate::bound_endpoints(&store, limit).map_err(|e| e.to_string())?;
            println!("\nbound endpoints ({}):", bound.len());
            for row in &bound {
                println!(
                    "  {} {} {} -> {} {} ({})",
                    row.scan_id, row.r#type, row.value, row.method, row.endpoint, row.param
                );
            }
            let blast = jsscan_correlate::blast_top(&store, 2, limit).map_err(|e| e.to_string())?;
            println!("\nblast radius ({}):", blast.len());
            for row in &blast {
                println!(
                    "  {} {} in {} bundle(s), {} scan(s)",
                    row.r#type, row.value, row.bundles, row.scans
                );
            }
            let unbound =
                jsscan_correlate::unbound_top(&store, limit).map_err(|e| e.to_string())?;
            println!("\nunbound high-entropy audit ({}):", unbound.len());
            for row in &unbound {
                println!(
                    "  {} {} in {} bundle(s)",
                    row.r#type, row.value, row.bundles
                );
            }
            let sinks = jsscan_correlate::sink_top(&store).map_err(|e| e.to_string())?;
            println!("\nsink census ({}):", sinks.len());
            for row in &sinks {
                println!("  {} {}", row.r#type, row.bundles);
            }
            Ok(())
        }
        Command::Dossier {
            scan,
            type_name,
            samples,
        } => {
            let store = open_store(&cli.db)?;
            if !store.scan_exists(&scan).map_err(|e| e.to_string())? {
                return Err(format!("scan {scan} not found"));
            }
            let rows = jsscan_store::load_secrets(&store, &scan).map_err(|e| e.to_string())?;
            let mut by_type: BTreeMap<String, TypeStat> = BTreeMap::new();
            let mut distinct_values = BTreeSet::new();
            for row in &rows {
                distinct_values.insert((row.r#type.clone(), row.value.clone()));
                let stat = by_type.entry(row.r#type.clone()).or_default();
                stat.rows += 1;
                stat.values.insert(row.value.clone());
                match row.verified {
                    Some(true) => stat.live += 1,
                    Some(false) => stat.not_confirmed += 1,
                    None => stat.unchecked += 1,
                }
                let policy = row.policy_status.as_str();
                if policy.starts_with("DEMOTED") {
                    stat.demoted += 1;
                } else if policy.is_empty() || policy == "UNCLASSIFIED" {
                    stat.unclassified += 1;
                }
            }
            println!(
                "scan {scan}: {} row(s), {} distinct value(s)",
                rows.len(),
                distinct_values.len()
            );
            println!(
                "{:<34} {:>6} {:>7} {:>5} {:>9} {:>9} {:>8} {:>12}",
                "type",
                "rows",
                "values",
                "live",
                "not_conf",
                "unchecked",
                "demoted",
                "unclassified"
            );
            for (name, stat) in &by_type {
                println!(
                    "{name:<34} {:>6} {:>7} {:>5} {:>9} {:>9} {:>8} {:>12}",
                    stat.rows,
                    stat.values.len(),
                    stat.live,
                    stat.not_confirmed,
                    stat.unchecked,
                    stat.demoted,
                    stat.unclassified
                );
            }
            if let Some(wanted) = type_name {
                let matching: Vec<_> = rows
                    .iter()
                    .filter(|row| row.r#type == wanted)
                    .take(samples)
                    .collect();
                println!("\nsamples for {wanted} ({}):", matching.len());
                for row in matching {
                    println!("  {}  [{}]  {}", row.value, row.severity, row.source_url);
                }
            }
            Ok(())
        }
        Command::Record {
            label,
            category,
            context,
            value,
            bench,
        } => {
            let existing = std::fs::read_to_string(&bench).unwrap_or_default();
            let needle = format!(",{value}");
            if existing.lines().any(|line| line.ends_with(&needle)) {
                println!("already recorded: {value}");
                return Ok(());
            }
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&bench)
                .map_err(|error| format!("open {}: {error}", bench.display()))?;
            writeln!(file, "{label},{category},{context},{value}")
                .map_err(|error| error.to_string())?;
            println!("recorded {label}/{category} — re-run TestSelfBenchCorpus");
            Ok(())
        }
        Command::Introspect { scan } => {
            let store = open_store(&cli.db)?;
            if !store.scan_exists(&scan).map_err(|e| e.to_string())? {
                return Err(format!("scan {scan} not found"));
            }
            let rows = jsscan_store::load_secrets(&store, &scan).map_err(|e| e.to_string())?;
            // Peers are the other findings from the same body: the GA4 pair and
            // the AWS pair are the composite credentials policy reads.
            let mut peers_by_url: HashMap<String, Vec<Peer>> = HashMap::new();
            for row in &rows {
                peers_by_url
                    .entry(row.source_url.clone())
                    .or_default()
                    .push(Peer {
                        r#type: row.r#type.clone(),
                        value: row.value.clone(),
                    });
            }

            let mut updated = 0usize;
            let mut statuses: BTreeMap<&'static str, usize> = BTreeMap::new();
            for row in &rows {
                let peers = peers_by_url
                    .get(&row.source_url)
                    .map(|all| {
                        all.iter()
                            .filter(|peer| peer.r#type != row.r#type || peer.value != row.value)
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default();
                let finding = Finding {
                    r#type: row.r#type.clone(),
                    value: row.value.clone(),
                    context: row.context.clone(),
                    source_url: row.source_url.clone(),
                    peers,
                };
                let meta = Meta {
                    claims: jsscan_policy::decode_jwt(&row.value).unwrap_or_default(),
                    aws_account: jsscan_policy::aws_account_id(&row.value).unwrap_or_default(),
                    gh_checksum: String::new(),
                };
                let verdict = jsscan_policy::classify(&finding, &meta);
                *statuses.entry(verdict.status).or_default() += 1;
                let meta_json = serde_json::json!({
                    "claims": meta.claims,
                    "aws_account": meta.aws_account,
                    "reason": verdict.reason,
                })
                .to_string();
                let conn = store.db();
                if conn
                    .execute(
                        "UPDATE scan_secrets SET policy_status=?1, token_meta_json=?2
                         WHERE scan_id=?3 AND type=?4 AND value=?5",
                        [
                            verdict.status,
                            meta_json.as_str(),
                            scan.as_str(),
                            row.r#type.as_str(),
                            row.value.as_str(),
                        ],
                    )
                    .is_ok()
                {
                    updated += 1;
                }
            }
            println!("scan {scan}: updated {updated} row(s)");
            for (status, count) in statuses {
                println!("  {status}: {count}");
            }
            Ok(())
        }
    }
}

#[derive(Default)]
struct TypeStat {
    rows: usize,
    values: BTreeSet<String>,
    live: usize,
    not_confirmed: usize,
    unchecked: usize,
    demoted: usize,
    unclassified: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_store_defaults_and_status_needs_no_flags() {
        let cli = Cli::try_parse_from(["jsscan-triage", "status"]).expect("parse");
        assert_eq!(cli.db.to_string_lossy(), "data/scans.db");
        assert!(matches!(cli.command, Command::Status));
    }

    #[test]
    fn dossier_requires_a_scan_and_defaults_its_sample_count() {
        assert!(Cli::try_parse_from(["jsscan-triage", "dossier"]).is_err());
        let cli = Cli::try_parse_from([
            "jsscan-triage",
            "--db",
            "/tmp/copy.db",
            "dossier",
            "--scan",
            "s1",
            "--type",
            "jwt",
        ])
        .expect("parse");
        assert_eq!(cli.db.to_string_lossy(), "/tmp/copy.db");
        match cli.command {
            Command::Dossier {
                scan,
                type_name,
                samples,
            } => {
                assert_eq!(scan, "s1");
                assert_eq!(type_name.as_deref(), Some("jwt"));
                assert_eq!(samples, 5);
            }
            _ => panic!("expected dossier"),
        }
    }

    #[test]
    fn registry_takes_an_optional_types_flag() {
        let cli = Cli::try_parse_from(["jsscan-triage", "registry"]).expect("parse");
        assert!(matches!(cli.command, Command::Registry { types: false }));
        let cli = Cli::try_parse_from(["jsscan-triage", "registry", "--types"]).expect("parse");
        assert!(matches!(cli.command, Command::Registry { types: true }));
    }

    #[test]
    fn record_defaults_its_context_and_bench() {
        let cli = Cli::try_parse_from([
            "jsscan-triage",
            "record",
            "--label",
            "true",
            "--category",
            "jwt",
            "--value",
            "abc",
        ])
        .expect("parse");
        match cli.command {
            Command::Record { context, bench, .. } => {
                assert_eq!(context, "plain");
                assert_eq!(bench.to_string_lossy(), DEFAULT_BENCH);
            }
            _ => panic!("expected record"),
        }
    }
}
