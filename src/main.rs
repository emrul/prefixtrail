mod feeds;

use clap::{Parser, Subcommand};
use feeds::Feed;
use prefixtrail::{Attribution, Lookup};
use std::{
    error::Error,
    io::{self, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    process::ExitCode,
};

#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Directory containing local provider feeds.
    #[arg(long, global = true, default_value = ".prefixtrail")]
    data_dir: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Refresh all datasets, or choose one by name.
    Refresh { feed: Option<Feed> },
    /// Print IP attribution evidence as JSON.
    Lookup { address: IpAddr },
    /// Add lookup results to a CSV and write it to standard output.
    Enrich {
        input: PathBuf,
        #[arg(long, default_value = "ip")]
        ip_column: String,
    },
}

fn main() -> ExitCode {
    match run(Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) if is_broken_pipe(error.as_ref()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("prefixtrail: {error}");
            ExitCode::FAILURE
        }
    }
}

/// A reader that stops early, as in `prefixtrail enrich input.csv | head`,
/// ends the output without the command having failed.
fn is_broken_pipe(error: &(dyn Error + 'static)) -> bool {
    // The CSV writer wraps I/O failures without exposing them as a source.
    let io_error = match error.downcast_ref::<csv::Error>().map(csv::Error::kind) {
        Some(csv::ErrorKind::Io(error)) => Some(error),
        _ => error.downcast_ref::<io::Error>(),
    };
    io_error.is_some_and(|error| error.kind() == io::ErrorKind::BrokenPipe)
}

fn run(args: Args) -> Result<(), Box<dyn Error>> {
    match args.command {
        Command::Refresh { feed } => feeds::refresh(&args.data_dir, feed),
        Command::Lookup { address } => {
            let lookup = feeds::open_lookup(&args.data_dir)?;
            let attribution = lookup.attribute(address)?;
            let json = serde_json::to_string_pretty(&attribution)?;
            writeln!(io::stdout().lock(), "{json}")?;
            Ok(())
        }
        Command::Enrich { input, ip_column } => {
            let lookup = feeds::open_lookup(&args.data_dir)?;
            enrich(&lookup, &input, &ip_column, io::stdout().lock())
        }
    }
}

fn enrich(
    lookup: &Lookup,
    input: &Path,
    ip_column: &str,
    output: impl Write,
) -> Result<(), Box<dyn Error>> {
    let mut csv = csv::Reader::from_path(input)?;
    let mut headers = csv.headers()?.clone();
    let mut columns = headers
        .iter()
        .enumerate()
        .filter(|(_, name)| *name == ip_column);
    let (ip_index, _) = columns
        .next()
        .ok_or_else(|| format!("CSV column {ip_column:?} is missing"))?;
    if columns.next().is_some() {
        return Err(format!("CSV column {ip_column:?} is ambiguous").into());
    }
    for name in [
        "prefixtrail_status",
        "prefixtrail_published_ranges",
        "prefixtrail_network",
        "prefixtrail_inferred_provider",
    ] {
        if headers.iter().any(|column| column == name) {
            return Err(format!("CSV already contains {name:?}").into());
        }
        headers.push_field(name);
    }

    let mut writer = csv::Writer::from_writer(output);
    writer.write_record(&headers)?;
    for row in csv.records() {
        let mut row = row?;
        let address = row
            .get(ip_index)
            .unwrap_or_default()
            .trim()
            .parse::<IpAddr>();
        let (status, attribution) = match address {
            Ok(address) => {
                let attribution = lookup.attribute(address)?;
                let status = if !attribution.published_ranges.is_empty() {
                    "published_match"
                } else if attribution.network.is_some() {
                    "network_only"
                } else {
                    "unmatched"
                };
                (status, attribution)
            }
            Err(_) => ("invalid_address", Attribution::default()),
        };
        row.push_field(status);
        row.push_field(&serde_json::to_string(&attribution.published_ranges)?);
        row.push_field(&serde_json::to_string(&attribution.network)?);
        row.push_field(&serde_json::to_string(&attribution.inferred_provider)?);
        writer.write_record(&row)?;
    }
    writer.flush()?;
    Ok(())
}
