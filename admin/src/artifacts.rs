//! `stow-admin artifacts inspect` — the catalog row for one
//! `(target, rustc, c_metadata)` identity, read from the signed
//! `index.<target>.<rustc>` slice in GHCR and verified the way the CLI
//! reads it.

use std::fmt::Write as _;

use clap::{Args, Subcommand};
use stow_types::identity::{CMetadata, TargetTriple, WireRustcVersion};
use stow_types::stow_error;

use crate::coverage::IndexSource;
use crate::render::{self, Output};

#[derive(Args)]
pub struct ArtifactsArgs {
    #[command(subcommand)]
    pub command: ArtifactsCommand,
}

#[derive(Subcommand)]
pub enum ArtifactsCommand {
    /// The index row for one `(target, rustc, c_metadata)` identity.
    Inspect(InspectArgs),
    /// Trace the affected task closure of a crate across a signed slice.
    Audit {
        /// Crate name, optionally scoped to an exact version with @.
        crate_spec: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        rustc: String,
    },
}

#[derive(Args)]
pub struct InspectArgs {
    /// Cargo `-C metadata` identity of the artifact.
    pub c_metadata: String,
    /// Compilation target triple.
    #[arg(long)]
    pub target: String,
    /// Rustc version the artifact was built by.
    #[arg(long)]
    pub rustc: String,
}

pub async fn run(args: ArtifactsArgs, output: Output) -> stow_types::error::Result<()> {
    match args.command {
        ArtifactsCommand::Inspect(args) => inspect(args, output).await,
        ArtifactsCommand::Audit {
            crate_spec,
            target,
            rustc,
        } => audit(&crate_spec, &target, &rustc, output).await,
    }
}

async fn inspect(args: InspectArgs, output: Output) -> stow_types::error::Result<()> {
    let target =
        TargetTriple::parse(&args.target).map_err(|error| stow_error!("--target: {error}"))?;
    let rustc_version =
        WireRustcVersion::parse(&args.rustc).map_err(|error| stow_error!("--rustc: {error}"))?;
    let c_metadata =
        CMetadata::parse(&args.c_metadata).map_err(|error| stow_error!("c_metadata: {error}"))?;
    let index = IndexSource::new(&rustc_version)
        .await?
        .verified_index_slice(target.as_str())
        .await?
        .ok_or_else(|| {
            stow_error!("index slice index.{target}.{rustc_version} is not published")
        })?;
    let row = index
        .rows
        .iter()
        .find(|row| row.c_metadata == c_metadata)
        .ok_or_else(|| stow_error!("index.{target}.{rustc_version} has no row for {c_metadata}"))?;
    let dependency_identity = row.dependency_identity()?;
    render::emit(output, row, |row| {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "record  {} {} ({})",
            row.crate_name, row.version, row.c_metadata
        );
        let _ = writeln!(out, "  target      {}", index.header.target);
        let _ = writeln!(out, "  rustc       {}", index.header.rustc_version);
        let _ = writeln!(out, "  features    {}", row.features_json.raw());
        let _ = writeln!(
            out,
            "  bundle      {} ({} bytes)",
            row.bundle_digest, row.bundle_size
        );
        let _ = writeln!(
            out,
            "  kind        {:?}  dep_identity {}",
            row.artifact_kind, dependency_identity
        );
        out
    })
}

#[derive(serde::Serialize)]
struct Exposure<'a> {
    target: &'a str,
    rustc: &'a str,
    rows: usize,
    roots: std::collections::BTreeMap<String, Vec<&'a stow_types::index::ArtifactIndexRow>>,
    dependents: std::collections::BTreeSet<String>,
}

async fn audit(
    spec: &str,
    target: &str,
    rustc: &str,
    output: Output,
) -> stow_types::error::Result<()> {
    let (name, version) = crate::coverage::parse_crate_spec(spec)?;
    let triple = TargetTriple::parse(target).map_err(|e| stow_error!("--target: {e}"))?;
    let compiler = WireRustcVersion::parse(rustc).map_err(|e| stow_error!("--rustc: {e}"))?;
    let index = IndexSource::new(&compiler)
        .await?
        .verified_index_slice(triple.as_str())
        .await?
        .ok_or_else(|| stow_error!("no signed slice for {target} {rustc}"))?;
    let mut report = Exposure {
        target,
        rustc,
        rows: index.rows.len(),
        roots: std::collections::BTreeMap::new(),
        dependents: std::collections::BTreeSet::new(),
    };
    for row in &index.rows {
        if row.crate_name == name && version.as_ref().is_none_or(|v| v == &row.version) {
            report
                .roots
                .entry(index.row_task_id(row)?)
                .or_default()
                .push(row);
        }
    }
    if !report.roots.is_empty() {
        loop {
            let before = report.dependents.len();
            for row in &index.rows {
                if row
                    .dependency_task_ids
                    .iter()
                    .any(|id| report.roots.contains_key(id) || report.dependents.contains(id))
                {
                    let id = index.row_task_id(row)?;
                    if !report.roots.contains_key(&id) {
                        report.dependents.insert(id);
                    }
                }
            }
            if before == report.dependents.len() {
                break;
            }
        }
    }
    render::emit(output, &report, |r| {
        format!(
            "{target} {rustc}  {} rows, {} matching tasks, {} downstream tasks",
            r.rows,
            r.roots.len(),
            r.dependents.len()
        )
    })
}
