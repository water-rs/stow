//! `stow-admin index …` — the publish side of the signed artifact index
//! (water-rs/stow#188, #193). Its stdout lines are the machine contract
//! `index-publish.yml` consumes, so they print verbatim regardless of
//! `--json`.
//!
//! Since stow#455 the records source is GHCR, not the edge catalog, and
//! the export is incremental: every published `index.<target>.<rustc>`
//! slice carries a signed companion `folded.<target>.<rustc>` artifact —
//! the sorted list of records tags already folded into it — so one export
//! pass lists the tag space once, verifies the previous pairs against the
//! index workflow's identity, and pulls only the records tags missing
//! from every slice's folded set. `--full` ignores the folded sets for
//! the first publish of a new rustc and for disaster recovery. The delta
//! of the pass lands in `<out-dir>/new-records.json` — the delta the
//! pass folded. Every
//! `CI_TARGET_TRIPLES` member ends a pass with a slice: an entry that
//! got no rows and has no published pair is emitted empty at
//! generation 1, since `--target` consumers fetch the slice whether or
//! not their deps built on it. Each emitted slice stamps
//! `generation = prev + 1` (`1` on a first publish), and
//! the pulled previous index rides beside the slice file as
//! `<file>.prev` — the base `index report`'s
//! `{base_generation, added, retired}` delta diffs against.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use stow_types::records::{BuildRecords, LocalProcMacro};

mod eligibility;
pub mod rebuild;
mod recent;
mod retain;
mod script_repair;

use clap::{Args, Subcommand};
use futures_util::{StreamExt as _, TryStreamExt as _};
use keyring_core::api::CredentialStoreApi;
use stow_types::api::ArtifactRecord;
use stow_types::api::{CI_TARGET_TRIPLES, PublishedSliceRow, runner_family};
use stow_types::identity::{
    DependencyIdentity, TargetTriple, WireRustcVersion, parse_rustc_full_version,
};
use stow_types::index::{
    ARTIFACT_INDEX_FORMAT_VERSION, ArtifactIndex, ArtifactIndexHeader, ArtifactIndexRow,
    IndexChannel, IndexDecodeError, LookupIndex, content_sha256,
};
use stow_types::public_cache::{UnitInvocation, UnitShape};
use stow_types::records::{parse_records_tag, record_to_index_row};
use stow_types::registry::{CacheRepository, cache_repository, sha256_digest};
use stow_types::stow_error;
use stow_types::trusted_builder::TrustedWorkflow;

use crate::Edge;
use crate::cloudflare;
use crate::render;
use zenwave::ResponseExt as _;

/// Records artifacts pulled in flight per export — the shared
/// anonymous session already honors the registry's rate limit, so this
/// bounds in-flight work, not throughput. A pull is one registry round
/// trip, so the export's length is the new records over this bound: 16
/// in flight could not fold a full sweep's 62,103 new records inside
/// the job's 30 minutes, and 64 does with room to spare.
const RECORDS_PULL_CONCURRENCY: usize = 64;
/// Published slices or previous `index`/`folded` pairs pulled in flight.
const PREV_PULL_CONCURRENCY: usize = 8;
/// Artifact records per sync request — each request lands as one
/// edge-side batch write, so a chunk is one round trip rather than a
/// body the worker timeout eats mid-flight.
/// Sync chunk posts in flight — the chunks are independent writes, so
/// the bound only limits how many edge requests the pass holds open.
const STOW_MOCK_PRIVATE_KEY_PATH_ENV: &str = "STOW_MOCK_PRIVATE_KEY_PATH";
const STOW_MOCK_REGISTRY_ROOT_ENV: &str = "STOW_MOCK_REGISTRY_ROOT";
// Records artifacts are signed by `build-crate.yml` and the `index.*` /
// `folded.*` pair by the index workflow, each at a release tag: the export
// pins those identities the same way the CLI pins them for bundles, and
// verifies previous slices against the index one before folding on top.

#[derive(Args)]
pub struct IndexArgs {
    #[command(subcommand)]
    pub command: IndexCommand,
}

#[derive(Subcommand)]
pub enum IndexCommand {
    /// Fold the registry's records into every `(target, rustc_version)`
    /// slice in one pass: the previous published `index`/`folded` pair
    /// per slice, plus only the `records-*` artifacts no folded set
    /// covers. Writes each changed slice as `index.<target>.<rustc>` and
    /// its folded set as `folded.<target>.<rustc>` under `--out-dir`,
    /// plus `slices.json` (ordered host slices before cross slices),
    /// `shared-tags.json` (multi-slice records tags and the slice tags
    /// they named) and `new-records.json` (the delta the pass folded). A
    /// `CI_TARGET_TRIPLES` member with no new rows and no published
    /// pair is still written — an empty first-publish slice, so
    /// `--target` consumers of a deps-less lane always find the tag.
    /// Export every slice for one rustc.
    Export(IndexExportArgs),
    /// Release-day guard: compare any published `provisional-index.*` slices
    /// for a shipped stable rustc against `static.rust-lang.org`'s full
    /// `rustc --version` string (commit hash). When every provisional slice
    /// matches, emits live slices under `--out-dir` ready for `index publish`;
    /// when any slice disagrees (a release respin), discards every provisional
    /// row and emits empty live slices with the discarded tags marked folded so
    /// the normal post-release preheat wave starts clean (stow#282).
    Promote(IndexPromoteArgs),
    /// Publish an exported pass directory to the registry in two phases:
    /// every slice's `index.<target>.<rustc>` first (host slices before
    /// cross slices, skipping cross slices whose runner host failed),
    /// then each succeeded slice's `folded.<target>.<rustc>` excluding
    /// newly-folded multi-slice tags that also named any failed slice.
    Publish(IndexPublishArgs),
    /// Report a just-published slice's semantic membership to the edge
    /// — what the scheduler's dependency gate checks before releasing
    /// a dependent. `index-publish.yml` runs it after a successful
    /// publish; running it again against the same file is idempotent.
    Report(IndexReportArgs),
    /// Report every published slice of the rustc whose generation the
    /// scheduler does not hold, replayed from the generation it holds
    /// along the slice's published history: one delta per generation it
    /// lacks. A publish run whose report failed, or that died between a
    /// slice's two tags, leaves a live generation the scheduler never
    /// received and no later export re-emits; `index-publish.yml` runs
    /// this before each export so the next run converges on the
    /// published state.
    Reconcile(IndexReconcileArgs),
    /// List compilers whose recently completed builds may have published
    /// records, one per line. The index fold verifies the records.
    RecentRustcs {
        /// How far back to look for the start of a build, including queue time.
        #[arg(long, value_parser = humantime::parse_duration)]
        created_within: std::time::Duration,
        /// How recently a build must have finished.
        #[arg(long, value_parser = humantime::parse_duration)]
        completed_within: std::time::Duration,
    },
    /// Print every stable rustc with a published
    /// `ghcr.io/water-rs/stow-cache-v2-<rustc>` package, one per line: the
    /// releases `static.rust-lang.org/manifests.txt` lists, each probed
    /// through the registry's anonymous tag listing. `operations.yml`
    /// reports each one's slices after a scheduler reset. Fails when a
    /// probe is refused or the transport fails, and when no release has
    /// a package.
    PublishedRustcs,
    /// Print every `CI_TARGET_TRIPLES` entry, one per line — the slice
    /// list `index-publish.yml` iterates, read from the binary so the
    /// workflow never carries its own copy.
    Targets,
    /// The one-time migration of legacy `records-*` and `built-*` tags
    /// from standalone `.sig` images to inline `dev.stow.records.signatures`
    /// annotations (stow#1627); `index-publish.yml` runs it with
    /// `migrate_records: true`. Idempotent; deleted once run.
    MigrateRecords(crate::index_migrate_records::IndexMigrateRecordsArgs),
    /// Retain colliding live bundles by digest without changing the index.
    RetainBundles(retain::Args),
    /// Resolve the public hit leaderboard's bundle digests to crate
    /// identities through the signed index slices (stow#889) — the
    /// edge keeps no identity store, so the offline join lives here.
    Join(IndexJoinArgs),
    /// Upload exported per-target lookup JSON files to R2 for
    /// `stow.waterui.dev`'s cache lookup widget (stow#1688).
    PublishLookup(crate::lookup_r2::IndexPublishLookupArgs),
    /// Pull live verified index slices for one rustc from GHCR and
    /// upload their deduplicated lookup JSON files to R2 (stow#1688).
    SyncLookup(crate::lookup_r2::IndexSyncLookupArgs),
    /// Ensure the Cloudflare WAF allowlist and Cache Rule (ignore query
    /// strings) fronting the R2 lookup custom domain (stow#1688).
    EnsureLookupRules(crate::lookup_r2::IndexEnsureLookupRulesArgs),
}

#[derive(Args)]
pub struct IndexExportArgs {
    /// Directory the changed slices, their folded sets, `slices.json`
    /// and `new-records.json` are written to.
    #[arg(long)]
    out_dir: std::path::PathBuf,
    /// The rustc the pass exports — only `records-<rustc>-*` artifacts
    /// and `index.<target>.<rustc>`/`folded.<target>.<rustc>` pairs
    /// belong to it; other rustcs' tags are never pulled.
    #[arg(long)]
    rustc_version: String,
    /// Ignore every published `folded` set and re-pull all records of
    /// this rustc — the first publish of a new rustc and the
    /// disaster-recovery path. An index-format change needs a `--full`
    /// export: the previous slices are of the format this reader no
    /// longer reads.
    #[arg(long)]
    full: bool,
    /// Export into the provisional pre-release namespace
    /// (`provisional-index.<target>.<rustc>` /
    /// `provisional-folded.<target>.<rustc>`) instead of live slices.
    /// Requires `--rustc-full-version` and only folds provisional records
    /// whose recorded `rustc_full_version` matches it (stow#282).
    #[arg(long)]
    provisional: bool,
    /// Expected full `rustc --version` string (including commit hash) for
    /// this export. Only records with this exact compiler build can be folded.
    #[arg(long)]
    rustc_full_version: String,
    /// Allow provisional records matching `--rustc-full-version` to fold into
    /// live slices (used on release day and after promotion to pick up any
    /// straggler pre-release builds whose commit hash matches the shipped
    /// compiler, while discarding mismatched respin stragglers) (stow#282).
    #[arg(long)]
    promote_provisional: bool,
}

#[derive(Args)]
pub struct IndexPromoteArgs {
    /// Directory the promoted or discarded live slices, `slices.json`,
    /// `shared-tags.json` and `promotion.json` are written to.
    #[arg(long)]
    out_dir: std::path::PathBuf,
    /// Shipped stable rustc version (`X.Y.Z`) to evaluate provisional slices
    /// for.
    #[arg(long)]
    rustc_version: String,
    /// Expected shipped full `rustc --version` string (including commit hash).
    /// When omitted, fetched from
    /// `https://static.rust-lang.org/dist/channel-rust-<rustc_version>.toml`.
    #[arg(long)]
    rustc_full_version: Option<String>,
}

/// Outcome of the release-day provisional promotion / discard guard (stow#282).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum PromotionOutcome {
    /// Live slices already exist for this rustc; nothing to promote.
    AlreadyLive,
    /// No provisional slices exist for this rustc; run normal preheat.
    None,
    /// Every provisional slice matched the shipped compiler commit hash and
    /// was promoted into live slices under `--out-dir`.
    Promoted,
    /// At least one provisional slice disagreed with the shipped compiler
    /// commit hash (a release respin); all provisional rows were discarded
    /// and empty live slices were emitted with discarded tags marked folded.
    Discarded,
}

/// The JSON summary `stow-admin index promote` prints on stdout and writes to
/// `<out-dir>/promotion.json`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct IndexPromoteSummary {
    rustc_version: String,
    shipped_rustc_full_version: String,
    outcome: PromotionOutcome,
    slices: usize,
    promoted_rows: u64,
    discarded_rows: u64,
    needs_preheat: bool,
}

#[derive(Args)]
pub struct IndexJoinArgs {
    /// The rustc whose `index.<target>.<rustc>` slices resolve the
    /// digests — repeat for every rustc that published during the
    /// leaderboard's window.
    #[arg(long = "rustc-version")]
    rustc_versions: Vec<String>,
}

/// One entry of the `slices.json` array `index export` writes — also the
/// JSON line it prints per slice on stdout. The publish workflow reads
/// `content_sha256` (a digest of everything but the wall-clock
/// `generated_at`) to decide whether the published artifact is stale, and
/// `tag` for the GHCR reference.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct IndexExportSummary {
    target: String,
    rustc_version: String,
    tag: String,
    folded_tag: String,
    index_file: String,
    folded_file: String,
    lookup_file: String,
    rows: u64,
    bytes: usize,
    sha256: String,
    content_sha256: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    provisional: bool,
}

/// Publish every changed slice `index export --out-dir` wrote in two phases:
///
/// 1. Push and sign each slice's `index.<target>.<rustc>` tag, host slices
///    before cross-target slices. If a runner host slice fails, every cross
///    slice built on that host is skipped so downstream cross tasks are never
///    released before their dependencies' host-side build scripts are live.
/// 2. Push and sign each succeeded slice's `folded.<target>.<rustc>` tag,
///    excluding any newly-folded multi-slice `records-*` tag that also named a
///    slice whose phase-1 publish did not succeed. That guarantees the next
///    export's `folded_union` never skips a multi-slice record before every
///    slice it belongs to has published its rows.
///
/// Two modes, selected by environment: with `STOW_MOCK_PRIVATE_KEY_PATH`
/// set the command delegates to `stow-mock-registry publish-index` /
/// `publish-folded` — writing the signed artifacts into
/// `STOW_MOCK_REGISTRY_ROOT`; without it the command pushes to GHCR through
/// `stow-oci` (`GHCR_USERNAME`/`GHCR_TOKEN`) and signs keyless in process
/// under the job's OIDC identity, the production path `index-publish.yml`
/// runs.
#[derive(Args)]
pub struct IndexPublishArgs {
    /// The export directory `index export --out-dir` wrote (`slices.json`,
    /// `shared-tags.json`, and the slice files).
    #[arg(long)]
    dir: std::path::PathBuf,
}

/// The per-slice JSON summary `index publish --dir` prints on stdout and
/// writes to `<dir>/published.json`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct IndexPublishSummary {
    target: String,
    rustc_version: String,
    tag: String,
    folded_tag: String,
    index_file: String,
    lookup_file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    manifest_digest: Option<String>,
    outcome: String,
    index_published: bool,
    folded_published: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    provisional: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Report the slice an exported index file carries to the edge, so the
/// scheduler learns what the published index actually serves. The
/// file's header is authoritative — the slice key comes from it, so the
/// command takes only `--file`.
///
/// The default report is a delta: `index export` saves the previously
/// published index beside the slice file as `<file>.prev`, and the
/// report sends `base_generation` plus only the rows that moved. `--full`
/// sends the explicit full report the scheduler diffs itself; so does a
/// history root, which has no `.prev`.
/// A file whose `.prev` is the same generation (the export found no new
/// content) is not reported. A delta the edge refuses with 409 — the
/// scheduler does not hold `base_generation` — is replayed once from the
/// generation it does hold along the slice's published history, the
/// recovery `index reconcile` runs; a full report goes out only where
/// that history has no base for it.
#[derive(Args)]
pub struct IndexReportArgs {
    /// The encoded index files (`index export --out-dir` wrote them) —
    /// repeatable, one per slice the run published; the whole set posts
    /// as ONE report per publish run (stow#940).
    #[arg(long, required = true)]
    file: Vec<std::path::PathBuf>,
    /// Send the explicit full report (`base_generation` unset) — the
    /// report of a `full` export, and the automatic shape of a first
    /// publish.
    #[arg(long)]
    full: bool,
}

#[derive(Args)]
pub struct IndexReconcileArgs {
    /// Re-report live slices with local programs after the change to
    /// their scheduler representation. Does not publish a new index.
    #[arg(long, conflicts_with = "provisional")]
    refresh_local_programs: bool,
    /// The rustc whose published slices are compared against the scheduler's.
    #[arg(long)]
    rustc_version: String,
    /// Reconcile against `provisional-index.<target>.<rustc>` slices instead of
    /// live `index.<target>.<rustc>` slices (stow#282).
    #[arg(long)]
    provisional: bool,
}

/// The JSON line `index report` prints on stdout — one line for the
/// run's whole report.
#[derive(Debug, serde::Serialize)]
struct IndexReportSummary {
    /// Slices the report carried.
    slices: usize,
    /// Rows the report added across every slice — each slice's whole
    /// membership on a full report.
    added: usize,
    /// Rows the report retired — `0` on a full report.
    retired: usize,
    /// `true` when every report sent took the explicit full path
    /// (`--full`, or first publishes with no `.prev` sidecar).
    full: bool,
}

/// Dispatch one `index` subcommand.
pub async fn run(
    args: IndexArgs,
    store: &(impl CredentialStoreApi + Sync),
) -> stow_types::error::Result<()> {
    match args.command {
        IndexCommand::Export(args) => index_export(args).await,
        IndexCommand::Promote(args) => index_promote(args).await,
        IndexCommand::Publish(args) => index_publish(args).await,
        IndexCommand::Report(args) => {
            let connect = |rustc_version: WireRustcVersion, channel: IndexChannel| {
                Box::pin(async move { PullContext::connect_in(&rustc_version, channel).await })
                    as PullFut<'static, PullContext>
            };
            index_report(&Edge::connect(store)?, args, &connect).await
        }
        IndexCommand::Reconcile(args) => index_reconcile(&Edge::connect(store)?, args).await,
        IndexCommand::RecentRustcs {
            created_within,
            completed_within,
        } => recent::run(created_within, completed_within).await,
        IndexCommand::PublishedRustcs => published_rustcs().await,
        IndexCommand::Targets => {
            render::emit_line(&CI_TARGET_TRIPLES.join("\n"));
            Ok(())
        }
        IndexCommand::RetainBundles(args) => retain::run(args).await,
        IndexCommand::MigrateRecords(args) => crate::index_migrate_records::run(args).await,
        IndexCommand::Join(args) => index_join(args).await,
        IndexCommand::PublishLookup(args) => crate::lookup_r2::publish_lookup_files(args).await,
        IndexCommand::SyncLookup(args) => index_sync_lookup(args).await,
        IndexCommand::EnsureLookupRules(args) => {
            crate::lookup_r2::ensure_lookup_rules_cmd(args).await
        }
    }
}

/// Verify the signature on one manifest digest and return `()` — the
/// shared half of every pull below: records artifacts pin the
/// `build-crate.yml` identity, the `index`/`folded` pair pins the index
/// workflow's.
///
/// `reference` is the transport pull reference the signature materials
/// fetch through; the signature itself binds the canonical
/// `ghcr.io/<repository>:<tag>` the publisher signed, so
/// `identity_reference` is what verification compares — the same split
/// the CLI's bundle and index verification makes.
pub async fn verify_artifact(
    session: &stow_oci::RegistrySession,
    trust: &stow_oci::verify::Trust,
    reference: &oci_client::Reference,
    identity_reference: &str,
    manifest_digest: &str,
    workflow: TrustedWorkflow,
) -> stow_types::error::Result<()> {
    stow_oci::verify_artifact_signature(
        session,
        trust,
        reference,
        identity_reference,
        manifest_digest,
        &stow_oci::verify::ReleaseIdentity::new(workflow),
    )
    .await
}

/// [`verify_artifact`] for an artifact the export took from the tag
/// listing: its signature manifest is known to exist, so a `404` on it is
/// retried as a stale read.
async fn verify_listed_artifact(
    session: &stow_oci::RegistrySession,
    trust: &stow_oci::verify::Trust,
    reference: &oci_client::Reference,
    identity_reference: &str,
    manifest_digest: &str,
    workflow: TrustedWorkflow,
) -> stow_types::error::Result<()> {
    stow_oci::verify_listed_artifact_signature(
        session,
        trust,
        reference,
        identity_reference,
        manifest_digest,
        &stow_oci::verify::ReleaseIdentity::new(workflow),
    )
    .await
}

/// The state a slice was published with on the last pass: the index as
/// pulled and verified — its rows the merge extends, its header's
/// generation the stamp increments, its body the `.prev` sidecar — and
/// the set of records tags already folded into it.
struct PrevSlice {
    /// The layer whose manifest was verified, kept for the report's delta base.
    encoded: Vec<u8>,
    index: ArtifactIndex,
    folded: BTreeSet<String>,
}

/// The three handles the export's pulls share — shared behind an `Arc`
/// so the injected pull closures may own their futures.
struct PullContext {
    session: stow_oci::RegistrySession,
    repository: CacheRepository,
    trust: stow_oci::verify::Trust,
    channel: IndexChannel,
}

impl PullContext {
    /// Pull and verify the published `index`/`folded` pair `folded`
    /// names in `self.channel`. An index with no folded set is a publish
    /// that died between its two tags: the slice extends with an empty
    /// folded set, so the pass refolds every record onto the published
    /// rows and the next publish writes the pair. A folded tag without its
    /// index sibling is state an incremental export cannot extend;
    /// `--full` rebuilds it.
    async fn prev_slice(
        &self,
        folded: &str,
        full: bool,
    ) -> stow_types::error::Result<Option<((TargetTriple, WireRustcVersion), PrevSlice)>> {
        let Some((target, rustc_version)) = self.channel.folded_tag_parts(folded) else {
            return Ok(None);
        };
        let target =
            TargetTriple::parse(target).map_err(|error| stow_error!("folded target: {error}"))?;
        let rustc_version = WireRustcVersion::parse(rustc_version)
            .map_err(|error| stow_error!("folded rustc_version: {error}"))?;

        let pulled_folded = if full {
            None
        } else {
            self.verified_folded(&target, &rustc_version).await?
        };

        // The folded tag was listed, so its sibling slice is published: its
        // absence is a stale read to retry, not an answer.
        let itag = self
            .channel
            .index_tag(target.as_str(), rustc_version.as_str());
        let Some(pulled_index) = stow_oci::pull_listed_index_in(
            &self.session,
            target.as_str(),
            rustc_version.as_str(),
            self.channel,
        )
        .await?
        else {
            if full {
                return Ok(None);
            }
            return Err(stow_error!(
                "folded {folded} exists but {itag} is missing — re-export with --full"
            ));
        };
        let index_reference = self.session.reference(&itag)?;
        verify_listed_artifact(
            &self.session,
            &self.trust,
            &index_reference,
            &self.repository.reference(&itag),
            &pulled_index.manifest_digest,
            TrustedWorkflow::INDEX,
        )
        .await?;
        let index = if full {
            // Only the verified generation and content digest survive a refold.
            match ArtifactIndex::decode(&pulled_index.bytes) {
                Ok(index)
                    if index.header.target == target
                        && index.header.rustc_version == rustc_version
                        && index.header.channel() == self.channel =>
                {
                    index
                }
                Ok(_) | Err(IndexDecodeError::Format { .. }) => return Ok(None),
                Err(error) => return Err(stow_error!("decode index {index_reference}: {error}")),
            }
        } else {
            decode_slice_of(
                &index_reference,
                &target,
                &rustc_version,
                self.channel,
                &pulled_index.bytes,
            )?
        };
        Ok(Some((
            (target, rustc_version),
            PrevSlice {
                encoded: pulled_index.bytes,
                index,
                folded: pulled_folded.map_or_default(|pulled| pulled.tags.into_iter().collect()),
            },
        )))
    }

    async fn verified_folded(
        &self,
        target: &TargetTriple,
        rustc_version: &WireRustcVersion,
    ) -> stow_types::error::Result<Option<stow_oci::PulledFolded>> {
        let name = self
            .channel
            .folded_tag(target.as_str(), rustc_version.as_str());
        let folded = name.as_str();
        let pulled_folded = stow_oci::pull_listed_folded_in(
            &self.session,
            target.as_str(),
            rustc_version.as_str(),
            self.channel,
        )
        .await?;
        if let Some(pulled_folded) = &pulled_folded {
            verify_listed_artifact(
                &self.session,
                &self.trust,
                &self.session.reference(folded)?,
                &self.repository.reference(folded),
                &pulled_folded.manifest_digest,
                TrustedWorkflow::INDEX,
            )
            .await?;
        }

        Ok(pulled_folded)
    }

    /// The anonymous registry session, repository and trust the reads
    /// of `rustc_version`'s cache package share in `IndexChannel::Live`.
    async fn connect(rustc_version: &WireRustcVersion) -> stow_types::error::Result<Self> {
        Self::connect_in(rustc_version, IndexChannel::Live).await
    }

    /// The anonymous registry session, repository and trust the reads
    /// of `rustc_version`'s cache package share in `channel`.
    async fn connect_in(
        rustc_version: &WireRustcVersion,
        channel: IndexChannel,
    ) -> stow_types::error::Result<Self> {
        let base = registry_base()?;
        let http = stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT).await?;
        let repository = cache_repository(rustc_version);
        let session = base.session(&repository, &http);
        let trust = stow_oci::verify::records_trust().await?;
        Ok(Self {
            session,
            repository,
            trust,
            channel,
        })
    }

    /// Verify a pulled index manifest under the index workflow and decode
    /// it in `self.channel`.
    async fn verified_manifest(
        &self,
        target: &TargetTriple,
        rustc_version: &WireRustcVersion,
        pulled: stow_oci::PulledIndex,
        presence: Presence,
    ) -> stow_types::error::Result<SliceManifest> {
        let itag = self
            .channel
            .index_tag(target.as_str(), rustc_version.as_str());
        let index_reference = self.session.reference(&itag)?;
        let identity_reference = self.repository.reference(&itag);
        match presence {
            Presence::Unknown => {
                verify_artifact(
                    &self.session,
                    &self.trust,
                    &index_reference,
                    &identity_reference,
                    &pulled.manifest_digest,
                    TrustedWorkflow::INDEX,
                )
                .await?;
            }
            Presence::Listed => {
                verify_listed_artifact(
                    &self.session,
                    &self.trust,
                    &index_reference,
                    &identity_reference,
                    &pulled.manifest_digest,
                    TrustedWorkflow::INDEX,
                )
                .await?;
            }
        }
        Ok(SliceManifest {
            index: decode_slice_of(
                &index_reference,
                target,
                rustc_version,
                self.channel,
                &pulled.bytes,
            )?,
            previous: pulled.previous,
        })
    }
}

/// How a read knows its manifest exists: [`Presence::Listed`] when a
/// signed manifest names it, so a `404` on its signature is a stale read
/// retried before it answers.
#[derive(Clone, Copy)]
enum Presence {
    Unknown,
    Listed,
}

/// Each migration verifies the union of required shapes once per live slice.
/// No index or proof crosses a command boundary. The scheduler still checks
/// every generation against the specific replacement at retirement.
pub struct ScriptRequirements<'a> {
    rustc: &'a WireRustcVersion,
    required: BTreeMap<TargetTriple, BTreeSet<ReportKey>>,
}

impl<'a> ScriptRequirements<'a> {
    pub(super) const fn new(rustc: &'a WireRustcVersion) -> Self {
        Self {
            rustc,
            required: BTreeMap::new(),
        }
    }

    pub(super) fn add(
        &mut self,
        graph: &stow_types::task_graph::ResolvedTaskGraph,
    ) -> stow_types::error::Result<BTreeSet<TargetTriple>> {
        use stow_types::public_cache::UnitInvocation;
        let mut targets = BTreeSet::new();
        for (at, node) in graph.nodes().iter().enumerate() {
            let key = &node.identity;
            if key.rustc_version != *self.rustc {
                return Err(stow_error!("unexpected rustc for {}", key.target));
            }
            let target = key.target.as_str();
            let family =
                runner_family(target).ok_or_else(|| stow_error!("unknown runner for {target}"))?;
            let invocation = UnitInvocation::for_task(target, family.host_triple());
            targets.insert(key.target.clone());
            let required = self.required.entry(key.target.clone()).or_default();
            for unit_shape in
                key.profile
                    .required_shapes(key.host_side, invocation, node.explicit_spelling)
            {
                required.insert(row_key(&PublishedSliceRow {
                    local_build: None,
                    crate_name: key.crate_name.clone(),
                    version: key.version.clone(),
                    features_json: key.features_json.clone(),
                    node_profile: key.profile.clone(),
                    dependency_identity: graph
                        .dependency_identity(at)
                        .expect("resolved node")
                        .clone(),
                    unit_shape,
                }));
            }
        }
        Ok(targets)
    }

    pub(super) async fn verify(self) -> stow_types::error::Result<BTreeMap<TargetTriple, i64>> {
        if self.required.is_empty() {
            return Ok(BTreeMap::new());
        }
        let context = PullContext::connect(self.rustc).await?;
        self.verify_with(&context).await
    }

    async fn verify_with(
        self,
        context: &impl SliceHistory,
    ) -> stow_types::error::Result<BTreeMap<TargetTriple, i64>> {
        let rustc = self.rustc;
        // Keep at most two decoded slices resident during a migration.
        futures_util::stream::iter(self.required)
            .map(|(target, mut required)| async move {
                let slice = context
                    .live(&target, rustc)
                    .await?
                    .ok_or_else(|| stow_error!("no live signed slice for {target}"))?;
                let header = &slice.index.header;
                if header.target != target || header.rustc_version != *rustc || header.provisional {
                    return Err(stow_error!("unexpected signed slice for {target}"));
                }
                for row in semantic_rows(&slice.index)? {
                    required.remove(&row_key(&row));
                }
                if let Some((name, version, ..)) = required.first() {
                    return Err(stow_error!(
                        "incomplete signed replacement for {name} {version} on {target}"
                    ));
                }
                Ok((target, header.generation))
            })
            .buffer_unordered(2)
            .try_collect()
            .await
    }
}

pub async fn verify_missing_output(
    task: &stow_types::api::QueueTask,
    build: stow_types::records::BuildRun,
    key: &str,
) -> stow_types::error::Result<()> {
    let context = PullContext::connect(&task.rustc_version).await?;
    let tag = stow_types::records::records_tag(task.rustc_version.as_str(), &task.task_id, build);
    let (slice, records) = tokio::try_join!(
        context.live(&task.target, &task.rustc_version),
        context.records(&tag)
    )?;
    let (node, owner) = script_owner(&tag, &records)?;
    if owner != task.task_id
        || node.target != task.target
        || node.rustc_version != task.rustc_version
    {
        return Err(stow_error!(
            "signed run {tag} does not match {}",
            task.task_id
        ));
    }
    let signed = slice.ok_or_else(|| stow_error!("no live signed slice for {}", task.task_id))?;
    require_missing_output(&signed.index, &task.task_id, key)
}

fn require_missing_output(
    index: &ArtifactIndex,
    task_id: &str,
    key: &str,
) -> stow_types::error::Result<()> {
    if !index
        .outputs
        .missing
        .get(task_id)
        .is_some_and(|keys| keys.contains_key(key))
    {
        return Err(stow_error!(
            "signed slice does not record missing key {key} for {task_id}"
        ));
    }
    Ok(())
}

/// One published manifest of a slice: its verified index, and the
/// manifest it replaced on the slice's tag (`None` on a first push).
struct SliceManifest {
    index: ArtifactIndex,
    previous: Option<String>,
}

/// A slice's published history: its live manifest, and each earlier
/// manifest by the digest a later one links. Every manifest it answers
/// is signature-verified under the index workflow and decoded as the
/// slice it was asked for.
trait SliceHistory: Send + Sync {
    /// The manifest `index.<target>.<rustc>` resolves to; `None` when
    /// the tag does not exist.
    fn live(
        &self,
        target: &TargetTriple,
        rustc_version: &WireRustcVersion,
    ) -> impl Future<Output = stow_types::error::Result<Option<SliceManifest>>> + Send;

    /// The manifest of the slice a later one links as its `previous`.
    fn linked(
        &self,
        target: &TargetTriple,
        rustc_version: &WireRustcVersion,
        manifest_digest: &str,
    ) -> impl Future<Output = stow_types::error::Result<SliceManifest>> + Send;
}

/// Opens the [`SliceHistory`] of one rustc's cache package — a refused
/// delta's replay connects to the registry only when it runs.
type ConnectHistory<'a, H> =
    &'a (dyn Fn(WireRustcVersion, IndexChannel) -> PullFut<'static, H> + Sync);

impl SliceHistory for PullContext {
    async fn live(
        &self,
        target: &TargetTriple,
        rustc_version: &WireRustcVersion,
    ) -> stow_types::error::Result<Option<SliceManifest>> {
        let Some(pulled) = stow_oci::pull_index_in(
            &self.session,
            target.as_str(),
            rustc_version.as_str(),
            self.channel,
        )
        .await?
        else {
            return Ok(None);
        };
        self.verified_manifest(target, rustc_version, pulled, Presence::Unknown)
            .await
            .map(Some)
    }

    async fn linked(
        &self,
        target: &TargetTriple,
        rustc_version: &WireRustcVersion,
        manifest_digest: &str,
    ) -> stow_types::error::Result<SliceManifest> {
        let pulled = stow_oci::pull_index_by_digest(&self.session, manifest_digest).await?;
        self.verified_manifest(target, rustc_version, pulled, Presence::Listed)
            .await
    }
}

impl PullContext {
    /// Pull and verify one records artifact — a signature that fails the
    /// pinned identity is fatal: the alternative, silently dropping it,
    /// would export a slice that quietly misses crates.
    async fn records(&self, tag: &str) -> stow_types::error::Result<BuildRecords> {
        Ok(self.signed_records(tag).await?.records)
    }

    async fn signed_records(
        &self,
        tag: &str,
    ) -> stow_types::error::Result<stow_oci::PulledRecords> {
        let pulled = stow_oci::pull_listed_records_by_tag(&self.session, tag).await?;
        pulled.verify(
            &self.trust,
            &self.repository.reference(tag),
            &stow_oci::verify::ReleaseIdentity::new(TrustedWorkflow::BUILD),
        )?;
        Ok(pulled)
    }
}

/// Decode the verified bytes of a slice and require its header to name that
/// same target, rustc, and channel.
pub fn decode_slice_of(
    reference: &oci_client::Reference,
    target: &TargetTriple,
    rustc_version: &WireRustcVersion,
    channel: IndexChannel,
    bytes: &[u8],
) -> stow_types::error::Result<ArtifactIndex> {
    let index = decode_published_slice(reference, rustc_version, bytes)?;
    if index.header.target != *target
        || index.header.rustc_version != *rustc_version
        || index.header.channel() != channel
    {
        let expected_tag = channel.index_tag(target.as_str(), rustc_version.as_str());
        return Err(stow_error!(
            "{expected_tag} carries header {}/{} (provisional={}) — re-export with --full",
            index.header.target,
            index.header.rustc_version,
            index.header.provisional,
        ));
    }
    Ok(index)
}

/// `decode` a pulled published slice. The decoder stays strict — but a
/// slice published in a format this reader predates is recoverable
/// state, not corruption: a `--full` pass refolds every slice of that
/// rustc from its records artifacts. The callers name that recovery —
/// the workflow's `full` input plus the rustc the pass must run for.
fn decode_published_slice(
    reference: &oci_client::Reference,
    rustc_version: &WireRustcVersion,
    bytes: &[u8],
) -> stow_types::error::Result<ArtifactIndex> {
    ArtifactIndex::decode(bytes).map_err(|error| match error {
        IndexDecodeError::Format { .. } => stow_error!(
            "decode index {reference}: {error}; \
             re-export the slice with index-publish.yml `full: true` for rustc {rustc_version}"
        ),
        error => stow_error!("decode index {reference}: {error}"),
    })
}

/// Keep only the verified layer and the identity needed to decide whether
/// the merged slice advances its generation. Rows move into the fold.
struct DeltaBase {
    header: ArtifactIndexHeader,
    content_sha256: String,
    encoded: Vec<u8>,
}

/// One slice's export output.
struct SliceExport<Digest = String> {
    /// Only the final, projected contents have a digest.
    content_sha256: Digest,
    target: TargetTriple,
    rustc_version: WireRustcVersion,
    index: ArtifactIndex,
    /// The sorted records-tag list folded into the slice.
    folded: Vec<String>,
    /// The published index this pass extends — the `.prev` sidecar
    /// `index report` diffs against. `None` on a first
    /// publish, where the report takes the explicit full path.
    prev: Option<DeltaBase>,
}

/// What one export pass produced.
struct ExportPass {
    /// Slices that changed — ordered host slices before cross slices.
    slices: Vec<SliceExport>,
    /// Newly-folded `records-*` tags that contributed rows or local programs
    /// to more than one slice, mapped to the sorted `index.<target>.<rustc>`
    /// tags they named. Phase 2 of `index publish` excludes a shared tag from
    /// every slice's `folded.*` set unless every slice it named succeeded in
    /// phase 1.
    shared_tags: BTreeMap<String, Vec<String>>,
    /// Every record this pass pulled — the folded delta.
    new_records: BuildRecords,
    /// Records artifacts pulled — the O(change) meter the gate counts.
    pulled: usize,
}

/// The runner host triple `target` cross-compiles on, or `None` when `target`
/// builds on its own host (or is not a `CI_TARGET_TRIPLES` member).
fn cross_host_triple(target: &str) -> Option<&'static str> {
    let host = runner_family(target)?.host_triple();
    (host != target).then_some(host)
}

/// Ordering key placing every host slice before every cross-target slice, and
/// lexicographically by target then rustc within each group.
fn slice_order_key<'a>(target: &'a str, rustc: &'a str) -> (bool, &'a str, &'a str) {
    (cross_host_triple(target).is_some(), target, rustc)
}

/// A boxed pull future — the injected halves' shared return shape, so a
/// `&'a str` input may outlive the call only as long as the future does.
type PullFut<'a, T> =
    std::pin::Pin<Box<dyn Future<Output = stow_types::error::Result<T>> + Send + 'a>>;

/// A compiled unit and its publishing node within one target/rustc
/// slice. Build-script cfgs can make distinct Cargo feature sets compile
/// to the same unit. Both the row and its replacement history belong to
/// the node, even when the output instances match.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct PublishedUnit {
    c_metadata: stow_types::identity::CMetadata,
    profile: stow_types::node_profile::NodeProfile,
    dependencies: DependencyIdentity,
    crate_name: stow_types::identity::CrateName,
    version: stow_types::identity::CrateVersion,
    features: stow_types::identity::FeaturesJson,
}

// Share the node's feature list between both maps and the eviction set.
type RowKey = (Arc<PublishedUnit>, UnitShape);
type NodeBundle = (
    Arc<PublishedUnit>,
    stow_types::artifact::ArtifactKind,
    stow_types::public_cache::UnitSide,
);

/// A bundle tag does not name the unit shape. One build may publish its
/// bundle at several shapes — a unit both invocation spellings produce
/// gets a record per spelling, all carrying the bundle's digest — and a
/// later build of the node that publishes the unit at another shape
/// moves the tag to a new digest. `by_bundle` holds, per node and tag,
/// the digest folded last and the row keys carrying it, so rows of an
/// earlier digest leave the slice and rows sharing the current one stay.
#[derive(Default)]
struct RowsByIdentity {
    local_builds: BTreeMap<String, stow_types::eligibility::GeneratedConflict>,
    scripts: stow_types::index::TaskBundles,
    local_scripts: BTreeSet<(String, String)>,
    retired_scripts: BTreeSet<String>,
    rows: BTreeMap<RowKey, ArtifactIndexRow>,
    by_bundle: BTreeMap<NodeBundle, BundleRows>,
}

/// The digest a node's bundle tag names and the row keys published with it.
#[derive(Default)]
struct BundleRows {
    digest: String,
    keys: BTreeSet<RowKey>,
}

impl RowsByIdentity {
    #[cfg(test)]
    fn values(&self) -> impl Iterator<Item = &ArtifactIndexRow> {
        self.rows.values()
    }

    fn into_values(self) -> impl Iterator<Item = ArtifactIndexRow> {
        self.rows.into_values()
    }
}

/// Fold `row` into `rows` under its [`RowKey`] — a rebuilt unit replaces
/// its node's row, a second node publishing the same unit adds a row
/// beside it — and evict the rows its node published earlier under the
/// same bundle tag with another digest.
fn fold_row(rows: &mut RowsByIdentity, row: ArtifactIndexRow) -> stow_types::error::Result<()> {
    let unit = Arc::new(PublishedUnit {
        c_metadata: row.c_metadata.clone(),
        profile: row.node_profile.clone(),
        dependencies: row.dependency_identity()?,
        crate_name: row.crate_name.clone(),
        version: row.version.clone(),
        features: row.features_json.clone(),
    });
    let key = (Arc::clone(&unit), row.unit_shape);
    let bundle = (unit, row.artifact_kind.clone(), row.unit_shape.side);
    let published = rows.by_bundle.entry(bundle.clone()).or_default();
    if published.digest != row.bundle_digest {
        for superseded in std::mem::take(&mut published.keys) {
            rows.rows.remove(&superseded);
        }
        published.digest.clone_from(&row.bundle_digest);
    }
    published.keys.insert(key.clone());
    if let Some(replaced) = rows.rows.insert(key.clone(), row)
        && replaced.artifact_kind != bundle.1
    {
        let old = (bundle.0, replaced.artifact_kind, bundle.2);
        if let Some(other) = rows.by_bundle.get_mut(&old) {
            other.keys.remove(&key);
        }
    }
    Ok(())
}

/// Options controlling [`export_pass_with`].
#[derive(Debug, Clone, Copy)]
struct ExportOptions<'a> {
    withdrawals: Option<&'a stow_types::records::Withdrawals>,
    /// Ignore published folded sets and re-pull every records tag for `rustc`.
    full: bool,
    /// Target namespace: live `index.*`/`folded.*` or provisional
    /// `provisional-index.*`/`provisional-folded.*`.
    channel: IndexChannel,
    /// Expected full `rustc --version` string (including commit hash).
    rustc_full_version: &'a str,
    /// Allow provisional records matching `rustc_full_version` to fold into
    /// live slices (used on/after release day).
    promote_provisional: bool,
}

/// How one pulled `BuildRecords` artifact is treated by [`export_pass_with`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordDisposition {
    /// Fold rows and local programs into the slice and mark the tag folded.
    Fold,
    /// Discard rows and local programs (compiler commit mismatch / respin)
    /// while still marking the tag folded so incremental passes do not
    /// re-pull it.
    DiscardAndMarkFolded,
    /// Leave a record from the other channel for its own export.
    Ignore,
}

fn classify_records(records: &BuildRecords, options: ExportOptions<'_>) -> RecordDisposition {
    // The other channel still needs to see its records, even when this
    // compiler differs. Promotion consumes both channels for one build.
    if records.provisional != options.channel.is_provisional() && !options.promote_provisional {
        return RecordDisposition::Ignore;
    }
    if records.rustc_full_version.as_deref() == Some(options.rustc_full_version) {
        RecordDisposition::Fold
    } else {
        RecordDisposition::DiscardAndMarkFolded
    }
}

/// The export's registry reads as injectable halves, so the fold logic —
/// the part the O(change) gate measures — is a unit test, not an HTTP
/// dance. `pull_prev` resolves a `folded.*` (or `provisional-folded.*`) tag
/// to its published pair; `pull_records` resolves a `records-*` tag to its
/// rows.
///
/// `rustc` scopes the whole pass: a records tag names its rustc
/// (`records-<rustc>-<task_id hash>-<run_id>-<run_attempt>`) and a
/// folded/index pair names it in its suffix, so tag selection alone
/// decides what this rustc's publish touches — another rustc's tags are
/// never pulled, and `--full` stays inside the same scope.
fn validate_export_options(
    options: ExportOptions<'_>,
    rustc: &WireRustcVersion,
) -> stow_types::error::Result<()> {
    let expected_full = options.rustc_full_version;
    let (parsed_version, _) = parse_rustc_full_version(expected_full)
        .map_err(|error| stow_error!("--rustc-full-version: {error}"))?;
    if parsed_version != *rustc {
        return Err(stow_error!(
            "--rustc-full-version `{expected_full}` names rustc {parsed_version}, expected {rustc}"
        ));
    }
    if options.channel.is_provisional() && options.promote_provisional {
        return Err(stow_error!(
            "--promote-provisional cannot be combined with --provisional"
        ));
    }
    Ok(())
}

#[derive(Default)]
struct FoldedDelta {
    script_rows: BTreeMap<(String, String, UnitInvocation), (TargetTriple, ArtifactIndexRow)>,
    new_rows: BTreeMap<(TargetTriple, WireRustcVersion), RowsByIdentity>,
    new_folded: BTreeMap<(TargetTriple, WireRustcVersion), BTreeSet<String>>,
    shared_tags: BTreeMap<String, Vec<String>>,
    new_records: BuildRecords,
    new_programs: BTreeMap<(TargetTriple, WireRustcVersion), Vec<LocalProcMacro>>,
}

/// The signed tag identifies the publishing task even when a host script
/// accompanies a library for another target. Derive the owner from the
/// signed library or local program, never the executable's host triple.
fn script_owner(
    tag: &str,
    records: &BuildRecords,
) -> stow_types::error::Result<(stow_types::task_graph::TaskNodeIdentity, String)> {
    let hash = parse_records_tag(tag)
        .ok_or_else(|| stow_error!("invalid records tag {tag}"))?
        .task_hash;
    for record in &records.artifacts {
        if record.artifact_kind == stow_types::artifact::ArtifactKind::BuildScript {
            continue;
        }
        let node = stow_types::task_graph::TaskNodeIdentity::of_published_row(
            &record.crate_name,
            &record.version,
            &record.features_json,
            &record.target,
            &record.rustc_version,
            record.unit_shape.side,
            record.node_profile.clone(),
        );
        let id = node.task_id(&record.dependency_identity()?);
        if stow_types::records::task_id_hash(&id) == hash {
            return Ok((node, id));
        }
    }
    for program in &records.local_programs {
        let id = program.task_id()?;
        if stow_types::records::task_id_hash(&id) == hash {
            return Ok((program.node.clone(), id));
        }
    }
    Err(stow_error!("no matching build script owner in {tag}"))
}

impl FoldedDelta {
    fn fold_evidence(
        &mut self,
        tag: &str,
        records: &BuildRecords,
        disposition: RecordDisposition,
        named: &mut BTreeSet<(TargetTriple, WireRustcVersion)>,
    ) -> stow_types::error::Result<()> {
        if let Some(proof) = &records.local_build {
            let task = proof.task_id()?;
            records.validate_outcome(&task)?;
            let parsed =
                parse_records_tag(tag).ok_or_else(|| stow_error!("invalid evidence tag {tag}"))?;
            if parsed.task_hash != stow_types::records::task_id_hash(&task)
                || parsed.rustc_version != proof.node.rustc_version.as_str()
            {
                return Err(stow_error!("evidence does not belong to {tag}"));
            }
            let key = (proof.node.target.clone(), proof.node.rustc_version.clone());
            named.insert(key.clone());
            // Mark a verified obsolete tag folded, but never let replay
            // displace a current observation for the same task.
            if disposition == RecordDisposition::Fold && proof.is_current() {
                self.new_rows
                    .entry(key)
                    .or_default()
                    .local_builds
                    .insert(task, proof.clone());
            }
        }
        Ok(())
    }

    fn fold(
        &mut self,
        tag: &str,
        records: BuildRecords,
        replay: bool,
        options: ExportOptions<'_>,
    ) -> stow_types::error::Result<()> {
        let disposition = classify_records(&records, options);
        if disposition == RecordDisposition::Ignore {
            return Ok(());
        }
        // The tag joins the folded set of every slice its records name;
        // a records artifact is immutable per build, so the tag is never
        // pulled again once marked. Multi-slice tags are recorded in
        // `shared_tags` so phase 2 of `index publish` only marks them once
        // every named slice's index went live in phase 1.
        let mut named = BTreeSet::new();
        let mut owner = None;
        self.fold_evidence(tag, &records, disposition, &mut named)?;
        for record in &records.artifacts {
            let key = (record.target.clone(), record.rustc_version.clone());
            named.insert(key.clone());
            if disposition != RecordDisposition::Fold {
                continue;
            }
            if record.artifact_kind == stow_types::artifact::ArtifactKind::BuildScript {
                if stow_types::records::Withdrawals::default().excludes_record(record) {
                    continue;
                }
                let (node, task) = match &owner {
                    Some(owner) => owner,
                    None => owner.insert(script_owner(tag, &records)?),
                };
                self.new_rows
                    .entry((node.target.clone(), node.rustc_version.clone()))
                    .or_default()
                    .script(node, task, record, &records, options.withdrawals)?;
                self.script_rows.insert(
                    (
                        record.compile_key.clone(),
                        record.bundle_digest.clone(),
                        record.unit_shape.invocation,
                    ),
                    (record.target.clone(), record_to_index_row(record)),
                );
            } else {
                fold_row(
                    self.new_rows.entry(key).or_default(),
                    record_to_index_row(record),
                )?;
            }
        }
        for program in &records.local_programs {
            let key = (
                program.node.target.clone(),
                program.node.rustc_version.clone(),
            );
            named.insert(key.clone());
            if disposition == RecordDisposition::Fold {
                self.new_programs
                    .entry(key)
                    .or_default()
                    .push(program.clone());
            }
        }
        if replay {
            return Ok(());
        }
        if named.len() > 1 {
            self.shared_tags.insert(
                tag.to_owned(),
                named
                    .iter()
                    .map(|(target, rustc)| {
                        options.channel.index_tag(target.as_str(), rustc.as_str())
                    })
                    .collect(),
            );
        }
        for key in named {
            self.new_folded
                .entry(key)
                .or_default()
                .insert(tag.to_owned());
        }
        if disposition == RecordDisposition::Fold {
            // Every row must supersede its predecessor above. Only the
            // exported delta can discard retired bytes at pull time.
            self.new_records
                .artifacts
                .extend(records.artifacts.into_iter().filter(|record| {
                    options
                        .withdrawals
                        .is_none_or(|policy| !policy.excludes_record(record))
                }));
            self.new_records
                .local_programs
                .extend(records.local_programs);
        }
        Ok(())
    }

    /// A host lookup has one row per script key, but each owning task
    /// advances its digest independently. Resolve the owners first, then
    /// use the same task hash order as a full fold for the shared lookup.
    fn script_changes(
        &mut self,
        prev: &BTreeMap<(TargetTriple, WireRustcVersion), PrevSlice>,
        reset: &BTreeSet<(TargetTriple, WireRustcVersion)>,
        policy: &stow_types::records::Withdrawals,
    ) -> BTreeMap<String, (String, String, UnitInvocation)> {
        let mut winners = BTreeMap::new();
        let mut owners = BTreeMap::new();
        let previous = prev.iter().filter(|(key, _)| !reset.contains(*key));
        for scripts in previous
            .clone()
            .map(|(_, slice)| &slice.index.outputs.scripts)
            .chain(self.new_rows.values().map(|rows| &rows.scripts))
        {
            for (task, keys) in scripts {
                for (key, output) in keys {
                    owners.insert((task, key), output);
                }
            }
        }
        for ((task, key), output) in owners {
            if !policy.contains(&output.bundle_digest) {
                let candidate = (
                    stow_types::records::task_id_hash(task),
                    output.bundle_digest.clone(),
                    output.invocation,
                );
                let selected = winners
                    .entry(key.clone())
                    .or_insert_with(|| candidate.clone());
                if candidate > *selected {
                    *selected = candidate;
                }
            }
        }

        for (slice_key, slice) in previous {
            for row in &slice.index.build_scripts {
                if winners
                    .get(&row.compile_key)
                    .is_some_and(|(_, digest, invocation)| {
                        digest == &row.bundle_digest && *invocation == row.unit_shape.invocation
                    })
                    && !policy.excludes_row(row)
                {
                    winners.remove(&row.compile_key);
                } else {
                    self.new_rows
                        .entry(slice_key.clone())
                        .or_default()
                        .retired_scripts
                        .insert(row.compile_key.clone());
                }
            }
        }

        winners
    }

    async fn resolve_scripts<R>(
        &mut self,
        prev: &BTreeMap<(TargetTriple, WireRustcVersion), PrevSlice>,
        reset: &BTreeSet<(TargetTriple, WireRustcVersion)>,
        folded: &BTreeSet<&str>,
        pull: &R,
        rustc: &WireRustcVersion,
        options: ExportOptions<'_>,
    ) -> stow_types::error::Result<usize>
    where
        R: Fn(&str) -> PullFut<'static, BuildRecords> + Sync,
    {
        let empty = stow_types::records::Withdrawals::default();
        let policy = options.withdrawals.unwrap_or(&empty);
        let winners = self.script_changes(prev, reset, policy);
        let mut missing = BTreeSet::new();
        for (key, (hash, digest, invocation)) in &winners {
            if !self
                .script_rows
                .contains_key(&(key.clone(), digest.clone(), *invocation))
            {
                missing.insert(hash.as_str());
            }
        }
        let mut review = script_repair::Review::default();
        for (key, slice) in prev.iter().filter(|(key, _)| !reset.contains(*key)) {
            review.include(&slice.index, self.new_rows.get(key), policy)?;
        }
        missing.extend(review.owners());
        // The previous host slice only retained its winner. A withdrawal
        // can expose another owner's script without a new build. Read
        // only that owner's signed history, without replaying its library.
        let mut recovered = 0;
        if !missing.is_empty() {
            let mut tags: Vec<_> = folded
                .iter()
                .filter_map(|&tag| {
                    let parsed = parse_records_tag(tag)?;
                    (parsed.rustc_version == rustc.as_str() && missing.contains(parsed.task_hash))
                        .then_some((parsed.task_hash, parsed.build, tag))
                })
                .collect();
            drop(missing);
            tags.sort_unstable();
            let mut reads = futures_util::stream::iter(tags.into_iter().map(|(hash, _, tag)| {
                let read = pull(tag);
                async move { read.await.map(|records| (tag, hash, records)) }
            }))
            .buffered(RECORDS_PULL_CONCURRENCY);
            while let Some((tag, hash, records)) = reads.try_next().await? {
                recovered += 1;
                if classify_records(&records, options) != RecordDisposition::Fold {
                    continue;
                }
                review.recover(hash, tag, &records, policy, &mut self.new_rows)?;
                for record in &records.artifacts {
                    if record.artifact_kind == stow_types::artifact::ArtifactKind::BuildScript
                        && !policy.excludes_record(record)
                        && winners.get(&record.compile_key).is_some_and(
                            |(owner, digest, invocation)| {
                                owner == hash
                                    && digest == &record.bundle_digest
                                    && *invocation == record.unit_shape.invocation
                            },
                        )
                    {
                        script_owner(tag, &records)?;
                        self.script_rows.insert(
                            (
                                record.compile_key.clone(),
                                record.bundle_digest.clone(),
                                record.unit_shape.invocation,
                            ),
                            (record.target.clone(), record_to_index_row(record)),
                        );
                    }
                }
            }
        }
        review.finish()?;
        for (key, (hash, digest, invocation)) in winners {
            let (host, row) = self
                .script_rows
                .remove(&(key.clone(), digest, invocation))
                .ok_or_else(|| stow_error!("no signed build script for {key} from task {hash}"))?;
            fold_row(self.new_rows.entry((host, rustc.clone())).or_default(), row)?;
        }
        Ok(recovered)
    }
}

/// Build order is numeric within each task. A previously folded run
/// may have to win again when an older tag first appears.
fn ordered_record_tags<'a>(
    tags: &'a [String],
    folded: &BTreeSet<&'a str>,
    rustc: &WireRustcVersion,
) -> Vec<&'a str> {
    let mut missing: Vec<_> =
        tags.iter()
            .filter_map(|tag| {
                let parsed = parse_records_tag(tag)?;
                (parsed.rustc_version == rustc.as_str() && !folded.contains(tag.as_str()))
                    .then_some((parsed.task_hash, parsed.build, tag.as_str()))
            })
            .collect();
    // Reapply the suffix of a task's history when an older run first appears
    // after a newer one. This preserves distinct shapes from the late run
    // while letting the same record win as in a full ordered fold.
    if !missing.is_empty() && !folded.is_empty() {
        let mut earliest = BTreeMap::new();
        for &(task, build, _) in &missing {
            let first = earliest.entry(task).or_insert(build);
            *first = (*first).min(build);
        }
        missing.extend(folded.iter().filter_map(|&tag| {
            let parsed = parse_records_tag(tag)?;
            (parsed.rustc_version == rustc.as_str()
                && parsed.build > *earliest.get(parsed.task_hash)?)
            .then_some((parsed.task_hash, parsed.build, tag))
        }));
    }
    missing.sort_unstable();
    missing.into_iter().map(|(_, _, tag)| tag).collect()
}

async fn export_pass_with<P, R>(
    tags: &[String],
    pull_prev: P,
    pull_records: R,
    options: ExportOptions<'_>,
    rustc: &WireRustcVersion,
) -> stow_types::error::Result<ExportPass>
where
    P: Fn(&str) -> PullFut<'static, Option<((TargetTriple, WireRustcVersion), PrevSlice)>>
        + Send
        + Sync,
    R: Fn(&str) -> PullFut<'static, BuildRecords> + Send + Sync,
{
    validate_export_options(options, rustc)?;

    let is_own_rustc =
        |tag_rustc: &str| WireRustcVersion::parse(tag_rustc).is_ok_and(|v| v == *rustc);
    let folded_prefix = options.channel.folded_prefix();
    let index_prefix = options.channel.index_prefix();
    let own_suffixes: BTreeSet<&str> = tags
        .iter()
        .filter_map(|tag| {
            options
                .channel
                .folded_tag_parts(tag)
                .filter(|(_, tag_rustc)| is_own_rustc(tag_rustc))
                .map(|_| &tag[folded_prefix.len()..])
                .or_else(|| {
                    options
                        .channel
                        .index_tag_parts(tag)
                        .filter(|(_, tag_rustc)| is_own_rustc(tag_rustc))
                        .map(|_| &tag[index_prefix.len()..])
                })
        })
        .collect();
    let mut prev: BTreeMap<(TargetTriple, WireRustcVersion), PrevSlice> = BTreeMap::new();
    let mut reset_slices: BTreeSet<(TargetTriple, WireRustcVersion)> = BTreeSet::new();
    // A full fold forgets every old row and record mark, but its
    // publication still succeeds the previous signed generation.
    {
        let folded_tags: Vec<String> = own_suffixes
            .iter()
            .map(|suffix| format!("{folded_prefix}{suffix}"))
            .collect();
        let pairs = futures_util::stream::iter(folded_tags.iter().map(|tag| pull_prev(tag)))
            .buffered(PREV_PULL_CONCURRENCY)
            .try_collect::<Vec<_>>()
            .await?;
        // A records tag can span slices. When the candidate changes,
        // any member of the folded union can hide an early build for
        // the new compiler. Replay signed records for this rustc only.
        let respun = pairs.iter().flatten().any(|(_, slice)| {
            slice.index.header.rustc_full_version.as_deref() != Some(options.rustc_full_version)
        });
        for (key, mut slice) in pairs.into_iter().flatten() {
            if options.full || respun {
                slice.folded.clear();
                reset_slices.insert(key.clone());
            }
            if slice.index.header.channel() != options.channel {
                return Err(stow_error!(
                    "previous slice {}/{} has provisional={}, expected {}",
                    key.0,
                    key.1,
                    slice.index.header.provisional,
                    options.channel.is_provisional(),
                ));
            }
            prev.insert(key, slice);
        }
    }

    let folded_union: BTreeSet<&str> = prev
        .values()
        .flat_map(|slice| slice.folded.iter().map(String::as_str))
        .collect();
    let order = ordered_record_tags(tags, &folded_union, rustc);
    let pulled_count = order.len();
    // The sorted order determines which build supersedes a tag. Bound
    // completed records waiting for an earlier pull by the same window.
    let mut pulls = futures_util::stream::iter(order.into_iter().map(|tag| {
        let pull = pull_records(tag);
        async move { pull.await.map(|records| (tag, records)) }
    }))
    .buffered(RECORDS_PULL_CONCURRENCY);
    let mut delta = FoldedDelta::default();
    while let Some((tag, records)) = pulls.try_next().await? {
        delta.fold(tag, records, folded_union.contains(tag), options)?;
    }
    drop(pulls);
    let recovered = delta
        .resolve_scripts(
            &prev,
            &reset_slices,
            &folded_union,
            &pull_records,
            rustc,
            options,
        )
        .await?;
    Ok(ExportPass {
        slices: merge_exports(
            prev,
            &reset_slices,
            delta.new_rows,
            &delta.new_programs,
            &delta.new_folded,
            rustc,
            options,
        )?,
        shared_tags: delta.shared_tags,
        new_records: delta.new_records,
        pulled: pulled_count + recovered,
    })
}

#[cfg(test)]
async fn export_pass<P, R>(
    tags: &[String],
    pull_prev: P,
    pull_records: R,
    full: bool,
    rustc: &WireRustcVersion,
) -> stow_types::error::Result<ExportPass>
where
    P: Fn(&str) -> PullFut<'static, Option<((TargetTriple, WireRustcVersion), PrevSlice)>>
        + Send
        + Sync,
    R: Fn(&str) -> PullFut<'static, BuildRecords> + Send + Sync,
{
    export_pass_with(
        tags,
        pull_prev,
        pull_records,
        ExportOptions {
            full,
            ..ExportOptions::default()
        },
        rustc,
    )
    .await
}

struct MergedSliceInput {
    outputs: stow_types::index::TaskOutputs,
    target: TargetTriple,
    rustc_version: WireRustcVersion,
    rows: Vec<ArtifactIndexRow>,
    folded: Vec<String>,
    prev_slice: Option<DeltaBase>,
    programs: Vec<LocalProcMacro>,
}

// The scheduler keys generations by target and rustc version across both
// channels. A live root must not reuse a provisional generation if its
// first report is interrupted. Like full recovery without a base, the
// single writer stamps the root with its export time in microseconds,
// which fits exactly in a JSON number and identifies where replay stops.
fn recovery_generation(now: &str) -> stow_types::error::Result<i64> {
    let time = time::OffsetDateTime::parse(now, &time::format_description::well_known::Rfc3339)?;
    Ok(i64::try_from(time.unix_timestamp_nanos() / 1_000)?)
}

fn is_history_root(header: &ArtifactIndexHeader) -> bool {
    header.generation == 1
        || recovery_generation(&header.generated_at).is_ok_and(|root| root == header.generation)
}

/// Fold before withdrawing: no older occupant may be exposed by deleting
/// the winner. Retain the obligation until this task supplies the same key.
fn apply_withdrawals(
    index: &mut ArtifactIndex,
    withdrawals: &stow_types::records::Withdrawals,
) -> stow_types::error::Result<()> {
    let mut outputs = std::mem::take(&mut index.outputs);
    for row in &index.rows {
        if withdrawals.contains(&row.bundle_digest)
            && !stow_types::records::Withdrawals::default().excludes_row(row)
        {
            let node = index.row_node(row);
            let task = node.task_id(&row.dependency_identity()?);
            outputs.repairs.entry(task.clone()).or_insert_with(|| {
                stow_types::index::RepairInputs {
                    node,
                    dependency_task_ids: row.dependency_task_ids.clone(),
                }
            });
            outputs.missing.entry(task).or_default().insert(
                row.compile_key.clone(),
                stow_types::index::TaskOutput {
                    bundle_digest: row.bundle_digest.clone(),
                    invocation: row.unit_shape.invocation,
                },
            );
        } else if !outputs.missing.is_empty() && !withdrawals.excludes_row(row) {
            outputs.restore(&index.row_task_id(row)?, &row.compile_key);
        }
    }
    let scripts = std::mem::take(&mut outputs.scripts);
    for (task, keys) in &scripts {
        for (key, output) in keys {
            if withdrawals.contains(&output.bundle_digest) {
                outputs
                    .missing
                    .entry(task.clone())
                    .or_default()
                    .insert(key.clone(), output.clone());
            } else {
                outputs.restore(task, key);
            }
        }
    }
    outputs.scripts = scripts;
    index.outputs = outputs;
    index.rows.retain(|row| !withdrawals.excludes_row(row));
    index
        .build_scripts
        .retain(|row| !withdrawals.excludes_row(row));
    index.header.row_count = u64::try_from(index.rows.len())?;
    Ok(())
}

fn finalize_merged_slice(
    input: MergedSliceInput,
    now: &str,
    options: ExportOptions<'_>,
) -> stow_types::error::Result<SliceExport<()>> {
    let mut candidates = input.rows;
    if let Some(policy) = options.withdrawals {
        // The host lookup deduplicates scripts across owners. A withdrawn
        // owner's copy must not displace another owner's valid script.
        candidates.retain(|row| {
            row.artifact_kind != stow_types::artifact::ArtifactKind::BuildScript
                || !policy.excludes_row(row)
        });
    }
    let (rows, build_scripts) = stow_types::index::partition_build_scripts(candidates);
    let generation = match &input.prev_slice {
        Some(slice) => slice
            .header
            .generation
            .checked_add(1)
            .ok_or_else(|| stow_error!("index generation overflow"))?,
        None if options.full || options.promote_provisional => recovery_generation(now)?,
        None => 1,
    };
    let row_count = u64::try_from(rows.len())
        .map_err(|_| stow_error!("row count {} exceeds u64", rows.len()))?;
    let mut index = ArtifactIndex {
        outputs: input.outputs,
        header: ArtifactIndexHeader {
            format_version: ARTIFACT_INDEX_FORMAT_VERSION,
            target: input.target.clone(),
            rustc_version: input.rustc_version.clone(),
            rustc_full_version: Some(options.rustc_full_version.to_owned()),
            provisional: options.channel.is_provisional(),
            generated_at: now.to_owned(),
            generation,
            row_count,
        },
        rows,
        build_scripts,
        local_programs: input.programs,
    };
    let empty = stow_types::records::Withdrawals::default();
    apply_withdrawals(&mut index, options.withdrawals.unwrap_or(&empty))?;
    Ok(SliceExport {
        content_sha256: (),
        index,
        folded: input.folded,
        prev: input.prev_slice,
        target: input.target,
        rustc_version: input.rustc_version,
    })
}

/// A script can be withdrawn on the host while the owning target is idle.
fn needs_withdrawal(index: &ArtifactIndex, policy: &stow_types::records::Withdrawals) -> bool {
    index
        .outputs
        .local_builds
        .values()
        .any(|proof| !proof.is_current())
        || index
            .rows
            .iter()
            .chain(&index.build_scripts)
            .any(|row| policy.excludes_row(row))
        || index.outputs.scripts.iter().any(|(task, keys)| {
            let missing = index.outputs.missing.get(task);
            keys.iter().any(|(key, output)| {
                policy.contains(&output.bundle_digest)
                    && missing.and_then(|outputs| outputs.get(key)) != Some(output)
            })
        })
}

/// Fold the new records into the previous slices: previous rows first,
/// then each new row through [`fold_row`] — a rebuilt unit replaces its
/// node's row, a second node publishing the same unit adds a row beside
/// it, a node's newer row on a bundle tag evicts its older one — and the
/// folded set growing by every tag a record named.
/// `generated_at` is stamped once so every slice of the pass matches.
fn merge_exports(
    mut prev: BTreeMap<(TargetTriple, WireRustcVersion), PrevSlice>,
    reset_slices: &BTreeSet<(TargetTriple, WireRustcVersion)>,
    mut new_rows: BTreeMap<(TargetTriple, WireRustcVersion), RowsByIdentity>,
    new_programs: &BTreeMap<(TargetTriple, WireRustcVersion), Vec<LocalProcMacro>>,
    new_folded: &BTreeMap<(TargetTriple, WireRustcVersion), BTreeSet<String>>,
    rustc: &WireRustcVersion,
    options: ExportOptions<'_>,
) -> stow_types::error::Result<Vec<SliceExport>> {
    let mut slices = Vec::new();
    let empty = stow_types::records::Withdrawals::default();
    let withdrawals = options.withdrawals.unwrap_or(&empty);
    let mut touched: BTreeSet<_> = prev
        .iter()
        .filter(|(_, slice)| needs_withdrawal(&slice.index, withdrawals))
        .map(|(key, _)| key.clone())
        .collect();
    touched.extend(new_rows.keys().cloned());
    touched.extend(new_folded.keys().cloned());
    touched.extend(reset_slices.iter().cloned());
    for target in CI_TARGET_TRIPLES {
        let key = (
            TargetTriple::parse(*target)
                .map_err(|error| stow_error!("CI_TARGET_TRIPLES entry {target}: {error}"))?,
            rustc.clone(),
        );
        if !prev.contains_key(&key) {
            touched.insert(key);
        }
    }
    // A dependency in a host slice can supersede an input on a different
    // target. Re-evaluate against a single view of all final rows.
    let evidence = !new_programs.is_empty()
        || new_rows.values().any(|r| !r.local_builds.is_empty())
        || prev.values().any(|s| {
            !s.index.outputs.local_builds.is_empty() || !s.index.local_programs.is_empty()
        });
    if evidence && !touched.is_empty() {
        touched.extend(prev.keys().cloned());
    }
    for key in &touched {
        let prev_slice = prev.remove(key);
        let reset = reset_slices.contains(key);
        let mut incoming = new_rows.remove(key).unwrap_or_default();
        let mut outputs = stow_types::index::TaskOutputs::default();
        let local_builds = std::mem::take(&mut incoming.local_builds);
        let incoming_scripts = std::mem::take(&mut incoming.scripts);
        let local_scripts = std::mem::take(&mut incoming.local_scripts);
        let retired_scripts = std::mem::take(&mut incoming.retired_scripts);
        let programs = merge_local_programs(
            prev_slice.as_ref().filter(|_| !reset),
            new_programs.get(key),
        )?;
        let (merged, mut folded, prev_slice) = if let Some(slice) = prev_slice {
            let digest = content_sha256(&slice.index)?;
            let merged = if reset {
                incoming
            } else {
                outputs = slice.index.outputs;
                let mut merged = RowsByIdentity::default();
                for row in slice
                    .index
                    .rows
                    .into_iter()
                    .chain(
                        slice
                            .index
                            .build_scripts
                            .into_iter()
                            .filter(|row| !retired_scripts.contains(&row.compile_key)),
                    )
                    .chain(incoming.into_values())
                {
                    fold_row(&mut merged, row)?;
                }
                merged
            };
            (
                merged,
                slice.folded,
                Some(DeltaBase {
                    header: slice.index.header,
                    content_sha256: digest,
                    encoded: slice.encoded,
                }),
            )
        } else {
            // Fresh slices have already been folded in build order.
            (incoming, BTreeSet::new(), None)
        };
        if let Some(marks) = new_folded.get(key) {
            folded.extend(marks.iter().cloned());
        }
        outputs.local_builds.extend(local_builds);
        script_repair::merge(&mut outputs, incoming_scripts, local_scripts);
        slices.push(MergedSliceInput {
            target: key.0.clone(),
            rustc_version: key.1.clone(),
            outputs,
            rows: merged.into_values().collect(),
            folded: folded.into_iter().collect(),
            prev_slice,
            programs,
        });
    }
    finalize_exports(slices, options)
}

fn finalize_exports(
    mut slices: Vec<MergedSliceInput>,
    options: ExportOptions<'_>,
) -> stow_types::error::Result<Vec<SliceExport>> {
    slices.sort_by(|a, b| {
        slice_order_key(a.target.as_str(), a.rustc_version.as_str()).cmp(&slice_order_key(
            b.target.as_str(),
            b.rustc_version.as_str(),
        ))
    });
    let now = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|error| stow_error!("format generated_at: {error}"))?;
    let exports = slices
        .into_iter()
        .map(|input| finalize_merged_slice(input, &now, options))
        .collect::<stow_types::error::Result<Vec<_>>>()?;
    project_exports(exports)
}

fn project_exports(
    mut exports: Vec<SliceExport<()>>,
) -> stow_types::error::Result<Vec<SliceExport>> {
    eligibility::project(&mut exports)?;
    exports.into_iter().map(SliceExport::finish).collect()
}

impl SliceExport<()> {
    fn finish(mut self) -> stow_types::error::Result<SliceExport> {
        let content_sha256 = content_sha256(&self.index)?;
        if let Some(previous) = &self.prev
            && content_sha256 == previous.content_sha256
        {
            self.index.header = previous.header.clone();
        }
        Ok(SliceExport {
            content_sha256,
            target: self.target,
            rustc_version: self.rustc_version,
            index: self.index,
            folded: self.folded,
            prev: self.prev,
        })
    }
}

fn merge_local_programs(
    previous: Option<&PrevSlice>,
    incoming: Option<&Vec<LocalProcMacro>>,
) -> stow_types::error::Result<Vec<LocalProcMacro>> {
    let mut programs = BTreeMap::new();
    for program in previous
        .into_iter()
        .flat_map(|slice| &slice.index.local_programs)
        .chain(incoming.into_iter().flatten())
    {
        programs.insert(
            (
                program.task_id()?,
                program.unit_shape,
                program.compile_key.clone(),
            ),
            program.clone(),
        );
    }
    Ok(programs.into_values().collect())
}

/// Whether `tag` is in a namespace an export pass reads: the live and
/// provisional folded sets, the index slices, and the records.
fn is_export_tag(tag: &str) -> bool {
    [
        "folded.",
        "index.",
        "provisional-folded.",
        "provisional-index.",
        "records-",
    ]
    .iter()
    .any(|prefix| tag.starts_with(prefix))
}

/// One export pass over the whole registry: writes each changed slice as
/// `index.<target>.<rustc>` (or `provisional-index.<target>.<rustc>`) plus its
/// folded companion under `--out-dir`, `slices.json` for the publish/report
/// loop, and `new-records.json` — the records the pass folded.
async fn index_export(args: IndexExportArgs) -> stow_types::error::Result<()> {
    let rustc_version = WireRustcVersion::parse(args.rustc_version.clone())
        .map_err(|error| stow_error!("--rustc-version: {error}"))?;
    let channel = if args.provisional {
        IndexChannel::Provisional
    } else {
        IndexChannel::Live
    };
    let withdrawals = stow_types::records::Withdrawals::load()?;
    let options = ExportOptions {
        withdrawals: Some(&withdrawals),
        full: args.full,
        channel,
        rustc_full_version: &args.rustc_full_version,
        promote_provisional: args.promote_provisional,
    };
    let base = registry_base()?;
    let http = stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT).await?;
    let repository = cache_repository(&rustc_version);
    let session = base.session(&repository, &http);
    let trust = stow_oci::verify::records_trust().await?;
    let mut tags = session
        .list_tags()
        .await
        .map_err(|error| stow_error!("list registry tags: {error}"))?;
    tags.retain(|tag| is_export_tag(tag));
    tags.sort();
    let ctx = std::sync::Arc::new(PullContext {
        session,
        repository,
        trust,
        channel,
    });
    let pull_prev = {
        let full = options.full;
        let ctx = ctx.clone();
        move |tag: &str| {
            let ctx = ctx.clone();
            let tag = tag.to_owned();
            Box::pin(async move { ctx.prev_slice(&tag, full).await }) as PullFut<'static, _>
        }
    };
    let pull_records = {
        let ctx = ctx.clone();
        move |tag: &str| {
            let ctx = ctx.clone();
            let tag = tag.to_owned();
            Box::pin(async move { ctx.records(&tag).await }) as PullFut<'static, _>
        }
    };
    let pass = export_pass_with(&tags, pull_prev, pull_records, options, &rustc_version).await?;
    tracing::info!(
        pulled = pass.pulled,
        slices = pass.slices.len(),
        new_records = pass.new_records.artifacts.len(),
        provisional = channel.is_provisional(),
        "exported artifact index"
    );

    write_export_dir(
        &args.out_dir,
        pass.slices,
        &pass.shared_tags,
        Some(&pass.new_records),
    )
    .await
}

/// Write an exported (or promoted/discarded) slice set to `out_dir` in the
/// exact layout `stow-admin index publish --dir` consumes.
async fn write_export_dir(
    out_dir: &std::path::Path,
    slices: Vec<SliceExport>,
    shared_tags: &BTreeMap<String, Vec<String>>,
    new_records: Option<&BuildRecords>,
) -> stow_types::error::Result<()> {
    tokio::fs::create_dir_all(out_dir)
        .await
        .map_err(|error| stow_error!("create {}: {error}", out_dir.display()))?;
    let mut summaries = Vec::new();
    for slice in slices {
        let summary = write_exported_slice(out_dir, &slice).await?;
        let line = serde_json::to_string(&summary)
            .map_err(|error| stow_error!("serialize index summary: {error}"))?;
        render::emit_line(&line);
        summaries.push(summary);
    }
    tokio::fs::write(out_dir.join("slices.json"), serde_json::to_vec(&summaries)?)
        .await
        .map_err(|error| stow_error!("write slices.json: {error}"))?;
    tokio::fs::write(
        out_dir.join("shared-tags.json"),
        serde_json::to_vec(shared_tags)?,
    )
    .await
    .map_err(|error| stow_error!("write shared-tags.json: {error}"))?;
    if let Some(new_records) = new_records {
        tokio::fs::write(
            out_dir.join("new-records.json"),
            serde_json::to_vec(new_records)?,
        )
        .await
        .map_err(|error| stow_error!("write new-records.json: {error}"))?;
    }
    // Remove any stale `published.json` from an earlier wave sharing `--out-dir`.
    match tokio::fs::remove_file(out_dir.join("published.json")).await {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(stow_error!("remove stale published.json: {error}")),
    }
    Ok(())
}

/// Result of the pure release-day promotion / discard decision.
struct PromotePass {
    summary: IndexPromoteSummary,
    slices: Vec<SliceExport>,
}

/// Pure release-day guard comparing published provisional slices for `rustc`
/// against the shipped compiler's `rustc --version` string (commit hash).
///
/// - Live slice already exists → [`PromotionOutcome::AlreadyLive`] (idempotent).
/// - No provisional slices exist → [`PromotionOutcome::None`] (`needs_preheat: true`).
/// - Every provisional slice carries `provisional == true` and
///   `rustc_full_version == Some(shipped_rustc_full_version)` →
///   [`PromotionOutcome::Promoted`] (`needs_preheat: false`), emitting live
///   history roots with the provisional rows and folded tags.
/// - Any provisional slice disagrees (a release respin) or lacks a recorded
///   commit hash → [`PromotionOutcome::Discarded`] (`needs_preheat: true`),
///   emitting empty live history roots without carrying folded marks.
///   The next export can recover records for the shipped compiler.
fn empty_promote_pass(
    rustc: &WireRustcVersion,
    shipped_rustc_full_version: &str,
    outcome: PromotionOutcome,
    needs_preheat: bool,
) -> PromotePass {
    PromotePass {
        summary: IndexPromoteSummary {
            rustc_version: rustc.as_str().to_owned(),
            shipped_rustc_full_version: shipped_rustc_full_version.to_owned(),
            outcome,
            slices: 0,
            promoted_rows: 0,
            discarded_rows: 0,
            needs_preheat,
        },
        slices: Vec::new(),
    }
}

// Promotion has no record delta from which to reconstruct the shared-tag
// map. A cross build publishes its host first, so only the owning target
// can acknowledge it. A host marker alone could hide a failed target
// forever, even if the provisional target folded set was never written.
fn promoted_marks(slice: &SliceExport) -> stow_types::error::Result<Vec<String>> {
    use stow_types::records::task_id_hash;

    let index = &slice.index;
    let mut owners = BTreeSet::new();
    for row in &index.rows {
        owners.insert(task_id_hash(&index.row_task_id(row)?));
    }
    for program in &index.local_programs {
        owners.insert(task_id_hash(&program.task_id()?));
    }
    owners.extend(
        index
            .outputs
            .local_builds
            .keys()
            .map(|task| task_id_hash(task)),
    );
    owners.extend(index.outputs.missing.keys().map(|task| task_id_hash(task)));
    let mut marks = Vec::new();
    for tag in &slice.folded {
        let parsed =
            parse_records_tag(tag).ok_or_else(|| stow_error!("invalid records tag {tag}"))?;
        if owners.contains(parsed.task_hash) {
            marks.push(tag.clone());
        }
    }
    Ok(marks)
}

fn build_promoted_slice(
    target: TargetTriple,
    rustc: &WireRustcVersion,
    shipped_rustc_full_version: &str,
    now: &str,
    prev: Option<PrevSlice>,
) -> stow_types::error::Result<SliceExport<()>> {
    let (rows, build_scripts, local_programs, outputs, folded) = prev.map_or_default(|slice| {
        (
            slice.index.rows,
            slice.index.build_scripts,
            slice.index.local_programs,
            slice.index.outputs,
            slice.folded.into_iter().collect(),
        )
    });
    let row_count = u64::try_from(rows.len())
        .map_err(|_| stow_error!("row count {} exceeds u64", rows.len()))?;
    let index = ArtifactIndex {
        outputs,
        header: ArtifactIndexHeader {
            format_version: ARTIFACT_INDEX_FORMAT_VERSION,
            target: target.clone(),
            rustc_version: rustc.clone(),
            rustc_full_version: Some(shipped_rustc_full_version.to_owned()),
            provisional: false,
            generated_at: now.to_owned(),
            generation: recovery_generation(now)?,
            row_count,
        },
        rows,
        build_scripts,
        local_programs,
    };
    Ok(SliceExport {
        content_sha256: (),
        target,
        rustc_version: rustc.clone(),
        index,
        folded,
        prev: None,
    })
}

fn promote_pass(
    rustc: &WireRustcVersion,
    shipped_rustc_full_version: &str,
    live_exists: bool,
    provisional_slices: Vec<(TargetTriple, PrevSlice)>,
) -> stow_types::error::Result<PromotePass> {
    let (parsed_version, _) = parse_rustc_full_version(shipped_rustc_full_version)
        .map_err(|error| stow_error!("shipped rustc_full_version: {error}"))?;
    if parsed_version != *rustc {
        return Err(stow_error!(
            "shipped rustc_full_version `{shipped_rustc_full_version}` names rustc {parsed_version}, expected {rustc}"
        ));
    }
    if live_exists {
        return Ok(empty_promote_pass(
            rustc,
            shipped_rustc_full_version,
            PromotionOutcome::AlreadyLive,
            false,
        ));
    }
    if provisional_slices.is_empty() {
        return Ok(empty_promote_pass(
            rustc,
            shipped_rustc_full_version,
            PromotionOutcome::None,
            true,
        ));
    }

    let all_match = provisional_slices.iter().all(|(_, slice)| {
        slice.index.header.provisional
            && slice.index.header.rustc_version == *rustc
            && slice.index.header.rustc_full_version.as_deref() == Some(shipped_rustc_full_version)
    });
    let mut by_target: BTreeMap<TargetTriple, PrevSlice> = provisional_slices.into_iter().collect();
    let mut targets: BTreeSet<TargetTriple> = by_target.keys().cloned().collect();
    for target in CI_TARGET_TRIPLES {
        targets.insert(
            TargetTriple::parse(*target)
                .map_err(|error| stow_error!("CI_TARGET_TRIPLES entry {target}: {error}"))?,
        );
    }
    let mut ordered_targets: Vec<TargetTriple> = targets.into_iter().collect();
    ordered_targets.sort_by(|a, b| {
        slice_order_key(a.as_str(), rustc.as_str())
            .cmp(&slice_order_key(b.as_str(), rustc.as_str()))
    });
    let now = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|error| stow_error!("format generated_at: {error}"))?;

    let withdrawals = stow_types::records::Withdrawals::load()?;
    let candidate_rows: u64 = by_target.values().map(|s| s.index.header.row_count).sum();
    let mut slices = Vec::with_capacity(ordered_targets.len());
    for target in ordered_targets {
        let mut prev = by_target.remove(&target).filter(|_| all_match);
        if let Some(slice) = &mut prev {
            apply_withdrawals(&mut slice.index, &withdrawals)?;
        }
        slices.push(build_promoted_slice(
            target,
            rustc,
            shipped_rustc_full_version,
            &now,
            prev,
        )?);
    }
    // A host withdrawal can invalidate evidence on another target. Derive
    // acknowledgements only from owners that survive the complete projection.
    let mut slices = project_exports(slices)?;
    let mut promoted_rows = 0;
    for slice in &mut slices {
        slice.folded = promoted_marks(slice)?;
        promoted_rows += slice.index.header.row_count;
    }
    let discarded_rows = candidate_rows - promoted_rows;

    let (outcome, needs_preheat) = if all_match {
        (PromotionOutcome::Promoted, false)
    } else {
        (PromotionOutcome::Discarded, true)
    };
    Ok(PromotePass {
        summary: IndexPromoteSummary {
            rustc_version: rustc.as_str().to_owned(),
            shipped_rustc_full_version: shipped_rustc_full_version.to_owned(),
            outcome,
            slices: slices.len(),
            promoted_rows,
            discarded_rows,
            needs_preheat,
        },
        slices,
    })
}

async fn manifest_tag_exists(
    session: &stow_oci::RegistrySession,
    tag: &str,
) -> stow_types::error::Result<bool> {
    let reference = session
        .reference(tag)
        .map_err(|error| stow_error!("tag reference {tag}: {error}"))?;
    match session.fetch_manifest_digest(&reference).await {
        Ok(_) => Ok(true),
        Err(error) if error.is_not_found() => Ok(false),
        Err(error) => Err(stow_error!("probe manifest {tag}: {error}")),
    }
}

/// Probe whether any live slice already exists for `rustc_version` across
/// `CI_TARGET_TRIPLES`, and if not, return the provisional folded tags whose
/// provisional index or folded tag is published. Uses bounded concurrent
/// manifest `HEAD` probes rather than paginating the repository's full
/// `tags/list` (which carries every `records-*` tag and takes minutes on a
/// populated toolchain).
async fn discover_promote_slices<F, Fut>(
    rustc_version: &WireRustcVersion,
    probe: F,
) -> stow_types::error::Result<(bool, Vec<String>)>
where
    F: Fn(String) -> Fut + Copy + Send + Sync,
    Fut: std::future::Future<Output = stow_types::error::Result<bool>> + Send,
{
    let live_exists = futures_util::stream::iter(CI_TARGET_TRIPLES.iter().map(|target| {
        let tag = IndexChannel::Live.index_tag(target, rustc_version.as_str());
        async move { probe(tag).await }
    }))
    .buffered(PREV_PULL_CONCURRENCY)
    .try_collect::<Vec<bool>>()
    .await?
    .into_iter()
    .any(|exists| exists);

    if live_exists {
        return Ok((true, Vec::new()));
    }

    let provisional_folded_tags =
        futures_util::stream::iter(CI_TARGET_TRIPLES.iter().map(|target| {
            let index_tag = IndexChannel::Provisional.index_tag(target, rustc_version.as_str());
            let folded_tag = IndexChannel::Provisional.folded_tag(target, rustc_version.as_str());
            async move {
                let (has_index, has_folded) =
                    futures_util::future::try_join(probe(index_tag), probe(folded_tag.clone()))
                        .await?;
                Ok::<_, stow_types::error::Error>((has_index || has_folded).then_some(folded_tag))
            }
        }))
        .buffered(PREV_PULL_CONCURRENCY)
        .try_collect::<Vec<Option<String>>>()
        .await?
        .into_iter()
        .flatten()
        .collect();

    Ok((false, provisional_folded_tags))
}

/// `stow-admin index promote` — evaluate provisional slices for a shipped
/// stable rustc against `static.rust-lang.org`'s commit hash and emit either
/// promoted live slices or empty discarded live slices into `--out-dir`.
async fn index_promote(args: IndexPromoteArgs) -> stow_types::error::Result<()> {
    let rustc_version = WireRustcVersion::parse(args.rustc_version.clone())
        .map_err(|error| stow_error!("--rustc-version: {error}"))?;
    let shipped_full = match args.rustc_full_version {
        Some(full) => full,
        None => {
            crate::rust_channel::shipped_rustc_release(&rustc_version)
                .await?
                .full_version
        }
    };

    let base = registry_base()?;
    let http = stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT).await?;
    let repository = cache_repository(&rustc_version);
    let session = base.session(&repository, &http);
    let (live_exists, folded_tags) = discover_promote_slices(&rustc_version, |tag| {
        let session = &session;
        async move { manifest_tag_exists(session, &tag).await }
    })
    .await?;

    let provisional_slices = if live_exists || folded_tags.is_empty() {
        Vec::new()
    } else {
        let trust = stow_oci::verify::records_trust().await?;
        let ctx = std::sync::Arc::new(PullContext {
            session,
            repository,
            trust,
            channel: IndexChannel::Provisional,
        });
        let pulled = futures_util::stream::iter(folded_tags.iter().map(|tag| {
            let ctx = ctx.clone();
            let tag = tag.clone();
            async move { ctx.prev_slice(&tag, false).await }
        }))
        .buffered(PREV_PULL_CONCURRENCY)
        .try_collect::<Vec<_>>()
        .await?;
        pulled
            .into_iter()
            .flatten()
            .map(|((target, _), slice)| (target, slice))
            .collect()
    };

    let pass = promote_pass(
        &rustc_version,
        &shipped_full,
        live_exists,
        provisional_slices,
    )?;
    tracing::info!(
        rustc = %rustc_version,
        outcome = ?pass.summary.outcome,
        slices = pass.summary.slices,
        promoted_rows = pass.summary.promoted_rows,
        discarded_rows = pass.summary.discarded_rows,
        needs_preheat = pass.summary.needs_preheat,
        "evaluated provisional pre-release slices"
    );

    write_export_dir(&args.out_dir, pass.slices, &BTreeMap::new(), None).await?;
    let summary_bytes = serde_json::to_vec(&pass.summary)?;
    tokio::fs::write(args.out_dir.join("promotion.json"), &summary_bytes)
        .await
        .map_err(|error| stow_error!("write promotion.json: {error}"))?;
    let line = serde_json::to_string(&pass.summary)
        .map_err(|error| stow_error!("serialize promotion summary: {error}"))?;
    render::emit_line(&line);
    Ok(())
}

async fn write_exported_slice(
    out_dir: &std::path::Path,
    slice: &SliceExport,
) -> stow_types::error::Result<IndexExportSummary> {
    let encoded;
    let bytes = if let Some(base) = &slice.prev
        && base.header.generation == slice.index.header.generation
    {
        &base.encoded
    } else {
        encoded = stow_shim::encode_index(&slice.index)
            .map_err(|error| stow_error!("encode index: {error}"))?;
        &encoded
    };
    let channel = slice.index.header.channel();
    let index_name = channel.index_tag(slice.target.as_str(), slice.rustc_version.as_str());
    let folded_name = channel.folded_tag(slice.target.as_str(), slice.rustc_version.as_str());
    let lookup_name = format!("{index_name}.lookup.json");
    let index_file = out_dir.join(&index_name);
    let folded_file = out_dir.join(&folded_name);
    let lookup_file = out_dir.join(&lookup_name);
    tokio::fs::write(&index_file, bytes)
        .await
        .map_err(|error| stow_error!("write index {}: {error}", index_file.display()))?;
    tokio::fs::write(&folded_file, serde_json::to_vec(&slice.folded)?)
        .await
        .map_err(|error| stow_error!("write folded {}: {error}", folded_file.display()))?;
    let lookup = LookupIndex::from_artifact_index(&slice.index);
    tokio::fs::write(&lookup_file, serde_json::to_vec(&lookup)?)
        .await
        .map_err(|error| stow_error!("write lookup {}: {error}", lookup_file.display()))?;
    // The `.prev` sidecar is the report's delta base — the index
    // this pass extended, captured while the tag still named it.
    if let Some(prev) = &slice.prev {
        tokio::fs::write(prev_path(&index_file), &prev.encoded)
            .await
            .map_err(|error| stow_error!("write previous-index sidecar: {error}"))?;
    }
    Ok(IndexExportSummary {
        target: slice.target.as_str().to_owned(),
        rustc_version: slice.rustc_version.as_str().to_owned(),
        tag: index_name.clone(),
        folded_tag: folded_name.clone(),
        index_file: index_name,
        folded_file: folded_name,
        lookup_file: lookup_name,
        rows: slice.index.header.row_count,
        bytes: bytes.len(),
        sha256: sha256_digest(bytes),
        content_sha256: slice.content_sha256.clone(),
        provisional: channel.is_provisional(),
    })
}

/// The sidecar `index export` leaves beside each emitted slice file:
/// the encoded index the slice's tag resolved to before this export
/// ran — `index report`'s delta base.
fn prev_path(out: &std::path::Path) -> std::path::PathBuf {
    let mut prev = out.as_os_str().to_os_string();
    prev.push(".prev");
    std::path::PathBuf::from(prev)
}

/// Read the `.prev` sidecar beside `file` — the report's delta base.
/// A history root has no sidecar and sends a full report.
/// A missing sidecar at any later generation is broken export wiring —
/// an error naming the file and the generation, never a silent full
/// report that turns a bug into an O(slice) resync; every other IO
/// error propagates.
async fn read_prev_sidecar(
    file: &std::path::Path,
    header: &ArtifactIndexHeader,
) -> stow_types::error::Result<Option<ArtifactIndex>> {
    let sidecar = prev_path(file);
    let bytes = match tokio::fs::read(&sidecar).await {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if is_history_root(header) {
                return Ok(None);
            }
            return Err(stow_error!(
                "missing previous-index sidecar {} for generation {}",
                sidecar.display(),
                header.generation,
            ));
        }
        Err(error) => {
            return Err(stow_error!(
                "read previous index {}: {error}",
                sidecar.display()
            ));
        }
    };
    ArtifactIndex::decode(&bytes)
        .map(Some)
        .map_err(|error| stow_error!("decode previous index {}: {error}", sidecar.display()))
}

/// The index file's semantic rows as [`PublishedSliceRow`]s — the
/// scheduler's slice membership. Artifact rows collapse onto semantic
/// identity + unit shape — several `c_metadata`/`compile_key` rows can name
/// one `(crate, version, features, profile, shape)` — so the report
/// deduplicates. Two rows of the same identity at different unit shapes
/// stay separate: the gate compares each shape an edge requires against
/// its own row. A measured row above the sysroot's glibc floor
/// publishes in the index but a baseline host cannot load it, so it
/// releases no dependent — the same rule the catalog's coverage oracle
/// applies (stow#336).
fn semantic_rows(index: &ArtifactIndex) -> stow_types::error::Result<Vec<PublishedSliceRow>> {
    let mut seen = std::collections::BTreeSet::new();
    index
        .rows
        .iter()
        .filter(|row| {
            row.min_glibc
                .is_none_or(|floor| floor <= stow_types::glibc::GLIBC_BASELINE)
        })
        .map(|row| {
            Ok(PublishedSliceRow {
                local_build: None,
                crate_name: row.crate_name.clone(),
                version: row.version.clone(),
                features_json: row.features_json.clone(),
                node_profile: row.node_profile.clone(),
                unit_shape: row.unit_shape,
                dependency_identity: row.dependency_identity()?,
            })
        })
        .filter(|row| {
            let Ok(row) = row else { return true };
            if !index.outputs.missing.is_empty() {
                let task = stow_types::task_graph::TaskNodeIdentity::of_published_row(
                    &row.crate_name,
                    &row.version,
                    &row.features_json,
                    &index.header.target,
                    &index.header.rustc_version,
                    row.unit_shape.side,
                    row.node_profile.clone(),
                )
                .task_id(&row.dependency_identity);
                if index.outputs.missing.contains_key(&task) {
                    return false;
                }
            }
            seen.insert(row_key(row))
        })
        .collect()
}

/// Only reports carry local outcomes. Coverage checks and lookup exports
/// consume positive rows alone.
fn report_rows(index: &ArtifactIndex) -> stow_types::error::Result<Vec<PublishedSliceRow>> {
    project_report_rows(index, true)
}

// The previous generation can name obsolete evidence. It must still
// match its owner, but it can only leave the scheduler in a retirement.
fn project_report_rows(
    index: &ArtifactIndex,
    adding: bool,
) -> stow_types::error::Result<Vec<PublishedSliceRow>> {
    use stow_types::eligibility::LocalEvidence;
    let mut rows = semantic_rows(index)?;
    // Both spellings share a single task-level gate. Retiring one
    // spelling must not lift the gate while another still applies.
    let mut seen = BTreeSet::new();
    for program in &index.local_programs {
        if !seen.insert(program.verified_task_id()?) {
            continue;
        }
        let row = PublishedSliceRow {
            local_build: Some(Box::new(LocalEvidence::Program(program.clone()))),
            crate_name: program.node.crate_name.clone(),
            version: program.node.version.clone(),
            features_json: program.node.features_json.clone(),
            node_profile: program.node.profile.clone(),
            unit_shape: program.unit_shape,
            dependency_identity: program.dependency_identity()?,
        };
        row.verify_evidence(&index.header.target, &index.header.rustc_version, adding)?;
        rows.push(row);
    }
    for proof in index.outputs.local_builds.values() {
        let row = PublishedSliceRow {
            crate_name: proof.node.crate_name.clone(),
            version: proof.node.version.clone(),
            features_json: proof.node.features_json.clone(),
            node_profile: proof.node.profile.clone(),
            unit_shape: UnitShape {
                side: if proof.node.host_side {
                    stow_types::public_cache::UnitSide::Host
                } else {
                    stow_types::public_cache::UnitSide::Target
                },
                invocation: proof.invocation,
                kind: stow_types::public_cache::UnitKind::Linked,
            },
            dependency_identity: DependencyIdentity::from_task_ids(
                proof.dependency_task_ids.iter().map(String::as_str),
            )?,
            local_build: Some(Box::new(LocalEvidence::Conflict(proof.clone()))),
        };
        row.verify_evidence(&index.header.target, &index.header.rustc_version, adding)?;
        rows.push(row);
    }
    Ok(rows)
}

/// Match the scheduler's bits. Downloads cover individual shapes. Local
/// evidence gates the task, so changing its representative invocation
/// must never retire that gate, even between parts of a delta.
type ReportKey = (
    String,
    String,
    String,
    stow_types::node_profile::NodeProfile,
    stow_types::identity::DependencyIdentity,
    stow_types::public_cache::UnitSide,
    Option<(UnitInvocation, stow_types::public_cache::UnitKind)>,
);

fn row_key(row: &PublishedSliceRow) -> ReportKey {
    (
        row.crate_name.as_str().to_owned(),
        row.version.to_string(),
        row.features_json.raw(),
        row.node_profile.clone(),
        row.dependency_identity.clone(),
        row.unit_shape.side,
        row.local_build
            .is_none()
            .then_some((row.unit_shape.invocation, row.unit_shape.kind)),
    )
}

/// One slice loaded and validated from `index export --out-dir` ahead of
/// phase 1.
struct PreparedSlice {
    summary: IndexExportSummary,
    rustc_version: WireRustcVersion,
    channel: IndexChannel,
    index_path: std::path::PathBuf,
    folded_path: std::path::PathBuf,
    index_bytes: Vec<u8>,
    folded: Vec<String>,
}

/// Phase-1 outcome for one slice inside [`publish_pass`].
enum Phase1Outcome {
    Published {
        manifest_digest: String,
        outcome: &'static str,
    },
    Failed(String),
    SkippedHostFailed(String),
}

/// Load and validate every slice listed in `slices.json` from `dir` before
/// pushing anything, so local corruption or export skew fails fast before any
/// tag moves.
async fn load_prepared_slices(
    dir: &std::path::Path,
    summaries: Vec<IndexExportSummary>,
) -> stow_types::error::Result<Vec<PreparedSlice>> {
    let mut prepared = Vec::with_capacity(summaries.len());
    for summary in summaries {
        let index_path = dir.join(&summary.index_file);
        let folded_path = dir.join(&summary.folded_file);
        let index_bytes = tokio::fs::read(&index_path)
            .await
            .map_err(|error| stow_error!("read index file {}: {error}", index_path.display()))?;
        let index = ArtifactIndex::decode(&index_bytes)
            .map_err(|error| stow_error!("decode index file {}: {error}", index_path.display()))?;
        if index.header.target.as_str() != summary.target
            || index.header.rustc_version.as_str() != summary.rustc_version
            || index.header.provisional != summary.provisional
        {
            return Err(stow_error!(
                "index file {} carries header {}/{} (provisional={}), expected {}/{} (provisional={})",
                index_path.display(),
                index.header.target,
                index.header.rustc_version,
                index.header.provisional,
                summary.target,
                summary.rustc_version,
                summary.provisional,
            ));
        }
        let channel = index.header.channel();
        let expected_tag = channel.index_tag(&summary.target, &summary.rustc_version);
        let expected_folded = channel.folded_tag(&summary.target, &summary.rustc_version);
        if summary.tag != expected_tag || summary.folded_tag != expected_folded {
            return Err(stow_error!(
                "slices.json tags {}/{} disagree with channel tags {expected_tag}/{expected_folded}",
                summary.tag,
                summary.folded_tag,
            ));
        }
        let actual_content_sha256 = content_sha256(&index).map_err(|error| {
            stow_error!("digest index content {}: {error}", index_path.display())
        })?;
        if actual_content_sha256 != summary.content_sha256 {
            return Err(stow_error!(
                "index file {} content_sha256 {actual_content_sha256} disagrees with slices.json {}",
                index_path.display(),
                summary.content_sha256,
            ));
        }
        let folded_bytes = tokio::fs::read(&folded_path)
            .await
            .map_err(|error| stow_error!("read folded file {}: {error}", folded_path.display()))?;
        let folded: Vec<String> = serde_json::from_slice(&folded_bytes).map_err(|error| {
            stow_error!("decode folded file {}: {error}", folded_path.display())
        })?;
        prepared.push(PreparedSlice {
            rustc_version: index.header.rustc_version,
            channel,
            summary,
            index_path,
            folded_path,
            index_bytes,
            folded,
        });
    }
    Ok(prepared)
}

fn build_publish_summary(
    slice: &PreparedSlice,
    manifest_digest: Option<String>,
    outcome: &str,
    index_published: bool,
    folded_published: bool,
    error: Option<String>,
) -> IndexPublishSummary {
    IndexPublishSummary {
        target: slice.summary.target.clone(),
        rustc_version: slice.summary.rustc_version.clone(),
        tag: slice.summary.tag.clone(),
        folded_tag: slice.summary.folded_tag.clone(),
        index_file: slice.summary.index_file.clone(),
        lookup_file: slice.summary.lookup_file.clone(),
        manifest_digest,
        outcome: outcome.to_owned(),
        index_published,
        folded_published,
        provisional: slice.channel.is_provisional(),
        error,
    }
}

async fn publish_phase1_indexes<'a, I>(
    ordered: &[&'a PreparedSlice],
    publish_index: &I,
) -> (Vec<Phase1Outcome>, BTreeSet<&'a str>)
where
    I: Fn(&'a PreparedSlice) -> PullFut<'a, (String, &'static str)> + Send + Sync,
{
    let mut failed_hosts: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut succeeded_tags: BTreeSet<&'a str> = BTreeSet::new();
    let mut outcomes: Vec<Phase1Outcome> = Vec::with_capacity(ordered.len());

    for &slice in ordered {
        if let Some(host) = cross_host_triple(&slice.summary.target)
            && failed_hosts.contains(&(host, slice.summary.rustc_version.as_str()))
        {
            let message = format!(
                "skipped {} because runner host slice {host} failed in phase 1",
                slice.summary.tag
            );
            tracing::error!(tag = %slice.summary.tag, host, "{message}");
            outcomes.push(Phase1Outcome::SkippedHostFailed(message));
            continue;
        }
        match publish_index(slice).await {
            Ok((manifest_digest, outcome)) => {
                tracing::info!(
                    tag = %slice.summary.tag,
                    %manifest_digest,
                    outcome,
                    "published artifact index slice"
                );
                succeeded_tags.insert(slice.summary.tag.as_str());
                outcomes.push(Phase1Outcome::Published {
                    manifest_digest,
                    outcome,
                });
            }
            Err(error) => {
                let message = error.to_string();
                tracing::error!(tag = %slice.summary.tag, error = %message, "index publish failed");
                failed_hosts.insert((
                    slice.summary.target.as_str(),
                    slice.summary.rustc_version.as_str(),
                ));
                outcomes.push(Phase1Outcome::Failed(message));
            }
        }
    }
    (outcomes, succeeded_tags)
}

async fn publish_phase2_folded<'a, F>(
    ordered: Vec<&'a PreparedSlice>,
    phase1: Vec<Phase1Outcome>,
    excluded_tags: &BTreeSet<&str>,
    publish_folded: &F,
) -> Vec<IndexPublishSummary>
where
    F: Fn(&'a PreparedSlice, Vec<String>) -> PullFut<'a, ()> + Send + Sync,
{
    let mut results = Vec::with_capacity(ordered.len());
    for (slice, p1) in ordered.into_iter().zip(phase1) {
        let summary = match p1 {
            Phase1Outcome::Published {
                manifest_digest,
                outcome,
            } => {
                let filtered: Vec<String> = slice
                    .folded
                    .iter()
                    .filter(|tag| !excluded_tags.contains(tag.as_str()))
                    .cloned()
                    .collect();
                let (folded_published, error) = match publish_folded(slice, filtered).await {
                    Ok(()) => {
                        tracing::info!(
                            folded_tag = %slice.summary.folded_tag,
                            "published artifact index folded set"
                        );
                        (true, None)
                    }
                    Err(error) => {
                        let message = error.to_string();
                        tracing::error!(
                            folded_tag = %slice.summary.folded_tag,
                            error = %message,
                            "folded set publish failed"
                        );
                        (false, Some(message))
                    }
                };
                build_publish_summary(
                    slice,
                    Some(manifest_digest),
                    outcome,
                    true,
                    folded_published,
                    error,
                )
            }
            Phase1Outcome::Failed(message) => {
                build_publish_summary(slice, None, "failed", false, false, Some(message))
            }
            Phase1Outcome::SkippedHostFailed(message) => build_publish_summary(
                slice,
                None,
                "skipped-host-failed",
                false,
                false,
                Some(message),
            ),
        };
        results.push(summary);
    }
    results
}

/// Two-phase publish of an export pass:
///
/// - **Phase 1**: publish `index.<target>.<rustc>` only, host slices before
///   cross slices. If a runner host slice fails, every cross slice built on
///   that host is skipped (`skipped-host-failed`) so downstream cross tasks
///   cannot be released without their host-side build scripts.
/// - **Phase 2**: publish `folded.<target>.<rustc>` only for slices that
///   succeeded in phase 1, filtering out any newly-folded multi-slice tag in
///   `shared_tags` unless **every** slice it named succeeded in phase 1.
async fn publish_pass<'a, I, F>(
    slices: &'a [PreparedSlice],
    shared_tags: &BTreeMap<String, Vec<String>>,
    publish_index: I,
    publish_folded: F,
) -> Vec<IndexPublishSummary>
where
    I: Fn(&'a PreparedSlice) -> PullFut<'a, (String, &'static str)> + Send + Sync,
    F: Fn(&'a PreparedSlice, Vec<String>) -> PullFut<'a, ()> + Send + Sync,
{
    let mut ordered: Vec<&'a PreparedSlice> = slices.iter().collect();
    ordered.sort_by(|a, b| {
        slice_order_key(&a.summary.target, &a.summary.rustc_version).cmp(&slice_order_key(
            &b.summary.target,
            &b.summary.rustc_version,
        ))
    });
    let (phase1, succeeded_tags) = publish_phase1_indexes(&ordered, &publish_index).await;
    // Exclude any multi-slice tag from every slice's `folded.*` set unless
    // EVERY slice that tag named went live in phase 1; otherwise the next
    // export's `folded_union` would skip pulling that tag and permanently lose
    // its rows for the slice(s) that failed.
    let excluded_tags: BTreeSet<&str> = shared_tags
        .iter()
        .filter(|(_, slice_tags)| {
            !slice_tags
                .iter()
                .all(|tag| succeeded_tags.contains(tag.as_str()))
        })
        .map(|(records_tag, _)| records_tag.as_str())
        .collect();
    publish_phase2_folded(ordered, phase1, &excluded_tags, &publish_folded).await
}

/// `stow-admin index publish --dir <out-dir>` — the second half of the index
/// pipeline. Publishes every changed slice in two phases (`index.*` host-first,
/// then filtered `folded.*`), prints one JSON summary line per slice, writes
/// `<dir>/published.json`, and exits non-zero if any slice failed in either
/// phase.
async fn index_publish(args: IndexPublishArgs) -> stow_types::error::Result<()> {
    let published_path = args.dir.join("published.json");
    match tokio::fs::remove_file(&published_path).await {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(stow_error!(
                "remove stale {}: {error}",
                published_path.display()
            ));
        }
    }
    let slices_path = args.dir.join("slices.json");
    let slices_bytes = tokio::fs::read(&slices_path)
        .await
        .map_err(|error| stow_error!("read {}: {error}", slices_path.display()))?;
    let summaries: Vec<IndexExportSummary> = serde_json::from_slice(&slices_bytes)
        .map_err(|error| stow_error!("decode {}: {error}", slices_path.display()))?;
    let shared_path = args.dir.join("shared-tags.json");
    let shared_bytes = tokio::fs::read(&shared_path)
        .await
        .map_err(|error| stow_error!("read {}: {error}", shared_path.display()))?;
    let shared_tags: BTreeMap<String, Vec<String>> = serde_json::from_slice(&shared_bytes)
        .map_err(|error| stow_error!("decode {}: {error}", shared_path.display()))?;

    if summaries.is_empty() {
        tokio::fs::write(&published_path, b"[]")
            .await
            .map_err(|error| stow_error!("write {}: {error}", published_path.display()))?;
        return Ok(());
    }

    let prepared = load_prepared_slices(&args.dir, summaries).await?;
    let results = if let Ok(private_key_path) = std::env::var(STOW_MOCK_PRIVATE_KEY_PATH_ENV) {
        publish_pass_mock(&args.dir, &prepared, &shared_tags, &private_key_path).await?
    } else {
        publish_pass_production(&prepared, &shared_tags).await?
    };

    for summary in &results {
        let line = serde_json::to_string(summary)
            .map_err(|error| stow_error!("serialize index publish summary: {error}"))?;
        render::emit_line(&line);
    }
    tokio::fs::write(&published_path, serde_json::to_vec(&results)?)
        .await
        .map_err(|error| stow_error!("write {}: {error}", published_path.display()))?;

    let failed: Vec<&str> = results
        .iter()
        .filter_map(|summary| {
            if !summary.index_published {
                Some(summary.tag.as_str())
            } else if !summary.folded_published {
                Some(summary.folded_tag.as_str())
            } else {
                None
            }
        })
        .collect();
    if !failed.is_empty() {
        return Err(stow_error!(
            "index publish incomplete: {}",
            failed.join(", ")
        ));
    }
    Ok(())
}

async fn publish_pass_production(
    prepared: &[PreparedSlice],
    shared_tags: &BTreeMap<String, Vec<String>>,
) -> stow_types::error::Result<Vec<IndexPublishSummary>> {
    let http = stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT).await?;
    // The keyless signer checks every signature it makes against the trust
    // readers verify with.
    let trust = stow_oci::verify::records_trust().await?;
    let publisher = stow_oci::Publisher::from_env(http, &trust, TrustedWorkflow::INDEX)?;
    let pub_ref = &publisher;
    Ok(publish_pass(
        prepared,
        shared_tags,
        |slice| {
            Box::pin(async move {
                let outcome = stow_oci::publish_index_in(
                    pub_ref,
                    &slice.index_bytes,
                    &slice.summary.target,
                    &slice.rustc_version,
                    &slice.summary.content_sha256,
                    slice.channel,
                )
                .await?;
                Ok(match outcome {
                    stow_oci::IndexPublishOutcome::Published { manifest_digest } => {
                        (manifest_digest, "published")
                    }
                    stow_oci::IndexPublishOutcome::Unchanged { manifest_digest } => {
                        (manifest_digest, "unchanged")
                    }
                    stow_oci::IndexPublishOutcome::Resigned { manifest_digest } => {
                        (manifest_digest, "resigned")
                    }
                })
            })
        },
        |slice, filtered| {
            Box::pin(async move {
                let bytes = serde_json::to_vec(&filtered)?;
                stow_oci::publish_folded_in(
                    pub_ref,
                    &bytes,
                    &slice.summary.target,
                    &slice.rustc_version,
                    slice.channel,
                )
                .await?;
                Ok(())
            })
        },
    )
    .await)
}

async fn publish_pass_mock(
    out_dir: &std::path::Path,
    prepared: &[PreparedSlice],
    shared_tags: &BTreeMap<String, Vec<String>>,
    private_key_path: &str,
) -> stow_types::error::Result<Vec<IndexPublishSummary>> {
    let registry_root = std::env::var(STOW_MOCK_REGISTRY_ROOT_ENV)
        .map_err(|_| stow_error!("missing {STOW_MOCK_REGISTRY_ROOT_ENV}"))?;
    let mock_registry_exe = mock_registry_binary()?;
    let registry_root_ref = registry_root.as_str();
    let mock_exe_ref = mock_registry_exe.as_path();
    Ok(publish_pass(
        prepared,
        shared_tags,
        |slice| {
            Box::pin(async move {
                publish_index_mock(
                    mock_exe_ref,
                    &slice.index_path,
                    registry_root_ref,
                    private_key_path,
                )
                .await
            })
        },
        |slice, filtered| {
            Box::pin(async move {
                publish_folded_mock(
                    mock_exe_ref,
                    out_dir,
                    slice,
                    &filtered,
                    registry_root_ref,
                    private_key_path,
                )
                .await
            })
        },
    )
    .await)
}

/// The edge route a publish run's slices are reported to.
const REPORT_PATH: &str = "/api/v1/admin/index/published";

/// POST a run's slices in the consecutive bodies
/// [`stow_types::api::PublishedRunReport::into_bodies`] splits them
/// into - each under the edge's request limit, a large full report in
/// parts the scheduler stages and applies with the last - and answer
/// the first refusal typed, so a caller can match its status. The outer
/// `Err` covers a slice that cannot split and build/auth failures.
async fn post_report_unchecked(
    edge: &Edge,
    slices: Vec<stow_types::api::PublishedSlice>,
) -> stow_types::error::Result<std::result::Result<(), zenwave::Error>> {
    let bodies = stow_types::api::PublishedRunReport::into_bodies(
        slices,
        stow_types::api::SLICE_REPORT_PART_BYTES,
        stow_types::api::REQUEST_BODY_LIMIT_BYTES,
    )?;
    let url = format!("{}{REPORT_PATH}", edge.base());
    for (at, body) in bodies.iter().enumerate() {
        match edge.post_unchecked(REPORT_PATH, body).await? {
            Ok(response) => {
                response
                    .into_json::<serde_json::Value>()
                    .await
                    .map_err(|error| stow_error!("decode {url}: {error}"))?;
            }
            Err(error) => return Ok(Err(error)),
        }
        tracing::debug!(
            body = at + 1,
            of = bodies.len(),
            "posted a slice report body"
        );
    }
    Ok(Ok(()))
}

/// [`post_report_unchecked`] where any refusal is an error naming the
/// route.
async fn post_report(
    edge: &Edge,
    slices: Vec<stow_types::api::PublishedSlice>,
) -> stow_types::error::Result<()> {
    post_report_unchecked(edge, slices)
        .await?
        .map_err(|error| stow_error!("POST {}{REPORT_PATH}: {error}", edge.base()))
}

fn report_summary_of(slices: &[stow_types::api::PublishedSlice]) -> IndexReportSummary {
    IndexReportSummary {
        slices: slices.len(),
        added: slices.iter().map(|slice| slice.added.len()).sum(),
        retired: slices.iter().map(|slice| slice.retired.len()).sum(),
        full: !slices.is_empty() && slices.iter().all(|slice| slice.base_generation.is_none()),
    }
}

/// `stow-admin index report` - post every slice the run published to
/// the edge admin route (stow#940), so the scheduler applies a run's
/// slices in one append and one dispatch pass when they fit one body,
/// and in bounded parts when they do not.
/// Each slice's set is the servable subset of its export: a row whose
/// measured glibc floor exceeds the builder baseline publishes in the
/// index but a baseline host cannot load it, so it releases no
/// dependent — the same rule the catalog's coverage oracle applies.
async fn index_report<H: SliceHistory>(
    edge: &Edge,
    args: IndexReportArgs,
    connect: ConnectHistory<'_, H>,
) -> stow_types::error::Result<()> {
    let mut slices = Vec::with_capacity(args.file.len());
    let mut channels = Vec::with_capacity(args.file.len());
    for file in &args.file {
        if let Some((slice, channel)) = slice_report_for(file, args.full).await? {
            channels.push(((slice.target.clone(), slice.rustc_version.clone()), channel));
            slices.push(slice);
        }
    }
    let channel_by_slice: BTreeMap<(TargetTriple, WireRustcVersion), IndexChannel> =
        channels.into_iter().collect();
    // Report host slices before cross-target slices so a multi-body report
    // never releases cross-target dependents before their runner host slice.
    slices.sort_by(|a, b| {
        slice_order_key(a.target.as_str(), a.rustc_version.as_str()).cmp(&slice_order_key(
            b.target.as_str(),
            b.rustc_version.as_str(),
        ))
    });
    let has_delta = slices.iter().any(|slice| slice.base_generation.is_some());
    let reported: Vec<(TargetTriple, WireRustcVersion, i64, IndexChannel)> = slices
        .iter()
        .map(|slice| {
            let channel = channel_by_slice
                .get(&(slice.target.clone(), slice.rustc_version.clone()))
                .copied()
                .unwrap_or(IndexChannel::Live);
            (
                slice.target.clone(),
                slice.rustc_version.clone(),
                slice.generation,
                channel,
            )
        })
        .collect();
    let mut summary = report_summary_of(&slices);
    let outcome = if slices.is_empty() {
        Ok(())
    } else {
        post_report_unchecked(edge, slices).await?
    };
    match outcome {
        Ok(()) => {}
        // A refused delta means the scheduler does not hold the
        // generation the run's export extended: each slice is replayed
        // from the generation it does hold along the slice's published
        // history, as `index reconcile` replays it. A refused full
        // report is an error.
        Err(zenwave::Error::Http {
            status, message, ..
        }) if status == zenwave::StatusCode::CONFLICT && has_delta => {
            tracing::warn!(
                answer = %message,
                "slice report refused - replaying each slice from the generation the scheduler holds"
            );
            let replayed = recover_reported(edge, &reported, connect).await?;
            summary = report_summary_of(&replayed);
            if !replayed.is_empty() {
                post_report(edge, replayed)
                    .await
                    .map_err(|error| error.wrap_err("replayed slice report"))?;
            }
        }
        Err(error) => {
            return Err(stow_error!("POST {}{REPORT_PATH}: {error}", edge.base()));
        }
    }
    tracing::info!(
        slices = summary.slices,
        added = summary.added,
        retired = summary.retired,
        full = summary.full,
        "reported the publish run's slices to the edge"
    );
    let line = serde_json::to_string(&summary)
        .map_err(|error| stow_error!("serialize index report summary: {error}"))?;
    render::emit_line(&line);
    Ok(())
}

/// One file's [`stow_types::api::PublishedSlice`]: the header's
/// `(target, rustc_version)` pair and, per `full`, the whole servable
/// membership or the delta against the `.prev` sidecar `index export`
/// captured while the tag still named the previous index. `None` when
/// the file is its `.prev` at the same generation — an export whose
/// slice gained only folded marks keeps the published content and
/// generation, so the publish leaves the tag in place and the scheduler
/// already holds it.
async fn slice_report_for(
    file: &std::path::Path,
    full: bool,
) -> stow_types::error::Result<Option<(stow_types::api::PublishedSlice, IndexChannel)>> {
    let bytes = tokio::fs::read(file)
        .await
        .map_err(|error| stow_error!("read index file {}: {error}", file.display()))?;
    let index = ArtifactIndex::decode(&bytes)
        .map_err(|error| stow_error!("decode index file {}: {error}", file.display()))?;
    let channel = index.header.channel();
    if full {
        return full_slice(&index).map(|slice| Some((slice, channel)));
    }

    // The delta base is the `.prev` sidecar — resolved exactly, never
    // silently: a first publish takes the explicit full path.
    let Some(prev) = read_prev_sidecar(file, &index.header).await? else {
        return full_slice(&index).map(|slice| Some((slice, channel)));
    };
    if prev.header.generation == index.header.generation {
        let (content, base) = (content_sha256(&index)?, content_sha256(&prev)?);
        if content != base {
            return Err(stow_error!(
                "index file {} and its previous-index sidecar share generation {} but not \
                 their content",
                file.display(),
                index.header.generation
            ));
        }
        return Ok(None);
    }
    delta_slice(&prev, &index).map(|slice| Some((slice, channel)))
}

/// The report that carries a slice from `prev` to `index`, the next
/// generation published on its tag: the rows that moved between them.
fn delta_slice(
    prev: &ArtifactIndex,
    index: &ArtifactIndex,
) -> stow_types::error::Result<stow_types::api::PublishedSlice> {
    let rows = report_rows(index)?;
    let prev_rows = project_report_rows(prev, false)?;
    let current: std::collections::BTreeSet<_> = rows.iter().map(row_key).collect();
    let previous: std::collections::BTreeSet<_> = prev_rows.iter().map(row_key).collect();
    let added: Vec<PublishedSliceRow> = rows
        .iter()
        .filter(|row| !previous.contains(&row_key(row)))
        .cloned()
        .collect();
    let retired: Vec<PublishedSliceRow> = prev_rows
        .into_iter()
        .filter(|row| !current.contains(&row_key(row)))
        .collect();
    Ok(stow_types::api::PublishedSlice {
        target: index.header.target.clone(),
        rustc_version: index.header.rustc_version.clone(),
        base_generation: Some(prev.header.generation),
        generation: index.header.generation,
        part: 0,
        parts: 1,
        added,
        retired,
    })
}

/// The explicit full report of a slice: its whole servable membership,
/// which the scheduler takes as the slice's set.
fn full_slice(index: &ArtifactIndex) -> stow_types::error::Result<stow_types::api::PublishedSlice> {
    Ok(stow_types::api::PublishedSlice {
        target: index.header.target.clone(),
        rustc_version: index.header.rustc_version.clone(),
        base_generation: None,
        generation: index.header.generation,
        part: 0,
        parts: 1,
        added: report_rows(index)?,
        retired: Vec::new(),
    })
}

/// What the scheduler holds of one slice, from `GET /api/v1/admin/status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HeldSlice {
    /// The generation it last applied.
    generation: i64,
    /// The generation of a multi-part report it holds staged.
    staged: Option<i64>,
}

/// The scheduler's held state of every slice it was reported.
async fn held_slices(
    edge: &Edge,
) -> stow_types::error::Result<BTreeMap<(TargetTriple, WireRustcVersion), HeldSlice>> {
    let status: stow_types::api::AdminStatus = edge.get_json("/api/v1/admin/status").await?;
    Ok(status
        .index_slices
        .into_iter()
        .map(|slice| {
            (
                (slice.target, slice.rustc_version),
                HeldSlice {
                    generation: slice.generation,
                    staged: slice.staged_generation,
                },
            )
        })
        .collect())
}

/// The reports that carry the scheduler from what it holds of a slice to
/// `live`, the slice's published state, oldest first.
///
/// The scheduler applies a delta only on exactly the generation it
/// holds, so a report it never received is replayed: the walk follows
/// `live`'s `previous` links back to the manifest at the held
/// generation, and each later manifest is reported as the delta from
/// its predecessor — the report its own publish run sent or lost. Part 0
/// of the first replayed delta supersedes any incomplete staged report
/// on that slice, so the cost is always the rows that moved since the
/// held generation, never the slice's size. A full report is sent only
/// where no base exists: the scheduler holds nothing of the slice (a
/// reset, or a slice it was never reported), an incomplete full resync
/// is staged at the live generation itself, or the walk reaches a
/// generation-1 manifest — a first or `full` publish, whose own report
/// was full — before the held generation, and the replay starts from
/// its full report.
///
/// # Errors
/// When a manifest above the held generation links no predecessor, or
/// a link's generation is not the one below it: the history does not
/// hold the scheduler's base, and the slice is republished by an
/// `index-publish.yml` run with `full`.
async fn recovery_reports(
    history: &impl SliceHistory,
    live: SliceManifest,
    held: Option<HeldSlice>,
) -> stow_types::error::Result<Vec<stow_types::api::PublishedSlice>> {
    let live_generation = live.index.header.generation;
    let held = match held {
        Some(held) if held.staged.is_none() && held.generation == live_generation => {
            return Ok(Vec::new());
        }
        None => return full_slice(&live.index).map(|full| vec![full]),
        Some(held) if held.generation == live_generation => {
            return full_slice(&live.index).map(|full| vec![full]);
        }
        Some(held) => held.generation,
    };
    let target = live.index.header.target.clone();
    let rustc_version = live.index.header.rustc_version.clone();
    // Newest first: `live`, then each manifest it links, down to the base.
    let mut walked = vec![live];
    let base = loop {
        let oldest = walked.last().expect("the walk starts at the live manifest");
        let generation = oldest.index.header.generation;
        if generation == held {
            break walked.pop().map(|base| base.index);
        }
        if is_history_root(&oldest.index.header) {
            break None;
        }
        let Some(previous) = oldest.previous.clone() else {
            return Err(stow_error!(
                "{target}/{rustc_version}: the scheduler holds generation {held}, and the \
                 published history from the live generation {live_generation} ends at \
                 generation {generation}, which links no earlier manifest — republish the \
                 slice with an index-publish.yml run with `full`"
            ));
        };
        let linked = history.linked(&target, &rustc_version, &previous).await?;
        if linked.index.header.generation != generation - 1 {
            return Err(stow_error!(
                "{target}/{rustc_version}: generation {generation} links {previous} at \
                 generation {}, not {}",
                linked.index.header.generation,
                generation - 1
            ));
        }
        walked.push(linked);
    };
    // A missed generation may have introduced evidence that can no
    // longer be added. Project the intervening signed slices under the
    // current verifier. Leave the held base intact for retirements and
    // require the live slice to pass every check.
    for manifest in walked.iter_mut().skip(1) {
        manifest
            .index
            .outputs
            .local_builds
            .retain(|_, proof| proof.is_current());
    }
    let mut steps = walked.into_iter().rev().map(|manifest| manifest.index);
    let mut reports = Vec::new();
    let mut prev = if let Some(base) = base {
        base
    } else {
        let first = steps.next().expect("the walk holds the live manifest");
        reports.push(full_slice(&first)?);
        first
    };
    for index in steps {
        reports.push(delta_slice(&prev, &index)?);
        prev = index;
    }
    Ok(reports)
}

/// After a refused delta: every reported slice replayed from the
/// generation the scheduler holds to its live manifest, which must be
/// the generation the run reported — the run published it.
async fn recover_reported<H: SliceHistory>(
    edge: &Edge,
    slices: &[(TargetTriple, WireRustcVersion, i64, IndexChannel)],
    connect: ConnectHistory<'_, H>,
) -> stow_types::error::Result<Vec<stow_types::api::PublishedSlice>> {
    let held = held_slices(edge).await?;
    let mut histories: BTreeMap<(WireRustcVersion, bool), H> = BTreeMap::new();
    let mut reports = Vec::new();
    for (target, rustc_version, generation, channel) in slices {
        let history_key = (rustc_version.clone(), channel.is_provisional());
        if !histories.contains_key(&history_key) {
            histories.insert(
                history_key.clone(),
                connect(rustc_version.clone(), *channel).await?,
            );
        }
        let history = &histories[&history_key];
        let live = history.live(target, rustc_version).await?.ok_or_else(|| {
            stow_error!("{target}/{rustc_version}: the reported slice has no published index")
        })?;
        if live.index.header.generation != *generation {
            return Err(stow_error!(
                "{target}/{rustc_version}: the live index is generation {}, not the reported {generation}",
                live.index.header.generation,
            ));
        }
        let key = (target.clone(), rustc_version.clone());
        reports.extend(recovery_reports(history, live, held.get(&key).copied()).await?);
    }
    Ok(reports)
}

/// The verified `index.<target>.<rustc>` slices that exist for `rustc_version`,
/// in `CI_TARGET_TRIPLES` order. The slice tags follow from the supported
/// targets and the rustc, so no tag listing is needed; a target whose slice
/// was never published is skipped.
async fn published_slices(
    history: &impl SliceHistory,
    rustc_version: &WireRustcVersion,
) -> stow_types::error::Result<Vec<SliceManifest>> {
    let targets = CI_TARGET_TRIPLES
        .iter()
        .map(|target| {
            TargetTriple::parse(*target)
                .map_err(|error| stow_error!("CI_TARGET_TRIPLES entry {target}: {error}"))
        })
        .collect::<stow_types::error::Result<Vec<_>>>()?;
    let live = futures_util::stream::iter(
        targets
            .iter()
            .map(|target| history.live(target, rustc_version)),
    )
    .buffered(PREV_PULL_CONCURRENCY)
    .try_collect::<Vec<_>>()
    .await?;
    Ok(live.into_iter().flatten().collect())
}

/// `stow-admin index sync-lookup`: pull every live verified
/// `index.<target>.<rustc>` slice from GHCR and upload its deduplicated
/// lookup JSON to R2.
async fn index_sync_lookup(
    args: crate::lookup_r2::IndexSyncLookupArgs,
) -> stow_types::error::Result<()> {
    let rustc_version = WireRustcVersion::parse(args.rustc_version.clone())
        .map_err(|error| stow_error!("--rustc-version: {error}"))?;
    let history = PullContext::connect(&rustc_version).await?;
    let published = published_slices(&history, &rustc_version).await?;
    for slice in &published {
        let lookup = LookupIndex::from_artifact_index(&slice.index);
        let summary = crate::lookup_r2::upload_lookup_index(&lookup, &args.bucket).await?;
        let line = serde_json::to_string(&summary)
            .map_err(|error| stow_error!("serialize lookup upload summary: {error}"))?;
        render::emit_line(&line);
    }
    Ok(())
}

/// `stow-admin index reconcile`: the published slices of one rustc the
/// scheduler does not hold at their live generation, each replayed from
/// the generation it holds ([`recovery_reports`]). Every manifest read
/// is signature-verified against the index workflow's identity, exactly
/// as the export reads them.
async fn index_reconcile(edge: &Edge, args: IndexReconcileArgs) -> stow_types::error::Result<()> {
    let rustc_version = WireRustcVersion::parse(args.rustc_version.clone())
        .map_err(|error| stow_error!("--rustc-version: {error}"))?;
    let channel = if args.provisional {
        IndexChannel::Provisional
    } else {
        IndexChannel::Live
    };
    let history = PullContext::connect_in(&rustc_version, channel).await?;
    let held = held_slices(edge).await?;
    let published = published_slices(&history, &rustc_version).await?;
    let summary = if args.refresh_local_programs {
        refresh_local_programs(edge, &history, published, &held).await?
    } else {
        reconcile(edge, &history, published, &held).await?
    };
    let line = serde_json::to_string(&summary)
        .map_err(|error| stow_error!("serialize index reconcile summary: {error}"))?;
    render::emit_line(&line);
    Ok(())
}

// A local program used to be reported as a downloadable shape. A delta
// projects both its inputs under the current rules, so an unchanged
// declaration never corrects that old shape. Replace the complete masks
// for just the affected live slices under the publisher's per-rustc lock.
async fn refresh_local_programs(
    edge: &Edge,
    history: &impl SliceHistory,
    mut live: Vec<SliceManifest>,
    held: &BTreeMap<(TargetTriple, WireRustcVersion), HeldSlice>,
) -> stow_types::error::Result<IndexReconcileSummary> {
    live.retain(|manifest| !manifest.index.local_programs.is_empty());
    for manifest in &live {
        let header = &manifest.index.header;
        let key = (header.target.clone(), header.rustc_version.clone());
        if !matches!(held.get(&key), Some(slice) if slice.generation == header.generation && slice.staged.is_none())
        {
            return Err(stow_error!(
                "reconcile {} {} before refreshing local programs at generation {}",
                header.target,
                header.rustc_version,
                header.generation
            ));
        }
    }
    reconcile(edge, history, live, &BTreeMap::new()).await
}

/// Replay every `live` slice the scheduler does not hold as published
/// and post the reports, host slices before cross-target slices.
async fn reconcile(
    edge: &Edge,
    history: &impl SliceHistory,
    mut live: Vec<SliceManifest>,
    held: &BTreeMap<(TargetTriple, WireRustcVersion), HeldSlice>,
) -> stow_types::error::Result<IndexReconcileSummary> {
    live.sort_by(|a, b| {
        slice_order_key(
            a.index.header.target.as_str(),
            a.index.header.rustc_version.as_str(),
        )
        .cmp(&slice_order_key(
            b.index.header.target.as_str(),
            b.index.header.rustc_version.as_str(),
        ))
    });
    let replays = futures_util::stream::iter(live.into_iter().map(|manifest| {
        let key = (
            manifest.index.header.target.clone(),
            manifest.index.header.rustc_version.clone(),
        );
        recovery_reports(history, manifest, held.get(&key).copied())
    }))
    .buffered(PREV_PULL_CONCURRENCY)
    .try_collect::<Vec<_>>()
    .await?;
    let summary = IndexReconcileSummary {
        reported: replays.iter().filter(|reports| !reports.is_empty()).count(),
        reports: replays.iter().map(Vec::len).sum(),
        full: replays
            .iter()
            .flatten()
            .filter(|report| report.base_generation.is_none())
            .count(),
    };
    let reports: Vec<_> = replays.into_iter().flatten().collect();
    tracing::info!(
        slices = summary.reported,
        reports = summary.reports,
        full = summary.full,
        "replayed the published slices the scheduler does not hold at their live generation"
    );
    if !reports.is_empty() {
        post_report(edge, reports)
            .await
            .map_err(|error| error.wrap_err("reconcile slice report"))?;
    }
    Ok(summary)
}

/// Cache packages probed in flight — anonymous tag listings against the
/// registry's rate limit, one pull token each.
const PUBLISHED_PROBE_CONCURRENCY: usize = 8;

/// `stow-admin index published-rustcs`.
async fn published_rustcs() -> stow_types::error::Result<()> {
    let releases = crate::rust_channel::stable_releases().await?;
    let base = registry_base()?;
    let http = stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT).await?;
    let published = probe_published(&base, &http, releases, PUBLISHED_PROBE_CONCURRENCY).await?;
    if published.is_empty() {
        return Err(stow_error!(
            "no stable rustc release has a published stow-cache package"
        ));
    }
    for rustc in &published {
        render::emit_line(rustc.as_ref());
    }
    Ok(())
}

/// The rustcs of `candidates` whose cache package holds tags, probed
/// `concurrency` at a time, in candidate order. A package the registry
/// reports absent (GHCR answers an unpublished or private repository
/// `403`/`DENIED`, a spec registry `404`/`NAME_UNKNOWN`) is not
/// published, and neither is an empty one; any other refusal or
/// transport failure fails the probe.
async fn probe_published(
    base: &stow_oci::RegistryBase,
    http: &stow_oci::RegistryHttp,
    candidates: Vec<WireRustcVersion>,
    concurrency: usize,
) -> stow_types::error::Result<Vec<WireRustcVersion>> {
    use futures_util::{StreamExt as _, TryStreamExt as _};
    let published: Vec<WireRustcVersion> = futures_util::stream::iter(candidates)
        .map(|rustc| async move {
            let repository = cache_repository(&rustc);
            let holds_tags = base
                .session(&repository, http)
                .has_tags()
                .await
                .map_err(|error| stow_error!("probe {repository}: {error}"))?;
            Ok::<_, stow_types::error::Error>(holds_tags.then_some(rustc))
        })
        .buffered(concurrency)
        .try_filter_map(|rustc| async move { Ok(rustc) })
        .try_collect()
        .await?;
    Ok(published)
}

/// The JSON line `index reconcile` prints on stdout.
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
struct IndexReconcileSummary {
    /// Slices the reconcile replayed.
    reported: usize,
    /// Reports the replay posted — one per generation the scheduler
    /// lacked, from the first with no base.
    reports: usize,
    /// Of those, the full reports: a slice the scheduler holds nothing
    /// or a staged full report of, or a first or `full` publish the
    /// replay passed.
    full: usize,
}

/// The registry base the anonymous bundle pulls go through —
/// `STOW_REGISTRY_BASE_URL` when set (the mock/local loop), else
/// production GHCR.
pub fn registry_base() -> stow_types::error::Result<stow_oci::RegistryBase> {
    std::env::var("STOW_REGISTRY_BASE_URL").map_or_else(
        |_| stow_oci::RegistryBase::production(),
        |url| stow_oci::RegistryBase::parse(&url),
    )
}

/// The stdout line `stow-mock-registry publish-index` reports.
#[derive(Debug, serde::Deserialize)]
struct MockIndexPublishReport {
    manifest_digest: String,
    outcome: String,
}

fn mock_registry_binary() -> stow_types::error::Result<std::path::PathBuf> {
    let exe = std::env::current_exe()?;
    let mock_registry_exe = exe
        .parent()
        .ok_or_else(|| stow_error!("cannot determine parent directory of stow-admin binary"))?
        .join(format!(
            "stow-mock-registry{}",
            std::env::consts::EXE_SUFFIX
        ));
    if !mock_registry_exe.exists() {
        return Err(stow_error!(
            "mock registry binary not found at {}",
            mock_registry_exe.display()
        ));
    }
    Ok(mock_registry_exe)
}

/// Mock-key phase 1: delegate the signed index write to the sibling
/// `stow-mock-registry publish-index` binary. The child reports the manifest
/// digest and outcome on its last stdout line.
async fn publish_index_mock(
    mock_registry_exe: &std::path::Path,
    file: &std::path::Path,
    registry_root: &str,
    private_key_path: &str,
) -> stow_types::error::Result<(String, &'static str)> {
    let output = tokio::process::Command::new(mock_registry_exe)
        .arg("publish-index")
        .arg("--file")
        .arg(file)
        .arg("--registry-root")
        .arg(registry_root)
        .arg("--private-key")
        .arg(private_key_path)
        .output()
        .await?;
    if !output.status.success() {
        return Err(stow_error!(
            "mock registry publish-index failed with status {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let stdout = String::from_utf8(output.stdout)
        .map_err(|error| stow_error!("mock publish-index stdout is not UTF-8: {error}"))?;
    let report: MockIndexPublishReport = serde_json::from_str(
        stdout
            .lines()
            .last()
            .ok_or_else(|| stow_error!("mock publish-index printed no report"))?,
    )
    .map_err(|error| stow_error!("parse mock publish-index report: {error}"))?;
    let outcome = match report.outcome.as_str() {
        "published" => "published",
        "unchanged" => "unchanged",
        other => {
            return Err(stow_error!(
                "mock publish-index reported unknown outcome {other:?}"
            ));
        }
    };
    Ok((report.manifest_digest, outcome))
}

/// Mock-key phase 2: delegate the signed folded-set write to the sibling
/// `stow-mock-registry publish-folded` binary. When multi-slice tags were
/// filtered out, write the filtered list to a temporary file beside the export
/// so the exported file stays intact.
async fn publish_folded_mock(
    mock_registry_exe: &std::path::Path,
    out_dir: &std::path::Path,
    slice: &PreparedSlice,
    filtered: &[String],
    registry_root: &str,
    private_key_path: &str,
) -> stow_types::error::Result<()> {
    if filtered == slice.folded.as_slice() {
        return run_mock_publish_folded(
            mock_registry_exe,
            slice,
            &slice.folded_path,
            registry_root,
            private_key_path,
        )
        .await;
    }
    let mut temp = tempfile::NamedTempFile::new_in(out_dir)
        .map_err(|error| stow_error!("create filtered folded temp file: {error}"))?;
    let bytes = serde_json::to_vec(filtered)?;
    std::io::Write::write_all(&mut temp, &bytes)
        .map_err(|error| stow_error!("write filtered folded temp file: {error}"))?;
    run_mock_publish_folded(
        mock_registry_exe,
        slice,
        temp.path(),
        registry_root,
        private_key_path,
    )
    .await
}

async fn run_mock_publish_folded(
    mock_registry_exe: &std::path::Path,
    slice: &PreparedSlice,
    folded_path: &std::path::Path,
    registry_root: &str,
    private_key_path: &str,
) -> stow_types::error::Result<()> {
    let mut command = tokio::process::Command::new(mock_registry_exe);
    command
        .arg("publish-folded")
        .arg("--target")
        .arg(&slice.summary.target)
        .arg("--rustc-version")
        .arg(&slice.summary.rustc_version)
        .arg("--file")
        .arg(folded_path)
        .arg("--registry-root")
        .arg(registry_root)
        .arg("--private-key")
        .arg(private_key_path);
    if slice.channel.is_provisional() {
        command.arg("--provisional");
    }
    let output = command.output().await?;
    if !output.status.success() {
        return Err(stow_error!(
            "mock registry publish-folded failed with status {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(())
}

/// `CF_ACCOUNT_ID` — the account the digest leaderboard's Analytics
/// Engine SQL reads.
const CF_ACCOUNT_ID_ENV: &str = "CF_ACCOUNT_ID";

/// The edge's 30-day digest leaderboard query, shared so the join
/// resolves exactly the rows `/stats` and `/api/v1/stats` publish.
const TOP_DIGESTS_SQL: &str = include_str!("../../edge/src/sql/stats_top_digests.sql");

/// One row of [`TOP_DIGESTS_SQL`] — `(digest, scaled hits)`; the sum
/// is `Float64` on the wire.
#[derive(Debug, serde::Deserialize)]
pub struct DigestLeaderboardRow {
    /// The served bundle digest, `sha256:…`.
    pub name: String,
    /// The edge-observed hit count — an undercount of real usage, the
    /// same caveat the leaderboard itself carries.
    #[serde(deserialize_with = "stow_types::analytics::de_f64")]
    pub hits: f64,
}

/// The crate identity a verified index slice gives one bundle digest —
/// crate, version, target and rustc.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinedIdentity {
    /// Crate name as published on crates.io.
    pub crate_name: String,
    /// Exact crate version.
    pub version: String,
    /// The slice's compilation target.
    pub target: String,
    /// The slice's rustc version.
    pub rustc_version: String,
}

/// One leaderboard row after the join — `None` when no verified slice
/// carries the digest (a bundle published before the current slices,
/// or one whose slice was re-exported under a different format).
#[derive(Debug, Clone, PartialEq)]
pub struct JoinedEntry {
    /// The edge-observed hit count.
    pub hits: f64,
    /// The digest's identity from a verified slice.
    pub identity: Option<JoinedIdentity>,
}

/// Resolve each leaderboard digest against the rows of verified
/// slices. One digest names one bundle across every slice, so the
/// first match wins — the same digest never maps to two identities.
pub fn join_leaderboard(
    digests: Vec<DigestLeaderboardRow>,
    slices: &[ArtifactIndex],
) -> Vec<JoinedEntry> {
    let lookup: HashMap<&str, (&ArtifactIndexHeader, &ArtifactIndexRow)> = slices
        .iter()
        .flat_map(|index| {
            index
                .rows
                .iter()
                .map(|row| (row.bundle_digest.as_str(), (&index.header, row)))
        })
        .collect();
    digests
        .into_iter()
        .map(|row| JoinedEntry {
            hits: row.hits,
            identity: lookup
                .get(row.name.as_str())
                .map(|(header, row)| JoinedIdentity {
                    crate_name: row.crate_name.to_string(),
                    version: row.version.to_string(),
                    target: header.target.to_string(),
                    rustc_version: header.rustc_version.to_string(),
                }),
        })
        .collect()
}

/// `index join` — pull the public digest leaderboard from Analytics
/// Engine, pull and verify the signed index slices for each named
/// rustc, and print the resolved leaderboard. The edge publishes the
/// digest under an undercount caveat; the identity here is the same
/// one the CLI resolved when it fetched the bundle.
async fn index_join(args: IndexJoinArgs) -> stow_types::error::Result<()> {
    let token = cloudflare::api_token()?;
    let account =
        std::env::var(CF_ACCOUNT_ID_ENV).map_err(|_| stow_error!("missing {CF_ACCOUNT_ID_ENV}"))?;
    let sql_base = cloudflare::analytics_sql_base()?;
    let digests = cloudflare::analytics_engine_sql::<DigestLeaderboardRow>(
        &sql_base,
        &token,
        &account,
        TOP_DIGESTS_SQL,
    )
    .await
    .map_err(|error| stow_error!("analytics engine: {error}"))?;

    let base = registry_base()?;
    let http = stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT).await?;
    let trust = stow_oci::verify::records_trust().await?;
    let mut slices = Vec::new();
    for version in &args.rustc_versions {
        let rustc_version = WireRustcVersion::parse(version.clone())
            .map_err(|error| stow_error!("--rustc-version: {error}"))?;
        let repository = cache_repository(&rustc_version);
        let session = base.session(&repository, &http);
        let ctx = PullContext {
            session,
            repository,
            trust: trust.clone(),
            channel: IndexChannel::Live,
        };
        slices.extend(
            published_slices(&ctx, &rustc_version)
                .await?
                .into_iter()
                .map(|manifest| manifest.index),
        );
    }

    for entry in join_leaderboard(digests, &slices) {
        let identity = entry.identity.map_or_else(
            || "unresolved".to_owned(),
            |identity| {
                format!(
                    "{}@{} {} {}",
                    identity.crate_name, identity.version, identity.target, identity.rustc_version
                )
            },
        );
        render::emit_line(&format!("{identity}\t{:.0}", entry.hits));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    mod script_repair;

    use super::*;
    use std::sync::Mutex;
    use stow_types::index::{folded_tag, folded_tag_parts, index_tag};

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(future)
    }

    use semver::Version;
    use stow_types::artifact::{ArtifactKind, RustCrateType};
    use stow_types::identity::{
        CMetadata, CrateName, CrateVersion, DependencyCMetadataJson, FeaturesJson,
    };
    use stow_types::platform::{PanicStrategy, Profile, StripLevel};
    use stow_types::records::{BuildRun, records_tag};

    const TARGET: &str = "x86_64-unknown-linux-gnu";
    const RUSTC: &str = "1.88.0";
    /// The canonical `ghcr.io/water-rs/stow-cache-v2-<RUSTC>` signed
    /// references bind.
    const REFERENCE_BASE: &str = "ghcr.io/water-rs/stow-cache-v2-1.88.0";
    /// A second rustc's tags the pass must never pull.
    const OTHER_RUSTC: &str = "1.99.0";

    /// The run identity an ordinary build's records tag carries.
    const BUILD: BuildRun = BuildRun {
        run_id: 1,
        run_attempt: 1,
    };

    fn build(run_id: u64) -> BuildRun {
        BuildRun {
            run_id,
            run_attempt: 1,
        }
    }

    #[test]
    fn unbound_dependencies_retire_on_idle_and_full_folds() {
        let withdrawals = stow_types::records::Withdrawals::default();
        let mut old = record("aaaa1111");
        old.output_instance = None;
        assert!(withdrawals.excludes_record(&old));
        assert!(withdrawals.excludes_row(&record_to_index_row(&old)));
        old.has_native = true;
        assert!(withdrawals.excludes_record(&old));
        assert!(withdrawals.excludes_row(&record_to_index_row(&old)));
        old.output_instance = Some(String::new());
        assert!(withdrawals.excludes_record(&old));
        assert!(withdrawals.excludes_row(&record_to_index_row(&old)));
        old.output_instance = None;
        old.dependency_task_ids.push("child".to_owned());
        assert!(withdrawals.excludes_record(&old));
        assert!(withdrawals.excludes_row(&record_to_index_row(&old)));
        let mut replacement = old.clone();
        replacement.output_instance = Some("b".repeat(64));
        assert!(!withdrawals.excludes_record(&replacement));
        assert!(!withdrawals.excludes_row(&record_to_index_row(&replacement)));
        let rustc = WireRustcVersion::parse(RUSTC).unwrap();
        let tag = records_tag(RUSTC, "aaaa1111", build(10));
        for full in [false, true] {
            let prev = prev_index(vec![record_to_index_row(&old)], 7);
            let pass = block_on(export_pass(
                &[folded_tag(TARGET, RUSTC), tag.clone()],
                pull_only_prev(prev, BTreeSet::from([tag.clone()])),
                pull_records_by_tag(BTreeMap::from([(tag.clone(), vec![old.clone()])])),
                full,
                &rustc,
            ))
            .unwrap();
            let slice = target_slice(&pass);
            assert_eq!(
                slice.index.rows,
                [] as [stow_types::index::ArtifactIndexRow; 0]
            );
            assert_eq!(slice.index.header.generation, 8);
        }
    }

    pub(super) fn record(task_id: &str) -> ArtifactRecord {
        let c_metadata = CMetadata::parse(task_id).expect("c_metadata");
        ArtifactRecord {
            output_instance: Some("a".repeat(64)),
            dependency_task_ids: Vec::new(),
            compile_key: format!("key-{task_id}"),
            c_metadata,
            extra_filename: String::new(),
            target: TargetTriple::parse(TARGET).expect("target"),
            rustc_version: WireRustcVersion::parse(RUSTC).expect("rustc"),
            profile: Profile {
                opt_level: "3".to_owned(),
                debuginfo: 0,
                debug_assertions: false,
                overflow_checks: false,
                panic: PanicStrategy::Unwind,
                strip: StripLevel::None,
            },
            emit: vec!["link".to_owned()],
            crate_name: CrateName::parse("serde").expect("crate name"),
            version: CrateVersion::new(Version::new(1, 0, 0)),
            features_json: FeaturesJson::canonicalize(vec![]).expect("features"),
            dependency_c_metadata_json: DependencyCMetadataJson::default(),
            oci_reference: format!("{REFERENCE_BASE}:{}", records_tag(RUSTC, task_id, BUILD)),
            oci_digest: "sha256:deadbeef".to_owned(),
            has_native: false,
            artifact_kind: ArtifactKind::Rlib,
            crate_types: vec![RustCrateType::Rlib],
            artifact_size: 10,
            bundle_digest: format!("sha256:{task_id:0>64}"),
            bundle_size: 100,
            compile_millis: 5,
            unit_shape: UnitShape {
                side: stow_types::public_cache::UnitSide::Target,
                invocation: stow_types::public_cache::UnitInvocation::Native,
                kind: stow_types::public_cache::UnitKind::Linked,
            },
            min_glibc: None,
            node_profile: stow_types::node_profile::NodeProfile::Dev,
        }
    }

    /// The published slice an incremental pass extends.
    fn previous(index: ArtifactIndex, folded: BTreeSet<String>) -> PrevSlice {
        PrevSlice {
            encoded: stow_shim::encode_index(&index).unwrap(),
            index,
            folded,
        }
    }

    fn delta_base(slice: &SliceExport) -> ArtifactIndex {
        let base = slice.prev.as_ref().expect("previous index");
        ArtifactIndex::decode(&base.encoded).unwrap()
    }

    #[test]
    fn retry_missing_requires_the_exact_owner_and_key() {
        let mut index = prev_index(Vec::new(), 1);
        let key = "c".repeat(64);
        let task = "owner";
        let output = stow_types::index::TaskOutput {
            bundle_digest: stow_types::registry::sha256_digest(b"withdrawn"),
            invocation: stow_types::public_cache::UnitInvocation::Native,
        };
        index
            .outputs
            .missing
            .entry(task.to_owned())
            .or_default()
            .insert(key.clone(), output);
        assert!(require_missing_output(&index, task, &key).is_ok());
        assert!(require_missing_output(&index, "other", &key).is_err());
        assert!(require_missing_output(&index, task, &"d".repeat(64)).is_err());
        index.outputs.missing.clear();
        assert!(require_missing_output(&index, task, &key).is_err());
    }

    pub(super) fn prev_index(rows: Vec<ArtifactIndexRow>, generation: i64) -> ArtifactIndex {
        ArtifactIndex {
            outputs: stow_types::index::TaskOutputs::default(),
            header: ArtifactIndexHeader {
                format_version: ARTIFACT_INDEX_FORMAT_VERSION,
                target: TargetTriple::parse(TARGET).expect("target"),
                rustc_version: WireRustcVersion::parse(RUSTC).expect("rustc"),
                rustc_full_version: Some(PRERELEASE_A.to_owned()),
                provisional: false,
                generated_at: "2026-01-01T00:00:00Z".to_owned(),
                generation,
                row_count: u64::try_from(rows.len()).expect("row count"),
            },
            rows,
            build_scripts: Vec::new(),
            local_programs: Vec::new(),
        }
    }

    fn fold_parent_observation(
        delta: &mut FoldedDelta,
        base: &ArtifactIndex,
        owner: &ArtifactIndexRow,
        parent: &ArtifactIndexRow,
        proof: &stow_types::eligibility::GeneratedConflict,
        options: ExportOptions<'_>,
    ) -> String {
        use stow_types::eligibility::InputInstance;
        let mut parent_proof = proof.clone();
        parent_proof.node = base.row_node(parent);
        parent_proof
            .dependency_task_ids
            .clone_from(&parent.dependency_task_ids);
        let stow_types::eligibility::Observation::Divergent { compile_keys, .. } =
            &mut parent_proof.observation
        else {
            unreachable!()
        };
        *compile_keys = ["2".repeat(64), "3".repeat(64)];
        parent_proof.inputs = vec![InputInstance {
            target: base.header.target.clone(),
            compile_key: owner.compile_key.clone(),
            output_instance: owner.output_instance.clone().unwrap(),
        }];
        let parent_id = base.row_task_id(parent).unwrap();
        parent_proof.validate(&parent_id).unwrap();
        // Both observations arrive in one batch. Only the owner's
        // observation still has all its inputs after projection.
        delta
            .fold(
                &records_tag(RUSTC, &parent_id, BUILD),
                BuildRecords {
                    local_build: Some(parent_proof),
                    rustc_full_version: Some(proof.rustc_full_version.clone()),
                    ..Default::default()
                },
                false,
                options,
            )
            .unwrap();
        parent_id
    }

    pub(super) fn evidence_task(
        base: &ArtifactIndex,
        owner: &ArtifactIndexRow,
    ) -> stow_types::api::BuildTaskPayload {
        stow_types::api::BuildTaskPayload {
            task_id: base.row_task_id(owner).unwrap(),
            attempt: 1,
            crate_name: owner.crate_name.clone(),
            version: owner.version.clone(),
            features_json: owner.features_json.clone(),
            target: base.header.target.clone(),
            rustc_version: base.header.rustc_version.clone(),
            preserve_lockfile: false,
            host_side: owner.unit_shape.side == stow_types::public_cache::UnitSide::Host,
            profile: owner.node_profile.clone(),
            explicit_spelling: stow_types::public_cache::ExplicitSpelling::default(),
            dependency_subgraph: stow_types::api::TaskSubgraph::default(),
        }
    }

    fn path_proof(
        index: &ArtifactIndex,
        side: stow_types::public_cache::UnitSide,
        invocation: UnitInvocation,
    ) -> stow_types::eligibility::GeneratedConflict {
        use stow_types::eligibility::{GeneratedConflict, Observation};
        let mut owner = record_to_index_row(&record("11111111"));
        owner.unit_shape.side = side;
        let task = evidence_task(index, &owner);
        GeneratedConflict::from_observation(
            &task,
            "rustc 1.88.0 (04b871bb4 2026-01-01)",
            invocation,
            BTreeSet::new(),
            Some("1".repeat(64)),
            Observation::Embedded {
                output_sha256: "2".repeat(64),
                compile_key: "3".repeat(64),
            },
        )
        .unwrap()
    }

    #[test]
    fn embedded_path_revision_follows_the_actual_program_debug_outputs() {
        use stow_types::public_cache::UnitSide;
        let mut index = prev_index(Vec::new(), 1);
        for (target, revised) in [
            ("aarch64-apple-darwin", true),
            ("x86_64-pc-windows-msvc", true),
            ("x86_64-unknown-linux-gnu", false),
        ] {
            index.header.target = TargetTriple::parse(target).unwrap();
            for (side, invocation, expires) in [
                (UnitSide::Host, UnitInvocation::Target, revised),
                (UnitSide::Host, UnitInvocation::Native, false),
                (UnitSide::Target, UnitInvocation::Native, false),
            ] {
                let proof = path_proof(&index, side, invocation);
                let id = proof.task_id().unwrap();
                assert!(proof.applies(&id, |_, _| true).unwrap());
                let old = previous_path_proof(&proof);
                assert_eq!(
                    old.applies(&id, |_, _| true).unwrap(),
                    !expires,
                    "{target} {side:?} {invocation:?}"
                );
            }
        }
    }

    fn previous_path_proof(
        proof: &stow_types::eligibility::GeneratedConflict,
    ) -> stow_types::eligibility::GeneratedConflict {
        let mut wire = serde_json::to_value(proof).unwrap();
        wire["verifier"] = 1.into();
        serde_json::from_value(wire).unwrap()
    }

    #[test]
    fn recovery_only_retires_expired_observations_the_scheduler_actually_held() {
        use stow_types::public_cache::UnitSide;
        let mut base = prev_index(Vec::new(), 1);
        base.header.target = TargetTriple::parse("aarch64-apple-darwin").unwrap();
        let current = path_proof(&base, UnitSide::Host, UnitInvocation::Target);
        base.header.rustc_full_version = Some(current.rustc_full_version.clone());
        let mut intervening = base.clone();
        intervening.header.generation = 2;
        intervening
            .outputs
            .local_builds
            .insert(current.task_id().unwrap(), previous_path_proof(&current));
        let mut live = base.clone();
        live.header.generation = 3;
        let history = FakeHistory::chain(vec![base, intervening, live]);
        let replay = |generation| {
            block_on(recovery_reports(
                &history,
                history.live_manifest(),
                Some(held(generation)),
            ))
            .unwrap()
        };
        let missing = replay(1);
        assert_eq!(missing.len(), 2);
        assert!(
            missing
                .iter()
                .all(|d| d.added.is_empty() && d.retired.is_empty())
        );
        let applied = replay(2);
        assert_eq!(applied.len(), 1);
        assert_eq!(
            applied[0].added,
            [] as [stow_types::api::PublishedSliceRow; 0]
        );
        assert_eq!(applied[0].retired.len(), 1);
    }

    #[test]
    fn stale_path_evidence_can_only_retire_and_cannot_displace_a_fresh_proof() {
        use stow_types::public_cache::UnitSide;
        let mut prev = prev_index(Vec::new(), 1);
        prev.header.target = TargetTriple::parse("aarch64-apple-darwin").unwrap();
        let current = path_proof(&prev, UnitSide::Host, UnitInvocation::Target);
        let id = current.task_id().unwrap();
        let old = previous_path_proof(&current);
        prev.header.rustc_full_version = Some(current.rustc_full_version.clone());
        prev.outputs.local_builds.insert(id.clone(), old.clone());
        assert!(needs_withdrawal(
            &prev,
            &stow_types::records::Withdrawals::default()
        ));
        assert!(full_slice(&prev).is_err());
        let mut next = prev.clone();
        next.header.generation += 1;
        next.outputs.local_builds.clear();
        let report = delta_slice(&prev, &next).unwrap();
        assert_eq!(report.retired.len(), 1);
        assert_eq!(report.added, [] as [stow_types::api::PublishedSliceRow; 0]);
        let row = &report.retired[0];
        for adding in [true, false] {
            assert_eq!(
                row.verify_evidence(&prev.header.target, &prev.header.rustc_version, adding)
                    .is_ok(),
                !adding
            );
        }
        assert!(
            row.verify_evidence(
                &TargetTriple::parse(TARGET).unwrap(),
                &prev.header.rustc_version,
                false
            )
            .is_err()
        );

        let options = ExportOptions {
            rustc_full_version: &current.rustc_full_version,
            ..Default::default()
        };
        let key = (
            prev.header.target.clone(),
            prev.header.rustc_version.clone(),
        );
        let mut delta = FoldedDelta::default();
        for (run, proof) in [(1, current.clone()), (2, old)] {
            let records = BuildRecords {
                local_build: Some(proof),
                rustc_full_version: prev.header.rustc_full_version.clone(),
                ..Default::default()
            };
            delta
                .fold(
                    &records_tag(RUSTC, &id, build(run)),
                    records,
                    false,
                    options,
                )
                .unwrap();
        }
        assert_eq!(delta.new_folded[&key].len(), 2);
        assert_eq!(delta.new_rows[&key].local_builds[&id], current);
    }

    #[test]
    fn report_rows_preserve_both_sides_of_an_input_conflict() {
        use stow_types::public_cache::UnitSide;
        let mut index = prev_index(Vec::new(), 1);
        let mut owner = record_to_index_row(&record("11111111"));
        for side in [UnitSide::Host, UnitSide::Target] {
            owner.unit_shape.side = side;
            let task = evidence_task(&index, &owner);
            let proof = stow_types::eligibility::GeneratedConflict::observed(
                &task,
                "rustc 1.88.0 (04b871bb4 2026-01-01)",
                UnitInvocation::Native,
                BTreeSet::new(),
                "6".repeat(64),
                ["7".repeat(64), "8".repeat(64)],
                ["1".repeat(64), "1".repeat(64)],
            )
            .unwrap();
            index.outputs.local_builds.insert(task.task_id, proof);
        }
        let rows = super::report_rows(&index).unwrap();
        assert_eq!(rows.len(), 2);
        assert_ne!(super::row_key(&rows[0]), super::row_key(&rows[1]));
        for row in rows {
            let mut decoded: PublishedSliceRow =
                serde_json::from_slice(&serde_json::to_vec(&row).unwrap()).unwrap();
            decoded
                .verify_evidence(&index.header.target, &index.header.rustc_version, true)
                .unwrap();
            decoded.unit_shape.side = match row.unit_shape.side {
                UnitSide::Host => UnitSide::Target,
                UnitSide::Target => UnitSide::Host,
            };
            assert!(
                decoded
                    .verify_evidence(&index.header.target, &index.header.rustc_version, true)
                    .is_err()
            );
        }
    }

    #[test]
    fn dependency_evidence_expires_on_republication_even_with_the_same_output_instance() {
        use stow_types::api::{SubgraphNode, TaskSubgraph};
        use stow_types::eligibility::{GeneratedConflict, InputInstance, Observation};
        let full = "rustc 1.88.0 (04b871bb4 2026-01-01)";
        let mut dependency = record_to_index_row(&record("11111111"));
        dependency.compile_key = "1".repeat(64);
        let mut index = prev_index(Vec::new(), 1);
        index.header.rustc_full_version = Some(full.to_owned());
        let mut consumer = record_to_index_row(&record("22222222"));
        consumer.crate_name = CrateName::parse("consumer").unwrap();
        consumer.dependency_task_ids = vec![index.row_task_id(&dependency).unwrap()];
        let mut task = evidence_task(&index, &consumer);
        task.dependency_subgraph = TaskSubgraph {
            root_deps: vec![0],
            nodes: vec![SubgraphNode {
                crate_name: dependency.crate_name.clone(),
                version: dependency.version.clone(),
                features_json: dependency.features_json.clone(),
                host_side: false,
                profile: dependency.node_profile.clone(),
                keys_apart: false,
                deps: vec![],
            }],
        };
        let proof = GeneratedConflict::from_observation(
            &task,
            full,
            UnitInvocation::Native,
            BTreeSet::from([InputInstance {
                target: task.target.clone(),
                compile_key: dependency.compile_key.clone(),
                output_instance: dependency.output_instance.clone().unwrap(),
            }]),
            Some("6".repeat(64)),
            Observation::Dependency {
                bundle_digest: dependency.bundle_digest.clone(),
                file_sha256: ["7".repeat(64), "8".repeat(64)],
            },
        )
        .unwrap();
        let options = ExportOptions {
            rustc_full_version: full,
            ..Default::default()
        };
        let mut unrelated = record_to_index_row(&record("33333333"));
        unrelated.crate_name = CrateName::parse("unrelated").unwrap();
        let tag = records_tag(RUSTC, &task.task_id, BUILD);
        for replaced in [false, true] {
            let mut prior = index.clone();
            if replaced {
                dependency.bundle_digest =
                    stow_types::registry::sha256_digest(b"new configuration");
            }
            prior.rows = vec![dependency.clone(), consumer.clone(), unrelated.clone()];
            prior.header.row_count = 3;
            let mut delta = FoldedDelta::default();
            delta
                .fold(
                    &tag,
                    BuildRecords {
                        local_build: Some(proof.clone()),
                        rustc_full_version: Some(full.to_owned()),
                        ..Default::default()
                    },
                    false,
                    options,
                )
                .unwrap();
            let key = (task.target.clone(), task.rustc_version.clone());
            let exports = merge_exports(
                BTreeMap::from([(key, previous(prior, BTreeSet::new()))]),
                &BTreeSet::new(),
                delta.new_rows,
                &delta.new_programs,
                &delta.new_folded,
                &task.rustc_version,
                options,
            )
            .unwrap();
            let slice = exports
                .into_iter()
                .find(|s| s.target == task.target)
                .unwrap();
            assert!(slice.index.rows.contains(&dependency));
            assert!(slice.index.rows.contains(&unrelated));
            assert_eq!(slice.index.rows.contains(&consumer), replaced);
            assert_eq!(
                slice.index.outputs.local_builds.contains_key(&task.task_id),
                !replaced
            );
            assert!(slice.folded.contains(&tag));
        }
    }

    #[test]
    fn evidence_removes_only_the_exact_task_and_its_dependents() {
        use stow_types::eligibility::{GeneratedConflict, InputInstance};
        let full = "rustc 1.88.0 (04b871bb4 2026-01-01)";
        let mut owner = record_to_index_row(&record("11111111"));
        owner.compile_key = "1".repeat(64);
        let base = prev_index(Vec::new(), 1);
        let id = base.row_task_id(&owner).unwrap();
        let task = evidence_task(&base, &owner);
        let mut parent = record_to_index_row(&record("22222222"));
        parent.crate_name = CrateName::parse("parent").unwrap();
        parent.dependency_task_ids = vec![id.clone()];
        let mut child = record_to_index_row(&record("33333333"));
        child.dependency_task_ids = vec![base.row_task_id(&parent).unwrap()];
        let mut other = record_to_index_row(&record("44444444"));
        other.features_json = FeaturesJson::canonicalize(vec!["other".into()]).unwrap();
        let mut script = record_to_index_row(&record("55555555"));
        script.artifact_kind = ArtifactKind::BuildScript;
        script.compile_key = "5".repeat(64);
        let binding = InputInstance {
            target: task.target.clone(),
            compile_key: script.compile_key.clone(),
            output_instance: script.output_instance.clone().unwrap(),
        };
        let proof = GeneratedConflict::observed(
            &task,
            full,
            UnitInvocation::Native,
            BTreeSet::from([binding]),
            "6".repeat(64),
            ["7".repeat(64), "8".repeat(64)],
            ["1".repeat(64), "9".repeat(64)],
        )
        .unwrap();
        let options = ExportOptions {
            rustc_full_version: full,
            ..Default::default()
        };
        let mut delta = FoldedDelta::default();
        let parent_id =
            fold_parent_observation(&mut delta, &base, &owner, &parent, &proof, options);
        let records = BuildRecords {
            local_build: Some(proof),
            rustc_full_version: Some(full.into()),
            ..Default::default()
        };
        assert!(
            delta
                .fold(
                    &records_tag(RUSTC, "another", BUILD),
                    records.clone(),
                    false,
                    options
                )
                .is_err()
        );
        let tag = records_tag(RUSTC, &id, BUILD);
        delta.fold(&tag, records, false, options).unwrap();
        let key = (task.target.clone(), task.rustc_version.clone());
        let mut prior = prev_index(vec![owner, parent, child, other.clone()], 1);
        prior.header.rustc_full_version = Some(full.to_owned());
        prior.build_scripts.push(script);
        let before = prior.clone();
        let exports = merge_exports(
            BTreeMap::from([(key, previous(prior, BTreeSet::new()))]),
            &BTreeSet::new(),
            delta.new_rows,
            &delta.new_programs,
            &delta.new_folded,
            &task.rustc_version,
            options,
        )
        .unwrap();
        let slice = exports
            .into_iter()
            .find(|s| s.target == task.target)
            .unwrap();
        assert_eq!(slice.index.rows, [other]);
        assert_eq!(slice.index.header.row_count, 1);
        assert_eq!(slice.index.build_scripts.len(), 1);
        assert!(slice.index.outputs.local_builds.contains_key(&id));
        assert!(!slice.index.outputs.local_builds.contains_key(&parent_id));
        assert!(slice.folded.contains(&tag));
        assert_evidence_reports(&before, &slice.index);
        assert_eq!(slice.content_sha256, content_sha256(&slice.index).unwrap());
        check_other_compiler(slice);
    }

    fn assert_evidence_reports(before: &ArtifactIndex, index: &ArtifactIndex) {
        let published = full_slice(index).unwrap();
        let added = delta_slice(before, index).unwrap();
        let retired = delta_slice(index, before).unwrap();
        let local = added
            .added
            .iter()
            .find(|row| row.local_build.is_some())
            .unwrap();
        assert_eq!(added.added.len(), 1);
        assert!(published.added.contains(local));
        assert_eq!(retired.retired, added.added);
        assert_eq!(retired.added, added.retired);
        local
            .verify_evidence(&index.header.target, &index.header.rustc_version, true)
            .unwrap();
        let mut wrong = local.clone();
        wrong.crate_name = CrateName::parse("other").unwrap();
        assert!(
            wrong
                .verify_evidence(&index.header.target, &index.header.rustc_version, true)
                .is_err()
        );
    }

    fn check_other_compiler(mut slice: SliceExport) {
        let mut other_compiler = prev_index(Vec::new(), 1);
        other_compiler.header.rustc_full_version =
            Some("rustc 1.88.0 (aabbccdde 2026-01-02)".into());
        other_compiler
            .build_scripts
            .clone_from(&slice.index.build_scripts);
        let other_slice = SliceExport {
            content_sha256: (),
            target: slice.target.clone(),
            rustc_version: slice.rustc_version.clone(),
            index: other_compiler,
            folded: Vec::new(),
            prev: None,
        };
        slice.index.build_scripts[0].output_instance = Some("f".repeat(64));
        let mut pair = [
            SliceExport {
                content_sha256: (),
                target: slice.target,
                rustc_version: slice.rustc_version,
                index: slice.index,
                folded: slice.folded,
                prev: slice.prev,
            },
            other_slice,
        ];
        eligibility::project(&mut pair).unwrap();
        assert!(pair[0].index.outputs.local_builds.is_empty());
    }

    #[test]
    fn signed_slice_must_match_the_requested_coordinates() {
        let mut index = prev_index(Vec::new(), 1);
        let target = index.header.target.clone();
        let rustc = index.header.rustc_version.clone();
        let other_target = TargetTriple::parse("aarch64-apple-darwin").unwrap();
        let other_rustc = WireRustcVersion::parse(OTHER_RUSTC).unwrap();
        for (channel, other) in [
            (IndexChannel::Live, IndexChannel::Provisional),
            (IndexChannel::Provisional, IndexChannel::Live),
        ] {
            index.header.provisional = channel.is_provisional();
            index.header.rustc_full_version =
                index.header.provisional.then(|| PRERELEASE_A.to_owned());
            let bytes = stow_shim::encode_index(&index).unwrap();
            let read =
                |target: &TargetTriple, rustc: &WireRustcVersion, requested: IndexChannel| {
                    let tag = requested.index_tag(target.as_str(), rustc.as_str());
                    let reference = cache_repository(rustc).reference(&tag).parse().unwrap();
                    decode_slice_of(&reference, target, rustc, requested, &bytes)
                };
            assert_eq!(read(&target, &rustc, channel).unwrap(), index);
            for error in [
                read(&target, &rustc, other),
                read(&other_target, &rustc, channel),
                read(&target, &other_rustc, channel),
            ] {
                assert!(error.unwrap_err().to_string().contains("carries header"));
            }
        }
    }

    #[tokio::test]
    async fn export_keeps_the_published_layer_for_deltas_and_fold_only_updates() {
        let dir = tempfile::tempdir().unwrap();
        let rustc = WireRustcVersion::parse(RUSTC).unwrap();
        let key = (TargetTriple::parse(TARGET).unwrap(), rustc.clone());
        let index = prev_index(Vec::new(), 7);
        // Whitespace gives this valid layer a distinct encoding of the same index.
        let encoded = stow_shim::compress(&serde_json::to_vec_pretty(&index).unwrap()).unwrap();
        assert_eq!(ArtifactIndex::decode(&encoded).unwrap(), index);
        for changed in [false, true] {
            let mut incoming = RowsByIdentity::default();
            if changed {
                fold_row(&mut incoming, record_to_index_row(&record("abcd1234"))).unwrap();
            }
            let slices = merge_exports(
                BTreeMap::from([(
                    key.clone(),
                    PrevSlice {
                        index: index.clone(),
                        encoded: encoded.clone(),
                        folded: BTreeSet::new(),
                    },
                )]),
                &BTreeSet::new(),
                BTreeMap::from([(key.clone(), incoming)]),
                &BTreeMap::new(),
                &BTreeMap::from([(
                    key.clone(),
                    BTreeSet::from([records_tag(RUSTC, "abcd1234", BUILD)]),
                )]),
                &rustc,
                ExportOptions::default(),
            )
            .unwrap();
            let slice = slices.iter().find(|s| s.target.as_str() == TARGET).unwrap();
            let summary = write_exported_slice(dir.path(), slice).await.unwrap();
            assert_eq!(
                summary.content_sha256,
                content_sha256(&slice.index).unwrap()
            );
            let path = dir.path().join(summary.index_file);
            assert_eq!(tokio::fs::read(prev_path(&path)).await.unwrap(), encoded);
            let bytes = tokio::fs::read(&path).await.unwrap();
            assert_eq!(bytes != encoded, changed);
            assert_eq!(ArtifactIndex::decode(&bytes).unwrap(), slice.index);
            assert_eq!(
                slice_report_for(&path, false).await.unwrap().is_some(),
                changed
            );
        }
    }

    #[test]
    fn retired_artifacts_leave_the_delta_as_each_build_folds() {
        let previous = record("aaaa1111");
        let mut withdrawn = previous.clone();
        withdrawn.bundle_digest = stow_types::registry::sha256_digest(b"withdrawn");
        let policy = stow_types::records::Withdrawals::parse(&withdrawn.bundle_digest).unwrap();
        let mut unbound = record("bbbb2222");
        unbound.output_instance = None;
        let kept = record("cccc3333");
        let options = ExportOptions {
            withdrawals: Some(&policy),
            ..ExportOptions::default()
        };
        let mut delta = FoldedDelta::default();
        for (run, artifacts) in [
            (1, vec![previous.clone()]),
            (2, vec![withdrawn.clone(), unbound, kept.clone()]),
        ] {
            delta
                .fold(
                    &records_tag(RUSTC, "aaaa1111", build(run)),
                    BuildRecords {
                        local_build: None,
                        artifacts,
                        rustc_full_version: Some(PRERELEASE_A.to_owned()),
                        ..BuildRecords::default()
                    },
                    false,
                    options,
                )
                .unwrap();
        }
        assert_eq!(delta.new_records.artifacts, [previous, kept]);
        let key = (withdrawn.target.clone(), withdrawn.rustc_version.clone());
        assert_eq!(delta.new_folded[&key].len(), 2);
        assert!(
            delta.new_rows[&key]
                .values()
                .any(|row| row.bundle_digest == withdrawn.bundle_digest)
        );
    }

    #[test]
    fn withdraw_from_idle_slice_and_full_fold_without_resurrecting_previous_bytes() {
        let rustc = WireRustcVersion::parse(RUSTC).unwrap();
        let key = (TargetTriple::parse(TARGET).unwrap(), rustc.clone());
        let mut bad = record_to_index_row(&record("bbbb2222"));
        bad.bundle_digest = stow_types::registry::sha256_digest(b"withdrawn");
        let withdrawals = stow_types::records::Withdrawals::parse(&bad.bundle_digest).unwrap();
        let good = record_to_index_row(&record("cccc3333"));
        for full in [false, true] {
            let prev = BTreeMap::from([(
                key.clone(),
                previous(
                    prev_index(vec![bad.clone(), good.clone()], 3),
                    BTreeSet::new(),
                ),
            )]);
            let mut incoming = BTreeMap::new();
            let mut reset = BTreeSet::new();
            if full {
                let mut rows = RowsByIdentity::default();
                let mut older = bad.clone();
                older.bundle_digest = stow_types::registry::sha256_digest(b"older");
                for row in [older, bad.clone(), good.clone()] {
                    fold_row(&mut rows, row).unwrap();
                }
                incoming.insert(key.clone(), rows);
                reset.insert(key.clone());
            }
            let slices = merge_exports(
                prev,
                &reset,
                incoming,
                &BTreeMap::new(),
                &BTreeMap::new(),
                &rustc,
                ExportOptions {
                    full,
                    withdrawals: Some(&withdrawals),
                    ..ExportOptions::default()
                },
            )
            .unwrap();
            let slice = slices
                .iter()
                .find(|slice| slice.target.as_str() == TARGET)
                .unwrap();
            assert_eq!(slice.index.header.row_count, 1);
            assert_eq!(slice.index.rows[0].bundle_digest, good.bundle_digest);
            assert_eq!(slice.index.header.generation, 4);
        }
    }

    #[test]
    fn same_shape_siblings_cannot_cover_a_withdrawn_key() {
        let first = record_to_index_row(&record("aaaa1111"));
        let second = record_to_index_row(&record("bbbb2222"));
        let mut index = prev_index(vec![first.clone(), second.clone()], 3);
        let task = index.row_task_id(&first).unwrap();
        let policy = stow_types::records::Withdrawals::parse(&first.bundle_digest).unwrap();
        let base = index.clone();
        apply_withdrawals(&mut index, &policy).unwrap();
        index.header.generation += 1;
        assert_eq!(index.rows, [second]);
        assert_eq!(
            index.outputs.missing[&task][&first.compile_key].bundle_digest,
            first.bundle_digest
        );
        assert_eq!(
            semantic_rows(&index).unwrap(),
            [] as [stow_types::api::PublishedSliceRow; 0]
        );
        assert_eq!(delta_slice(&base, &index).unwrap().retired.len(), 1);
        let mut restored =
            ArtifactIndex::decode(&stow_shim::encode_index(&index).unwrap()).unwrap();
        restored.rows.push(record_to_index_row(&record("cccc3333")));
        apply_withdrawals(&mut restored, &policy).unwrap();
        assert_eq!(
            semantic_rows(&restored).unwrap(),
            [] as [stow_types::api::PublishedSliceRow; 0]
        );
        let mut replacement = first;
        replacement.bundle_digest = record("dddd4444").bundle_digest;
        restored.rows.push(replacement);
        apply_withdrawals(&mut restored, &policy).unwrap();
        restored.header.generation += 1;
        assert!(restored.outputs.missing.is_empty());
        assert!(restored.outputs.repairs.is_empty());
        assert_eq!(delta_slice(&index, &restored).unwrap().added.len(), 1);
        assert_eq!(
            semantic_rows(&restored).unwrap(),
            semantic_rows(&base).unwrap()
        );
    }

    #[test]
    fn script_withdrawal_advances_the_owners_idle_slice() {
        let mut library = record_for_target(
            "aarch64-linux-android",
            "aaaa1111",
            ArtifactKind::Rlib,
            "crc32fast",
        );
        library.unit_shape.invocation = stow_types::public_cache::UnitInvocation::Target;
        let script = record_for_target(TARGET, "bbbb2222", ArtifactKind::BuildScript, "crc32fast");
        let mut index = prev_index(vec![record_to_index_row(&library)], 5);
        index.header.target = library.target.clone();
        let owner = index.row_task_id(&index.rows[0]).unwrap();
        let rustc = index.header.rustc_version.clone();
        let key = (index.header.target.clone(), rustc.clone());
        let tag = records_tag(RUSTC, &owner, build(10));
        let records = BuildRecords {
            local_build: None,
            artifacts: vec![library, script.clone()],
            rustc_full_version: Some(PRERELEASE_A.to_owned()),
            ..BuildRecords::default()
        };
        let mut delta = FoldedDelta::default();
        delta
            .fold(&tag, records.clone(), false, ExportOptions::default())
            .unwrap();
        assert!(script_owner(&records_tag(RUSTC, "foreign", build(10)), &records).is_err());
        index.outputs.scripts = delta.new_rows.remove(&key).unwrap().scripts;
        let policy = stow_types::records::Withdrawals::parse(&script.bundle_digest).unwrap();
        let slices = merge_exports(
            BTreeMap::from([(key, previous(index.clone(), BTreeSet::new()))]),
            &BTreeSet::new(),
            BTreeMap::new(),
            &BTreeMap::new(),
            &BTreeMap::new(),
            &rustc,
            ExportOptions {
                withdrawals: Some(&policy),
                ..ExportOptions::default()
            },
        )
        .unwrap();
        let next = &slices
            .iter()
            .find(|s| s.target == index.header.target)
            .unwrap()
            .index;
        assert_eq!(next.rows, index.rows);
        assert_eq!(next.header.generation, 6);
        assert_eq!(
            next.outputs.missing[&owner][&script.compile_key].bundle_digest,
            script.bundle_digest
        );
        assert_eq!(
            semantic_rows(next).unwrap(),
            [] as [stow_types::api::PublishedSliceRow; 0]
        );
        let mut covered = next.clone();
        covered.retain_complete_tasks().unwrap();
        assert_eq!(covered.rows, [] as [stow_types::index::ArtifactIndexRow; 0]);

        let mut replacement = records;
        replacement.artifacts[1].bundle_digest = record("cccc3333").bundle_digest;
        let mut delta = FoldedDelta::default();
        delta
            .fold(
                &records_tag(RUSTC, &owner, build(11)),
                replacement,
                false,
                ExportOptions::default(),
            )
            .unwrap();
        let restored = merge_exports(
            BTreeMap::from([(
                (next.header.target.clone(), rustc.clone()),
                previous(next.clone(), BTreeSet::new()),
            )]),
            &BTreeSet::new(),
            delta.new_rows,
            &delta.new_programs,
            &delta.new_folded,
            &rustc,
            ExportOptions {
                withdrawals: Some(&policy),
                ..ExportOptions::default()
            },
        )
        .unwrap();
        let repaired = &restored
            .iter()
            .find(|s| s.target == index.header.target)
            .unwrap()
            .index;
        assert!(repaired.outputs.missing.is_empty());
        assert_eq!(
            semantic_rows(repaired).unwrap(),
            semantic_rows(&index).unwrap()
        );
        assert_eq!(delta_slice(next, repaired).unwrap().added.len(), 1);
    }

    #[test]
    fn a_script_with_the_same_digest_must_match_the_winning_invocation() {
        let rustc = WireRustcVersion::parse(RUSTC).unwrap();
        let lib = shared_unit_record(&["left"]);
        let tag = owner_tag(&lib);
        let native = record_for_target(TARGET, "bbbb2222", ArtifactKind::BuildScript, "serde");
        let mut explicit = native.clone();
        explicit.unit_shape.invocation = UnitInvocation::Target;
        assert_ne!(native.unit_shape.invocation, explicit.unit_shape.invocation);
        let before = block_on(export_pass(
            std::slice::from_ref(&tag),
            pull_no_prev(),
            pull_records_by_tag(BTreeMap::from([(
                tag.clone(),
                vec![lib.clone(), native.clone(), explicit.clone()],
            )])),
            false,
            &rustc,
        ))
        .unwrap();
        let mut host = target_slice(&before).index.clone();
        assert_eq!(host.build_scripts, [record_to_index_row(&explicit)]);
        host.build_scripts[0] = record_to_index_row(&native);
        let replay = |rows| {
            block_on(export_pass(
                &[folded_tag(TARGET, RUSTC)],
                pull_only_prev(host.clone(), [tag.clone()].into()),
                pull_records_by_tag(BTreeMap::from([(tag.clone(), rows)])),
                false,
                &rustc,
            ))
        };
        let repaired = replay(vec![lib.clone(), explicit.clone(), native.clone()]).unwrap();
        assert_eq!(
            target_slice(&repaired).index.build_scripts,
            [record_to_index_row(&explicit)]
        );
        assert!(replay(vec![lib, native]).is_err());
    }

    #[test]
    fn host_scripts_survive_another_owners_retired_copy() {
        let rustc = WireRustcVersion::parse(RUSTC).unwrap();
        let mut builds = ["left", "right"].map(|dep| {
            let lib = shared_unit_record(&[dep]);
            let mut script =
                record_for_target(TARGET, "bbbb2222", ArtifactKind::BuildScript, "serde");
            script.bundle_digest = stow_types::registry::sha256_digest(dep.as_bytes());
            (owner_tag(&lib), vec![lib, script])
        });
        builds.sort_by(|a, b| a.0.cmp(&b.0));
        let [(first, kept), (second, retired)] = builds;
        let tags = [first.clone(), second.clone()];
        let policy = stow_types::records::Withdrawals::parse(&retired[1].bundle_digest).unwrap();
        let options = ExportOptions {
            withdrawals: Some(&policy),
            ..ExportOptions::default()
        };
        let records = BTreeMap::from([
            (first.clone(), kept.clone()),
            (second.clone(), retired.clone()),
        ]);
        let before = block_on(export_pass(
            &tags,
            pull_no_prev(),
            pull_records_by_tag(records.clone()),
            false,
            &rustc,
        ))
        .unwrap();
        let host = target_slice(&before).index.clone();
        assert_eq!(host.build_scripts, [record_to_index_row(&retired[1])]);
        let incremental = block_on(export_pass_with(
            &[folded_tag(TARGET, RUSTC)],
            pull_only_prev(host, tags.clone().into()),
            pull_records_by_tag(BTreeMap::from([(first.clone(), kept.clone())])),
            options,
            &rustc,
        ))
        .unwrap();
        assert_eq!(incremental.pulled, 1);
        assert_eq!(
            incremental.new_records.artifacts,
            [] as [stow_types::api::ArtifactRecord; 0]
        );
        let repaired = &target_slice(&incremental).index;
        assert_eq!(repaired.build_scripts, [record_to_index_row(&kept[1])]);
        assert_eq!(repaired.outputs.missing.len(), 1);
        let full = block_on(export_pass_with(
            &tags,
            pull_no_prev(),
            pull_records_by_tag(records),
            ExportOptions {
                full: true,
                ..options
            },
            &rustc,
        ))
        .unwrap();
        assert_eq!(
            content_sha256(repaired).unwrap(),
            content_sha256(&target_slice(&full).index).unwrap()
        );
        let idle = block_on(export_pass_with(
            &[folded_tag(TARGET, RUSTC)],
            pull_only_prev(repaired.clone(), tags.clone().into()),
            pull_records_by_tag(BTreeMap::new()),
            options,
            &rustc,
        ))
        .unwrap();
        assert_eq!(idle.pulled, 0);
        assert!(idle.slices.iter().all(|s| s.target.as_str() != TARGET));
        let mut unbound = retired;
        unbound[1].output_instance = None;
        let legacy = block_on(export_pass_with(
            &tags,
            pull_no_prev(),
            pull_records_by_tag(BTreeMap::from([(first, kept), (second, unbound)])),
            options,
            &rustc,
        ))
        .unwrap();
        assert_eq!(
            target_slice(&legacy).index.build_scripts,
            repaired.build_scripts
        );
    }

    /// A build script is an output of its crate's node: its record joins
    /// the slice's `build_scripts`, never its node `rows`, whether it
    /// arrives in a new pass or rides in the published slice it extends,
    /// and a script published by several nodes is one row.
    #[test]
    fn build_script_records_fold_beside_the_node_rows() {
        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        let key = (TargetTriple::parse(TARGET).expect("target"), rustc.clone());
        let script = |task_id: &str, c_metadata: &str| {
            let mut script = record(task_id);
            script.c_metadata = CMetadata::parse(c_metadata).expect("c_metadata");
            script.artifact_kind = ArtifactKind::BuildScript;
            script.crate_types = vec![RustCrateType::Bin];
            script
        };
        let carried = record_to_index_row(&script("aaaa1111", "b5c00001"));
        let mut prev_index = prev_index(vec![record_to_index_row(&record("bbbb2222"))], 3);
        prev_index.build_scripts = vec![carried];
        let prev = BTreeMap::from([(key.clone(), previous(prev_index, BTreeSet::new()))]);
        let mut new_rows = BTreeMap::<_, RowsByIdentity>::new();
        let rows = new_rows.entry(key.clone()).or_default();
        // The same script published by two nodes, and a fresh one.
        fold_row(rows, record_to_index_row(&script("cccc3333", "b5c00001"))).expect("fold");
        fold_row(rows, record_to_index_row(&script("dddd4444", "b5c00002"))).expect("fold");
        fold_row(rows, record_to_index_row(&record("eeee5555"))).expect("fold");

        let slices = merge_exports(
            prev,
            &BTreeSet::new(),
            new_rows,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &rustc,
            ExportOptions::default(),
        )
        .expect("merge");
        let slice = slices
            .iter()
            .find(|slice| (slice.target.clone(), slice.rustc_version.clone()) == key)
            .expect("the slice");
        assert!(
            slice
                .index
                .rows
                .iter()
                .all(|row| row.artifact_kind != ArtifactKind::BuildScript),
            "a build script is not a node row"
        );
        assert_eq!(slice.index.rows.len(), 2);
        assert_eq!(slice.index.header.row_count, 2);
        let scripts: Vec<&str> = slice
            .index
            .build_scripts
            .iter()
            .map(|row| row.c_metadata.as_str())
            .collect();
        assert_eq!(scripts, ["b5c00001", "b5c00002"]);
    }

    pub(super) fn local_program_pair() -> (ArtifactIndexRow, LocalProcMacro) {
        let mut row = record("aaaa1111");
        row.unit_shape.side = stow_types::public_cache::UnitSide::Host;
        row.unit_shape.kind = stow_types::public_cache::UnitKind::Linked;
        row.compile_key = "a".repeat(64);
        row.c_metadata = CMetadata::parse("a".repeat(16)).unwrap();
        row.artifact_kind = ArtifactKind::ProcMacro;
        row.crate_types = vec![RustCrateType::ProcMacro];
        let old = record_to_index_row(&row);
        let program = LocalProcMacro {
            node: stow_types::task_graph::TaskNodeIdentity {
                crate_name: row.crate_name,
                version: row.version,
                features_json: row.features_json,
                target: row.target,
                rustc_version: row.rustc_version,
                host_side: row.unit_shape.side == stow_types::public_cache::UnitSide::Host,
                profile: row.node_profile,
            },
            dependency_task_ids: row.dependency_task_ids,
            dependency_c_metadata_json: row.dependency_c_metadata_json,
            compile_key: row.compile_key,
            c_metadata: row.c_metadata,
            unit_shape: row.unit_shape,
        };
        (old, program)
    }

    #[tokio::test]
    async fn a_local_program_is_folded_and_reported_without_a_bundle() {
        let (old, program) = local_program_pair();
        let key = (
            program.node.target.clone(),
            program.node.rustc_version.clone(),
        );
        let programs = BTreeMap::from([(key.clone(), vec![program.clone()])]);
        let marks = BTreeMap::from([(key.clone(), BTreeSet::from(["records-test".to_owned()]))]);
        let slices = merge_exports(
            BTreeMap::new(),
            &BTreeSet::new(),
            BTreeMap::new(),
            &programs,
            &marks,
            &key.1,
            ExportOptions::default(),
        )
        .unwrap();
        let slice = slices
            .iter()
            .find(|slice| (slice.target.clone(), slice.rustc_version.clone()) == key)
            .unwrap();
        assert_eq!(slice.index.rows, []);
        assert_eq!(slice.index.local_programs, [program]);
        assert_eq!(
            semantic_rows(&slice.index).unwrap(),
            [] as [stow_types::api::PublishedSliceRow; 0]
        );
        let mut reported = report_rows(&slice.index).unwrap();
        assert_eq!(reported.len(), 1);
        let mut outcome = reported.pop().unwrap();
        assert!(outcome.local_build.is_some());
        outcome.verify_evidence(&key.0, &key.1, true).unwrap();
        outcome.crate_name = CrateName::parse("unrelated").unwrap();
        assert!(outcome.verify_evidence(&key.0, &key.1, true).is_err());
        let mut changed = slice.index.clone();
        changed.local_programs[0].compile_key = "b".repeat(64);
        assert!(report_rows(&changed).is_err());
        assert_eq!(slice.folded, ["records-test"]);
        check_program_delta(&slice.index);
        check_program_refresh(&slice.index).await;
        check_local_program_consumers(slice, old);
    }

    async fn check_program_refresh(index: &ArtifactIndex) {
        let mut index = index.clone();
        index.rows.push(record_to_index_row(&record("33333333")));
        index.header.row_count = 1;
        let generation = index.header.generation;
        let key = (
            index.header.target.clone(),
            index.header.rustc_version.clone(),
        );
        let live = || {
            vec![SliceManifest {
                index: index.clone(),
                previous: None,
            }]
        };
        let history = FakeHistory::chain(Vec::new());
        let server = crate::test_server::Loopback::start(Vec::new()).await;
        let edge = Edge::for_test(server.url.clone());
        let current = HeldSlice {
            generation,
            staged: None,
        };
        let held = BTreeMap::from([(key.clone(), current)]);
        let unchanged = reconcile(&edge, &history, live(), &held).await.unwrap();
        assert_eq!(unchanged.reports, 0);
        for other in [
            HeldSlice {
                generation: generation + 1,
                staged: None,
            },
            HeldSlice {
                staged: Some(generation),
                ..current
            },
        ] {
            let stale = BTreeMap::from([(key.clone(), other)]);
            assert!(
                refresh_local_programs(&edge, &history, live(), &stale)
                    .await
                    .is_err()
            );
        }
        let mut unaffected = live();
        unaffected[0].index.local_programs.clear();
        let skipped = refresh_local_programs(&edge, &history, unaffected, &held)
            .await
            .unwrap();
        assert_eq!(skipped.reports, 0);
        let summary = refresh_local_programs(&edge, &history, live(), &held)
            .await
            .unwrap();
        assert_eq!((summary.full, summary.reports), (1, 1));
        let requests = server.join().await;
        assert_eq!(requests.len(), 1);
        let body: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
        let expected = full_slice(&index).unwrap();
        assert_eq!(expected.added.len(), 2);
        assert_eq!(body["slices"], serde_json::json!([expected]));
    }

    fn check_program_delta(index: &ArtifactIndex) {
        let mut next = index.clone();
        next.header.generation += 1;
        next.local_programs[0].unit_shape.invocation = UnitInvocation::Target;
        assert_ne!(index.local_programs, next.local_programs);
        let delta = delta_slice(index, &next).unwrap();
        assert!(delta.added.is_empty() && delta.retired.is_empty());
        next.local_programs.clear();
        let removed = delta_slice(index, &next).unwrap();
        assert_eq!(removed.added, [] as [stow_types::api::PublishedSliceRow; 0]);
        assert_eq!(removed.retired, report_rows(index).unwrap());
    }

    fn check_local_program_consumers(slice: &SliceExport, old: ArtifactIndexRow) {
        let mut index = slice.index.clone();
        let id = index.local_programs[0].verified_task_id().unwrap();
        assert_eq!(index.row_task_id(&old).unwrap(), id);
        let mut nested = index.local_programs[0].clone();
        nested.node.crate_name = CrateName::parse("nested-macro").unwrap();
        nested.compile_key = "d".repeat(64);
        nested.c_metadata = CMetadata::parse("d".repeat(16)).unwrap();
        nested.dependency_task_ids.push(id.clone());
        index.local_programs.insert(0, nested);
        let mut parent = record_to_index_row(&record("11111111"));
        parent.dependency_task_ids = vec![id];
        let mut downstream = record_to_index_row(&record("22222222"));
        downstream.dependency_task_ids = vec![index.row_task_id(&parent).unwrap()];
        let unrelated = record_to_index_row(&record("33333333"));
        let mut script = record_to_index_row(&record("44444444"));
        script.artifact_kind = ArtifactKind::BuildScript;
        index.build_scripts.push(script.clone());
        index.rows = vec![old, parent, downstream, unrelated.clone()];
        index.header.row_count = 4;
        let mut exports = [SliceExport {
            content_sha256: (),
            target: slice.target.clone(),
            rustc_version: slice.rustc_version.clone(),
            index,
            folded: Vec::new(),
            prev: None,
        }];
        for _ in 0..2 {
            eligibility::project(&mut exports).unwrap();
            let result = &exports[0].index;
            assert_eq!(result.rows, std::slice::from_ref(&unrelated));
            assert_eq!(result.header.row_count, 1);
            assert_eq!(result.build_scripts, std::slice::from_ref(&script));
            assert_eq!(result.local_programs, slice.index.local_programs);
            assert_eq!(report_rows(result).unwrap().len(), 2);
        }
    }

    /// The O(change) gate: a second export over N folded records plus k
    /// new ones pulls exactly k records artifacts — the folded set, not
    /// the store, is what a pass re-reads. And a second rustc's tags —
    /// its records, and its own folded/index pair — are never pulled by
    /// R's pass at all.
    #[test]
    fn second_export_pulls_only_new_records() {
        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        let folded_tag_name = folded_tag(TARGET, RUSTC);
        let prior = [record("aaaa1111"), record("bbbb2222")];
        let new = [record("cccc3333"), record("dddd4444")];
        let prev_rows: Vec<ArtifactIndexRow> = prior.iter().map(record_to_index_row).collect();
        let pulled = Mutex::new(Vec::<String>::new());
        // The tag's digest is one-way — the registry answers records by
        // task id (its manifest annotation), which the test models with
        // a tag→task-id lookup.
        let ids_by_tag: BTreeMap<String, String> = [RUSTC, OTHER_RUSTC]
            .iter()
            .flat_map(|rustc| {
                ["aaaa1111", "bbbb2222", "cccc3333", "dddd4444", "eeee5555"]
                    .iter()
                    .map(move |id| (records_tag(rustc, id, BUILD), (*id).to_owned()))
            })
            .collect();
        let pull_records = |tag: &str| {
            let tag = tag.to_owned();
            pulled.lock().unwrap().push(tag.clone());
            let task_id = ids_by_tag.get(&tag).expect("known tag").clone();
            Box::pin(async move {
                Ok(BuildRecords {
                    local_build: None,
                    artifacts: vec![record(&task_id)],
                    local_programs: Vec::new(),
                    rustc_full_version: Some(PRERELEASE_A.to_owned()),
                    provisional: false,
                })
            }) as PullFut<'static, BuildRecords>
        };
        let prev = previous(
            prev_index(prev_rows, 7),
            prior
                .iter()
                .map(|r| records_tag(RUSTC, r.c_metadata.as_str(), BUILD))
                .collect(),
        );
        let folded_prev: Vec<String> = prev.folded.iter().cloned().collect();
        let prev_pulled = std::sync::Arc::new(Mutex::new(Vec::<String>::new()));
        let pull_prev = {
            let folded_tag_name = folded_tag_name.clone();
            let prev_pulled = prev_pulled.clone();
            move |tag: &str| {
                prev_pulled.lock().unwrap().push(tag.to_owned());
                let got = if tag == folded_tag_name {
                    Some((
                        (
                            TargetTriple::parse(TARGET).expect("t"),
                            WireRustcVersion::parse(RUSTC).expect("r"),
                        ),
                        previous(prev.index.clone(), prev.folded.clone()),
                    ))
                } else {
                    None
                };
                Box::pin(async move { Ok(got) })
                    as PullFut<'static, Option<((TargetTriple, WireRustcVersion), PrevSlice)>>
            }
        };
        // Registry tag space: R's folded pair, its two already-folded
        // records, and two new ones — plus a second rustc's records and
        // folded/index pair, and an orphan index under a third rustc
        // (untracked state only the owning rustc's pass may flag).
        let tags: Vec<String> = [
            folded_tag_name.clone(),
            index_tag(TARGET, OTHER_RUSTC),
            folded_tag(TARGET, OTHER_RUSTC),
            records_tag(OTHER_RUSTC, "eeee5555", BUILD),
            index_tag(TARGET, "1.98.0"),
        ]
        .into_iter()
        .chain(folded_prev)
        .chain(
            new.iter()
                .map(|r| records_tag(RUSTC, r.c_metadata.as_str(), BUILD)),
        )
        .collect();
        let pass = block_on(export_pass(&tags, pull_prev, pull_records, false, &rustc))
            .expect("export pass");
        let mut pulled = pulled.into_inner().unwrap();
        pulled.sort();
        assert_eq!(
            pulled,
            vec![
                records_tag(RUSTC, "cccc3333", BUILD),
                records_tag(RUSTC, "dddd4444", BUILD)
            ],
        );
        assert_eq!(
            prev_pulled.lock().unwrap().clone(),
            vec![folded_tag_name],
            "only R's folded pair is pulled"
        );
        assert_eq!(pass.pulled, 2);
        let slice = pass
            .slices
            .iter()
            .find(|s| s.target.as_str() == TARGET)
            .expect("slice emitted");
        assert_eq!(slice.index.rows.len(), 4);
        assert_eq!(slice.folded.len(), 4);
        assert_eq!(pass.new_records.artifacts.len(), 2);
        // The stamp extends the published slice's sequence, and the
        // report's delta base rides along.
        assert_eq!(slice.index.header.generation, 8);
        assert_eq!(delta_base(slice).rows.len(), 2);
    }

    /// Every supported target must have a signed slice for the pass's
    /// rustc — a `--target` consumer fetches it even when no record
    /// routed rows to it (stow#455). The first pass emits the empty
    /// generation-1 slices; a second pass, whose folded pairs all exist,
    /// finds nothing new and emits none.
    #[test]
    fn unsliced_ci_targets_emit_empty_first_publish() {
        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        // The tag's digest is one-way — model the registry's
        // tag→task-id lookup the same way the gate test does.
        let ids_by_tag = std::sync::Arc::new(BTreeMap::from([(
            records_tag(RUSTC, "aaaa1111", BUILD),
            "aaaa1111".to_owned(),
        )]));
        let pull_records = {
            let ids_by_tag = ids_by_tag.clone();
            move |tag: &str| {
                let task_id = ids_by_tag.get(&tag.to_owned()).expect("known tag").clone();
                Box::pin(async move {
                    Ok(BuildRecords {
                        local_build: None,
                        artifacts: vec![record(&task_id)],
                        local_programs: Vec::new(),
                        rustc_full_version: Some(PRERELEASE_A.to_owned()),
                        provisional: false,
                    })
                }) as PullFut<'static, BuildRecords>
            }
        };
        let no_prev = |_tag: &str| {
            Box::pin(async move {
                Ok(None)
                    as stow_types::error::Result<
                        Option<((TargetTriple, WireRustcVersion), PrevSlice)>,
                    >
            })
                as PullFut<'static, Option<((TargetTriple, WireRustcVersion), PrevSlice)>>
        };
        // One records artifact for TARGET only; no folded/index pairs
        // exist at all — the first publish of a fresh registry.
        let tags = vec![records_tag(RUSTC, "aaaa1111", BUILD)];
        let pass = block_on(export_pass(&tags, no_prev, pull_records, false, &rustc))
            .expect("export pass");
        let mut emitted: Vec<&str> = pass.slices.iter().map(|s| s.target.as_str()).collect();
        emitted.sort_unstable();
        let mut want = CI_TARGET_TRIPLES.to_vec();
        want.sort_unstable();
        assert_eq!(emitted, want, "every CI target emits a slice");
        for slice in &pass.slices {
            assert_eq!(slice.index.header.generation, 1);
            assert!(slice.prev.is_none());
            if slice.target.as_str() == TARGET {
                assert_eq!(slice.index.rows.len(), 1);
                assert_eq!(slice.folded.len(), 1);
            } else {
                assert_eq!(slice.index.rows.len(), 0);
                assert_eq!(slice.folded, [] as [std::string::String; 0]);
            }
        }

        // A second pass over the same records — now with every slice's
        // folded pair published — pulls nothing and emits nothing.
        let pull_prev = |tag: &str| {
            let target = tag
                .strip_prefix("folded.")
                .and_then(|rest| rest.split('.').next())
                .expect("folded tag")
                .to_owned();
            Box::pin(async move {
                Ok(Some((
                    (
                        TargetTriple::parse(target).expect("target"),
                        WireRustcVersion::parse(RUSTC).expect("rustc"),
                    ),
                    previous(
                        prev_index(vec![], 1),
                        [records_tag(RUSTC, "aaaa1111", BUILD)].into(),
                    ),
                )))
            })
                as PullFut<'static, Option<((TargetTriple, WireRustcVersion), PrevSlice)>>
        };
        let tags: Vec<String> = CI_TARGET_TRIPLES
            .iter()
            .map(|target| folded_tag(target, RUSTC))
            .chain(std::iter::once(records_tag(RUSTC, "aaaa1111", BUILD)))
            .collect();
        let pull_records = move |tag: &str| {
            let task_id = ids_by_tag.get(&tag.to_owned()).expect("known tag").clone();
            Box::pin(async move {
                Ok(BuildRecords {
                    local_build: None,
                    artifacts: vec![record(&task_id)],
                    local_programs: Vec::new(),
                    rustc_full_version: Some(PRERELEASE_A.to_owned()),
                    provisional: false,
                })
            }) as PullFut<'static, BuildRecords>
        };
        let pass = block_on(export_pass(&tags, pull_prev, pull_records, false, &rustc))
            .expect("export pass");
        assert!(pass.slices.is_empty(), "nothing new emits nothing");
        assert_eq!(pass.pulled, 0);
    }

    /// The future a `pull_prev` half returns.
    type PrevPull = PullFut<'static, Option<((TargetTriple, WireRustcVersion), PrevSlice)>>;

    /// A `pull_prev` half for a pass with no published slices at all.
    fn no_prev(_tag: &str) -> PrevPull {
        Box::pin(async { Ok(None) })
    }

    /// A rebuilt task publishes under its own tag — a build-2 artifact
    /// no folded set names — so the pass pulls exactly it, and its rows
    /// replace build 1's at the same row key.
    /// Before stow#655 the rebuild overwrote build 1's tag and no pass
    /// ever pulled it.
    #[test]
    fn a_rebuilt_tasks_new_build_tag_is_pulled_and_replaces_the_old_row() {
        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        let folded_tag_name = folded_tag(TARGET, RUSTC);
        // Build 1's record, already folded; build 2 rebuilt the same
        // unit — same c_metadata, a different bundle behind it.
        let mut first = record("aaaa1111");
        first.bundle_size = 1;
        let mut second = record("aaaa1111");
        second.bundle_size = 2;
        let prev = previous(
            prev_index(vec![record_to_index_row(&first)], 7),
            [records_tag(RUSTC, "aaaa1111", build(1))].into(),
        );
        let pull_prev = {
            let folded_tag_name = folded_tag_name.clone();
            move |tag: &str| {
                let got = if tag == folded_tag_name {
                    Some((
                        (
                            TargetTriple::parse(TARGET).expect("t"),
                            WireRustcVersion::parse(RUSTC).expect("r"),
                        ),
                        previous(prev.index.clone(), prev.folded.clone()),
                    ))
                } else {
                    None
                };
                Box::pin(async move { Ok(got) })
                    as PullFut<'static, Option<((TargetTriple, WireRustcVersion), PrevSlice)>>
            }
        };
        let pulled = Mutex::new(Vec::<String>::new());
        let pull_records = |tag: &str| {
            pulled.lock().unwrap().push(tag.to_owned());
            let second = second.clone();
            Box::pin(async move {
                Ok(BuildRecords {
                    local_build: None,
                    artifacts: vec![second],
                    local_programs: Vec::new(),
                    rustc_full_version: Some(PRERELEASE_A.to_owned()),
                    provisional: false,
                })
            }) as PullFut<'static, BuildRecords>
        };
        let build2_tag = records_tag(RUSTC, "aaaa1111", build(2));
        let tags: Vec<String> = vec![
            folded_tag_name,
            records_tag(RUSTC, "aaaa1111", build(1)),
            build2_tag.clone(),
        ];
        let pass = block_on(export_pass(&tags, pull_prev, pull_records, false, &rustc))
            .expect("export pass");
        assert_eq!(pass.pulled, 1);
        assert_eq!(pulled.into_inner().unwrap(), vec![build2_tag]);
        let slice = pass
            .slices
            .iter()
            .find(|s| s.target.as_str() == TARGET)
            .expect("slice emitted");
        let row = slice
            .index
            .rows
            .iter()
            .find(|row| row.c_metadata.as_str() == "aaaa1111")
            .expect("row");
        assert_eq!(row.bundle_size, 2, "build 2's row replaced build 1's");
        assert_eq!(slice.folded.len(), 2, "both builds' tags are folded");
    }

    #[test]
    fn a_late_older_run_cannot_roll_back_the_incremental_index() {
        let rustc = WireRustcVersion::parse(RUSTC).unwrap();
        let k = "aaaa1111";
        let a = records_tag(RUSTC, k, build(9));
        let b = records_tag(RUSTC, k, build(10));
        let tags = vec![folded_tag(TARGET, RUSTC), a.clone(), b.clone()];
        let mut old = record(k);
        let mut new = record(k);
        old.bundle_size = 9;
        new.bundle_size = 10;
        old.bundle_digest = stow_types::registry::sha256_digest(b"previous");
        new.bundle_digest = stow_types::registry::sha256_digest(b"new");
        let prev = pull_only_prev(
            prev_index(vec![record_to_index_row(&new)], 7),
            [b.clone()].into(),
        );
        let mut other = record("bbbb2222");
        other.unit_shape.kind = stow_types::public_cache::UnitKind::Unlinked;
        other.emit = vec!["metadata".to_owned()];
        let by_tag = BTreeMap::from([(a, vec![old, other]), (b, vec![new])]);
        let full = block_on(export_pass(
            &tags,
            pull_no_prev(),
            pull_records_by_tag(by_tag.clone()),
            true,
            &rustc,
        ))
        .unwrap();
        let inc = block_on(export_pass(
            &tags,
            prev,
            pull_records_by_tag(by_tag),
            false,
            &rustc,
        ))
        .unwrap();
        assert_eq!(inc.pulled, 2);
        assert_eq!(inc.new_records.artifacts.len(), 2);
        let expected = &target_slice(&full).index.rows;
        assert_eq!(expected.len(), 2);
        assert!(expected.iter().any(|row| row.bundle_size == 10));
        assert_eq!(&target_slice(&inc).index.rows, expected);
    }

    /// Two builds of one task pulled in the same pass fold in build
    /// order regardless of listing order — `…-9-1` precedes `…-10-1`
    /// numerically, never by tag string — so the newest build's row
    /// wins the row-key dedup.
    #[test]
    fn later_builds_fold_last_for_one_task() {
        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        let pull_records = |tag: &str| {
            let tag = tag.to_owned();
            Box::pin(async move {
                let build = parse_records_tag(&tag).expect("records tag").build;
                let mut record = record("aaaa1111");
                record.bundle_size = build.map_or(0, |build| build.run_id);
                Ok(BuildRecords {
                    local_build: None,
                    artifacts: vec![record],
                    local_programs: Vec::new(),
                    rustc_full_version: Some(PRERELEASE_A.to_owned()),
                    provisional: false,
                })
            }) as PullFut<'static, BuildRecords>
        };
        // The listing hands the pass run 10's tag before run 9's.
        let tags = vec![
            records_tag(RUSTC, "aaaa1111", build(10)),
            records_tag(RUSTC, "aaaa1111", build(9)),
        ];
        let pass = block_on(export_pass(&tags, no_prev, pull_records, false, &rustc))
            .expect("export pass");
        assert_eq!(pass.pulled, 2);
        let slice = pass
            .slices
            .iter()
            .find(|s| s.target.as_str() == TARGET)
            .expect("slice emitted");
        let rows: Vec<_> = slice
            .index
            .rows
            .iter()
            .filter(|row| row.c_metadata.as_str() == "aaaa1111")
            .collect();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].bundle_size, 10, "run 10's row folded last");
    }

    /// A tag with no build suffix — what every build published before
    /// stow#655 — is still a records artifact: a pass that no folded set
    /// excuses from it pulls it, and it folds before every named build
    /// of its task, so the named build's row is the one that survives.
    #[test]
    fn a_tag_without_a_build_folds_before_its_tasks_named_builds() {
        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        let named = records_tag(RUSTC, "aaaa1111", build(3));
        let unnamed = named
            .strip_suffix("-3-1")
            .expect("the named tag ends in its build")
            .to_owned();
        let pull_records = |tag: &str| {
            let tag = tag.to_owned();
            Box::pin(async move {
                let build = parse_records_tag(&tag).expect("records tag").build;
                let mut record = record("aaaa1111");
                record.bundle_size = build.map_or(0, |build| build.run_id);
                Ok(BuildRecords {
                    local_build: None,
                    artifacts: vec![record],
                    local_programs: Vec::new(),
                    rustc_full_version: Some(PRERELEASE_A.to_owned()),
                    provisional: false,
                })
            }) as PullFut<'static, BuildRecords>
        };
        for full in [false, true] {
            let pass = block_on(export_pass(
                &[named.clone(), unnamed.clone()],
                no_prev,
                pull_records,
                full,
                &rustc,
            ))
            .expect("export pass");
            assert_eq!(pass.pulled, 2);
            let slice = pass
                .slices
                .iter()
                .find(|slice| slice.target.as_str() == TARGET)
                .expect("slice emitted");
            let rows: Vec<_> = slice
                .index
                .rows
                .iter()
                .filter(|row| row.c_metadata.as_str() == "aaaa1111")
                .collect();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].bundle_size, 3, "the named build folded last");
        }
    }

    /// The `pull_prev` injection's answer — the slice key and its
    /// published pair, or `None` when the folded tag is not the pass's.
    type PrevPullOut = Option<((TargetTriple, WireRustcVersion), PrevSlice)>;

    /// A records pull answering `tag` with `by_tag`'s entry — each
    /// `records-*` tag the test's registry listing names maps to the
    /// records artifact it stands for.
    fn pull_records_by_tag(
        by_tag: BTreeMap<String, Vec<ArtifactRecord>>,
    ) -> impl Fn(&str) -> PullFut<'static, BuildRecords> + Send + Sync {
        move |tag: &str| {
            let records = by_tag
                .get(tag)
                .unwrap_or_else(|| panic!("unknown records tag {tag}"))
                .clone();
            Box::pin(async move {
                Ok(BuildRecords {
                    local_build: None,
                    artifacts: records,
                    local_programs: Vec::new(),
                    rustc_full_version: Some(PRERELEASE_A.to_owned()),
                    provisional: false,
                })
            }) as PullFut<'static, BuildRecords>
        }
    }

    /// Answer the previous slice in its own channel and
    /// every other folded tag with `None`.
    fn pull_only_prev(
        index: ArtifactIndex,
        folded: BTreeSet<String>,
    ) -> impl Fn(&str) -> PullFut<'static, PrevPullOut> + Send + Sync {
        let folded_name = index.header.channel().folded_tag(
            index.header.target.as_str(),
            index.header.rustc_version.as_str(),
        );
        move |tag: &str| {
            let got = (tag == folded_name).then(|| {
                (
                    (
                        index.header.target.clone(),
                        index.header.rustc_version.clone(),
                    ),
                    previous(index.clone(), folded.clone()),
                )
            });
            Box::pin(async move { Ok(got) }) as PullFut<'static, PrevPullOut>
        }
    }

    /// No published pairs — a first-publish registry.
    fn pull_no_prev() -> impl Fn(&str) -> PullFut<'static, PrevPullOut> + Send + Sync {
        |_tag| Box::pin(async move { Ok(None) }) as PullFut<'static, PrevPullOut>
    }

    /// A second publish of the `aaaa1111` unit — the same `c_metadata`
    /// and `unit_shape`, under `deps`' dependency context. stow#657: two
    /// nodes differing only in context compile to the same unit.
    fn shared_unit_record(deps: &[&str]) -> ArtifactRecord {
        let mut record = record("aaaa1111");
        record.dependency_task_ids = deps.iter().map(|dep| (*dep).to_owned()).collect();
        record
    }

    /// The slice `export_pass` emitted for `TARGET`.
    fn target_slice(pass: &ExportPass) -> &SliceExport {
        pass.slices
            .iter()
            .find(|slice| slice.target.as_str() == TARGET)
            .expect("TARGET slice")
    }

    /// stow#657: two nodes differing only in dependency context publish
    /// the same `(c_metadata, unit_shape)` unit — the fold keeps a row
    /// for each rather than letting the second node's record replace
    /// the first's, and the emitted order sorts them by their
    /// dependency identity.
    #[test]
    fn two_nodes_publishing_one_unit_keep_a_row_each() {
        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        let left = shared_unit_record(&["dep-left"]);
        let right = shared_unit_record(&["dep-right"]);
        let tags = [
            records_tag(RUSTC, "bbbb2222", BUILD),
            records_tag(RUSTC, "cccc3333", BUILD),
        ];
        let by_tag = BTreeMap::from([
            (tags[0].clone(), vec![left.clone()]),
            (tags[1].clone(), vec![right.clone()]),
        ]);
        let pass = block_on(export_pass(
            &tags,
            pull_no_prev(),
            pull_records_by_tag(by_tag),
            false,
            &rustc,
        ))
        .expect("export pass");
        let rows = &target_slice(&pass).index.rows;
        assert_eq!(rows.len(), 2);
        let identities: Vec<_> = rows
            .iter()
            .map(|row| row.dependency_identity().expect("row digest"))
            .collect();
        assert_eq!(
            identities.iter().collect::<BTreeSet<_>>(),
            [
                left.dependency_identity().expect("record digest"),
                right.dependency_identity().expect("record digest"),
            ]
            .iter()
            .collect::<BTreeSet<_>>(),
            "both nodes keep a row"
        );
        assert!(
            identities[0] < identities[1],
            "rows of one unit order by dependency identity"
        );
    }

    /// The same fold across the pass boundary: the first node's row is
    /// already in the published slice, the second node's record arrives
    /// in this pass — the slice gains a row beside the existing one and
    /// leaves it untouched.
    #[test]
    fn a_second_nodes_row_lands_beside_the_previous_slices() {
        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        let left = shared_unit_record(&["dep-left"]);
        let right = shared_unit_record(&["dep-right"]);
        let left_row = record_to_index_row(&left);
        let right_row = record_to_index_row(&right);
        let prev = prev_index(vec![left_row.clone()], 7);
        let tags = vec![
            folded_tag(TARGET, RUSTC),
            records_tag(RUSTC, "cccc3333", BUILD),
        ];
        let by_tag = BTreeMap::from([(tags[1].clone(), vec![right])]);
        let pass = block_on(export_pass(
            &tags,
            pull_only_prev(prev, [records_tag(RUSTC, "bbbb2222", BUILD)].into()),
            pull_records_by_tag(by_tag),
            false,
            &rustc,
        ))
        .expect("export pass");
        let slice = target_slice(&pass);
        assert_eq!(slice.index.header.generation, 8);
        let rows = &slice.index.rows;
        assert_eq!(rows.len(), 2);
        assert!(rows.contains(&left_row), "the earlier row is untouched");
        assert!(rows.contains(&right_row), "the second node's row landed");
    }

    /// The membership the export reports to the scheduler covers both
    /// nodes of a shared unit — the second node's row is semantic slice
    /// membership like the first's, not a duplicate.
    #[test]
    fn semantic_rows_reports_each_node_of_a_shared_unit() {
        let left = record_to_index_row(&shared_unit_record(&["dep-left"]));
        let right = record_to_index_row(&shared_unit_record(&["dep-right"]));
        let index = prev_index(vec![left.clone(), right.clone()], 3);
        let rows = semantic_rows(&index).expect("semantic rows");
        assert_eq!(rows.len(), 2);
        let identities: BTreeSet<_> = rows
            .iter()
            .map(|row| row.dependency_identity.clone())
            .collect();
        assert!(identities.contains(&left.dependency_identity().expect("row digest")));
        assert!(identities.contains(&right.dependency_identity().expect("row digest")));
    }

    #[test]
    fn fold_row_preserves_profiles_of_a_shared_unit() {
        use stow_types::node_profile::NodeProfile;
        let dev = record_to_index_row(&shared_unit_record(&["dep-left"]));
        let mut release = dev.clone();
        release.node_profile = NodeProfile::Release;
        let mut rows = RowsByIdentity::default();
        for row in [dev.clone(), release.clone(), dev.clone()] {
            fold_row(&mut rows, row).expect("fold row");
        }
        assert_eq!(rows.values().count(), 2);
        assert!(rows.values().any(|row| row == &dev));
        assert!(rows.values().any(|row| row == &release));
    }

    /// One node's record of `aaaa1111` at `invocation`, whose bundle
    /// carries `digest`. The bundle tag names no unit shape, so every
    /// such record lands on one tag.
    fn shaped_record(
        invocation: stow_types::public_cache::UnitInvocation,
        digest: &str,
    ) -> ArtifactRecord {
        let mut record = record("aaaa1111");
        record.unit_shape.invocation = invocation;
        record.bundle_digest = format!("sha256:{digest:0>64}");
        record
    }

    #[test]
    fn shared_compiler_key_preserves_cargo_features_across_rebuilds() {
        use stow_types::public_cache::UnitInvocation::{Native, Target};
        let rustc = WireRustcVersion::parse(RUSTC).unwrap();
        let older = shaped_record(Native, "01d");
        let mut sibling = older.clone();
        sibling.features_json = FeaturesJson::canonicalize(vec!["libloaderapi".into()]).unwrap();
        let newer = shaped_record(Target, "e3");
        let index = prev_index(Vec::new(), 1);
        let owner = |r| index.row_task_id(&record_to_index_row(r)).unwrap();
        let first = records_tag(RUSTC, &owner(&older), build(1));
        let second = records_tag(RUSTC, &owner(&sibling), build(2));
        let replacement = records_tag(RUSTC, &owner(&newer), build(3));
        let records = BTreeMap::from([
            (first.clone(), vec![older.clone()]),
            (second.clone(), vec![sibling.clone()]),
            (replacement.clone(), vec![newer.clone()]),
        ]);
        let mut tags = vec![first.clone(), second.clone()];
        let pass = block_on(export_pass(
            &tags,
            pull_no_prev(),
            pull_records_by_tag(records.clone()),
            true,
            &rustc,
        ))
        .unwrap();
        let base = &target_slice(&pass).index;
        assert_eq!(
            base.rows,
            [record_to_index_row(&older), record_to_index_row(&sibling)]
        );
        assert_eq!(semantic_rows(base).unwrap().len(), 2);
        tags.extend([folded_tag(TARGET, RUSTC), replacement]);
        for full in [false, true] {
            let pass = block_on(export_pass(
                &tags,
                pull_only_prev(
                    base.clone(),
                    BTreeSet::from([first.clone(), second.clone()]),
                ),
                pull_records_by_tag(records.clone()),
                full,
                &rustc,
            ))
            .unwrap();
            let next = &target_slice(&pass).index;
            assert_eq!(
                next.rows,
                [record_to_index_row(&newer), record_to_index_row(&sibling)]
            );
            let delta = delta_slice(base, next).unwrap();
            assert_eq!(delta.added.len(), 1);
            assert_eq!(delta.retired.len(), 1);
            assert_eq!(delta.added[0].features_json, older.features_json);
            assert_eq!(delta.retired[0].features_json, older.features_json);
        }
    }

    /// A rebuild of one node that publishes its unit at another shape
    /// moves the bundle tag: within one pass, the newer build's row is
    /// the only one the slice keeps, whichever shape sorts first.
    #[test]
    fn a_newer_build_on_the_same_tag_evicts_the_older_shape_within_a_pass() {
        use stow_types::public_cache::UnitInvocation::{Native, Target};
        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        for (older, newer) in [(Target, Native), (Native, Target)] {
            let older = shaped_record(older, "01d");
            let newer = shaped_record(newer, "e3");
            let tags = vec![
                records_tag(RUSTC, "bbbb2222", build(9)),
                records_tag(RUSTC, "bbbb2222", build(10)),
            ];
            let by_tag = BTreeMap::from([
                (tags[0].clone(), vec![older]),
                (tags[1].clone(), vec![newer.clone()]),
            ]);
            let pass = block_on(export_pass(
                &tags,
                pull_no_prev(),
                pull_records_by_tag(by_tag),
                false,
                &rustc,
            ))
            .expect("export pass");
            assert_eq!(
                target_slice(&pass).index.rows,
                [record_to_index_row(&newer)]
            );
        }
    }

    /// The same eviction across the pass boundary, on the build-script
    /// list: the published slice's row on the tag leaves once a newer
    /// build of its node publishes the unit at another shape.
    #[test]
    fn a_newer_build_on_the_same_tag_evicts_the_published_shape() {
        use stow_types::public_cache::UnitInvocation::{Native, Target};
        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        let script = |invocation, digest| {
            let mut script = shaped_record(invocation, digest);
            script.artifact_kind = ArtifactKind::BuildScript;
            script.crate_types = vec![RustCrateType::Bin];
            script
        };
        let mut published = prev_index(Vec::new(), 4);
        published.build_scripts = vec![record_to_index_row(&script(Target, "01d"))];
        let newer = script(Native, "e3");
        let library = record("cccc3333");
        let owner = published
            .row_task_id(&record_to_index_row(&library))
            .unwrap();
        let tags = vec![
            folded_tag(TARGET, RUSTC),
            records_tag(RUSTC, &owner, build(10)),
        ];
        let by_tag = BTreeMap::from([(tags[1].clone(), vec![library.clone(), newer.clone()])]);
        let pass = block_on(export_pass(
            &tags,
            pull_only_prev(published, [records_tag(RUSTC, &owner, build(9))].into()),
            pull_records_by_tag(by_tag),
            false,
            &rustc,
        ))
        .expect("export pass");
        let slice = target_slice(&pass);
        assert_eq!(slice.index.rows, [record_to_index_row(&library)]);
        assert_eq!(slice.index.build_scripts, [record_to_index_row(&newer)]);
    }

    #[test]
    fn full_fold_replaces_rows_without_reusing_a_generation() {
        let rustc = WireRustcVersion::parse(RUSTC).unwrap();
        let tag = records_tag(RUSTC, "bbbb2222", build(10));
        let tags = vec![folded_tag(TARGET, RUSTC), tag.clone()];
        let old = prev_index(vec![record_to_index_row(&record("aaaa1111"))], 7);
        let new = record("bbbb2222");
        let pass = block_on(export_pass(
            &tags,
            pull_only_prev(old, BTreeSet::from([tag.clone()])),
            pull_records_by_tag(BTreeMap::from([(tag, vec![new.clone()])])),
            true,
            &rustc,
        ))
        .unwrap();
        let slice = target_slice(&pass);
        assert_eq!(slice.index.header.generation, 8);
        assert_eq!(slice.index.rows, [record_to_index_row(&new)]);
    }

    /// A `--full` pass re-pulls every build of the rustc in build order,
    /// so a superseded shape on a moved tag never survives it.
    #[test]
    fn a_full_pass_keeps_only_the_newest_row_on_a_tag() {
        use stow_types::public_cache::UnitInvocation::{Native, Target};
        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        let older = shaped_record(Target, "01d");
        let newer = shaped_record(Native, "e3");
        let tags = vec![
            folded_tag(TARGET, RUSTC),
            records_tag(RUSTC, "bbbb2222", build(10)),
            records_tag(RUSTC, "bbbb2222", build(9)),
        ];
        let by_tag = BTreeMap::from([
            (tags[1].clone(), vec![newer.clone()]),
            (tags[2].clone(), vec![older]),
        ]);
        let pass = block_on(export_pass(
            &tags,
            pull_no_prev(),
            pull_records_by_tag(by_tag),
            true,
            &rustc,
        ))
        .expect("export pass");
        assert_eq!(
            target_slice(&pass).index.rows,
            [record_to_index_row(&newer)]
        );
    }

    /// One bundle published at both invocation spellings: every row
    /// carrying the digest the tag names stays, within a pass and on
    /// top of the published slice, and a newer digest evicts them all.
    #[test]
    fn rows_sharing_the_bundles_digest_stay_side_by_side() {
        use stow_types::public_cache::UnitInvocation::{Native, Target};
        let native = record_to_index_row(&shaped_record(Native, "b0"));
        let target = record_to_index_row(&shaped_record(Target, "b0"));
        let mut rows = RowsByIdentity::default();
        for row in [
            native.clone(),
            target.clone(),
            native.clone(),
            target.clone(),
        ] {
            fold_row(&mut rows, row).expect("fold row");
        }
        assert_eq!(rows.values().count(), 2);
        assert!(rows.values().any(|row| row == &native));
        assert!(rows.values().any(|row| row == &target));

        let newer = record_to_index_row(&shaped_record(Native, "e3"));
        fold_row(&mut rows, newer.clone()).expect("fold row");
        assert_eq!(rows.into_values().collect::<Vec<_>>(), [newer]);
    }

    /// The published slice's two shapes of one bundle survive a pass
    /// that folds them again from a re-pulled build of the same bundle.
    #[test]
    fn a_published_bundles_shapes_stay_across_the_pass_boundary() {
        use stow_types::public_cache::UnitInvocation::{Native, Target};
        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        let native = shaped_record(Native, "b0");
        let target = shaped_record(Target, "b0");
        let published = prev_index(
            vec![record_to_index_row(&native), record_to_index_row(&target)],
            4,
        );
        let tags = vec![
            folded_tag(TARGET, RUSTC),
            records_tag(RUSTC, "bbbb2222", build(10)),
        ];
        let by_tag = BTreeMap::from([(tags[1].clone(), vec![native.clone()])]);
        let pass = block_on(export_pass(
            &tags,
            pull_only_prev(published, [records_tag(RUSTC, "bbbb2222", build(9))].into()),
            pull_records_by_tag(by_tag),
            false,
            &rustc,
        ))
        .expect("export pass");
        let rows = &target_slice(&pass).index.rows;
        assert_eq!(rows.len(), 2);
        assert!(rows.contains(&record_to_index_row(&native)));
        assert!(rows.contains(&record_to_index_row(&target)));
    }

    /// Eviction follows the tag: one node's units at two shapes under
    /// distinct bundle tags both stay.
    #[test]
    fn rows_on_distinct_tags_stay_side_by_side() {
        use stow_types::public_cache::UnitInvocation::{Native, Target};
        let first = record_to_index_row(&shaped_record(Target, "01d"));
        // The kind suffix makes it another tag: `…-aaaa1111-dy`.
        let mut second = record_to_index_row(&shaped_record(Native, "e3"));
        second.artifact_kind = ArtifactKind::Dylib;
        let mut rows = RowsByIdentity::default();
        for row in [first.clone(), second.clone()] {
            fold_row(&mut rows, row).expect("fold row");
        }
        assert_eq!(rows.values().count(), 2);
        assert!(rows.values().any(|row| row == &first));
        assert!(rows.values().any(|row| row == &second));
    }

    #[tokio::test]
    async fn published_script_requires_the_complete_signed_identity() {
        use stow_types::public_cache::{ExplicitSpelling, UnitKind};
        use stow_types::task_graph::{ResolvedTaskGraph, ResolvedTaskNode};
        let linked = record_to_index_row(&record("1234"));
        let mut unlinked = linked.clone();
        unlinked.unit_shape.kind = UnitKind::Unlinked;
        let mut release = linked.clone();
        let mut release_unlinked = unlinked.clone();
        release.node_profile = stow_types::node_profile::NodeProfile::Release;
        release_unlinked.node_profile = release.node_profile.clone();
        let mut index = prev_index(vec![linked, unlinked, release, release_unlinked], 3);
        let graph = |row| {
            ResolvedTaskGraph::resolve(vec![ResolvedTaskNode {
                identity: index.row_node(row),
                explicit_spelling: ExplicitSpelling::KeysAsNative,
                dependencies: Vec::new(),
            }])
            .unwrap()
        };
        let dev = graph(&index.rows[0]);
        let release = graph(&index.rows[2]);
        let version = index.header.rustc_version.clone();
        let target = index.header.target.clone();
        let verify = async |slice: &ArtifactIndex| {
            let mut batch = ScriptRequirements::new(&version);
            for graph in [&dev, &release, &dev] {
                assert_eq!(batch.add(graph).unwrap(), BTreeSet::from([target.clone()]));
            }
            assert_eq!(batch.required.len(), 1);
            let source = FakeHistory::chain(vec![slice.clone()]);
            batch.verify_with(&source).await
        };
        assert_eq!(
            verify(&index).await.unwrap(),
            BTreeMap::from([(target.clone(), index.header.generation)])
        );
        index.header.target = TargetTriple::parse("aarch64-apple-darwin").unwrap();
        assert!(verify(&index).await.is_err());
        index.header.target = target.clone();
        index.header.rustc_version = WireRustcVersion::parse("1.89.0").unwrap();
        assert!(verify(&index).await.is_err());
        index.header.rustc_version = version.clone();
        index.header.provisional = true;
        assert!(verify(&index).await.is_err());
        index.header.provisional = false;
        let owner = dev.task_id(0).unwrap();
        index
            .outputs
            .missing
            .entry(owner.to_owned())
            .or_default()
            .insert(
                "script".into(),
                stow_types::index::TaskOutput {
                    bundle_digest: index.rows[0].bundle_digest.clone(),
                    invocation: index.rows[0].unit_shape.invocation,
                },
            );
        assert!(verify(&index).await.is_err());
        index.outputs.missing.clear();
        index.rows[0].dependency_task_ids.push("different".into());
        assert!(verify(&index).await.is_err());
        index.rows[0].dependency_task_ids.clear();
        assert!(verify(&index).await.is_ok());
        index.rows.pop();
        assert!(verify(&index).await.is_err());
    }

    #[test]
    fn semantic_rows_preserves_each_profile() {
        use stow_types::node_profile::NodeProfile;
        let dev = record_to_index_row(&shared_unit_record(&["dep-left"]));
        let mut release = dev.clone();
        release.node_profile = NodeProfile::Release;
        let rows =
            semantic_rows(&prev_index(vec![dev.clone(), release, dev], 3)).expect("semantic rows");
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows.iter()
                .map(|row| row.node_profile.clone())
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([NodeProfile::Dev, NodeProfile::Release]),
        );
    }

    #[tokio::test]
    async fn slice_report_tracks_profile_additions_and_retirements() {
        use stow_types::node_profile::NodeProfile;
        let dir = tempfile::tempdir().expect("report fixture dir");
        let file = dir.path().join(index_tag(TARGET, RUSTC));
        let dev = record_to_index_row(&shared_unit_record(&["dep-left"]));
        let mut release = dev.clone();
        release.node_profile = NodeProfile::Release;
        for retain_dev in [true, false] {
            let current = if retain_dev {
                vec![dev.clone(), release.clone()]
            } else {
                vec![release.clone()]
            };
            std::fs::write(
                &file,
                stow_shim::encode_index(&prev_index(current, 3)).expect("encode index"),
            )
            .expect("write index");
            std::fs::write(
                prev_path(&file),
                stow_shim::encode_index(&prev_index(vec![dev.clone()], 2)).expect("encode prev"),
            )
            .expect("write previous index");
            let (report, _) = slice_report_for(&file, false)
                .await
                .expect("delta report")
                .expect("the slice moved");
            assert_eq!(report.base_generation, Some(2));
            assert_eq!(report.added.len(), 1);
            assert_eq!(report.added[0].node_profile, NodeProfile::Release);
            assert_eq!(report.retired.len(), usize::from(!retain_dev));
            if !retain_dev {
                assert_eq!(report.retired[0].node_profile, NodeProfile::Dev);
            }
        }
    }

    /// The publish delta already diffs on the dependency identity: a
    /// pass that adds a second node's row for a unit the slice already
    /// serves under another context reports exactly that row as added
    /// and retires nothing.
    #[test]
    fn a_second_nodes_row_reports_as_a_pure_addition() {
        let left = record_to_index_row(&shared_unit_record(&["dep-left"]));
        let right = record_to_index_row(&shared_unit_record(&["dep-right"]));
        let right_identity = right.dependency_identity().expect("row digest");
        let previous = semantic_rows(&prev_index(vec![left.clone()], 7)).expect("semantic rows");
        let current = semantic_rows(&prev_index(vec![left, right], 8)).expect("semantic rows");
        assert_eq!(previous.len(), 1);
        assert_eq!(current.len(), 2);
        let current_keys: std::collections::BTreeSet<_> = current.iter().map(row_key).collect();
        let previous_keys: std::collections::BTreeSet<_> = previous.iter().map(row_key).collect();
        let added: Vec<_> = current
            .iter()
            .filter(|row| !previous_keys.contains(&row_key(row)))
            .collect();
        assert!(
            !previous
                .iter()
                .any(|row| !current_keys.contains(&row_key(row))),
            "nothing is retired"
        );
        assert_eq!(added.len(), 1);
        assert_eq!(added[0].dependency_identity, right_identity);
    }

    /// A path whose `.prev` sidecar provably does not exist.
    fn no_sidecar_file() -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "stow-index-report-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ))
    }

    #[test]
    fn a_first_publish_without_a_prev_sends_the_full_report() {
        let file = no_sidecar_file();
        let prev = block_on(read_prev_sidecar(&file, &prev_index(Vec::new(), 1).header))
            .expect("first publish");
        assert!(prev.is_none());
    }

    #[test]
    fn a_missing_prev_after_the_first_publish_is_an_error() {
        let file = no_sidecar_file();
        let error = block_on(read_prev_sidecar(&file, &prev_index(Vec::new(), 7).header))
            .expect_err("must fail");
        let message = error.to_string();
        assert!(
            message.contains(&prev_path(&file).display().to_string())
                && message.contains("generation 7"),
            "error names the file and generation: {message}"
        );
    }

    /// The signature binds the canonical `ghcr.io/<repository>:<tag>`,
    /// not whichever transport base the pull came through: a payload
    /// signed for GHCR verifies against the canonical reference and is
    /// rejected against the localhost mock's pull reference — the split
    /// `verify_artifact` makes.
    #[test]
    fn the_signature_binds_the_canonical_reference_not_the_transport() {
        let tag = records_tag(RUSTC, "aaaa1111", BUILD);
        let digest = "sha256:deadbeef";
        let payload = serde_json::to_vec(&serde_json::json!({
            "critical": {
                "type": "cosign container image signature",
                "image": { "docker-manifest-digest": digest },
                "identity": { "docker-reference": format!("{REFERENCE_BASE}:{tag}") },
            }
        }))
        .expect("payload");

        // What `verify_artifact` feeds `verify_material`.
        stow_oci::verify::verify_payload_identity(
            &payload,
            &format!("{REFERENCE_BASE}:{tag}"),
            digest,
        )
        .expect("canonical reference verifies");

        // The transport pull reference the signature materials fetch
        // through — the value verification compared before the fix.
        let transport = format!("127.0.0.1:28123/water-rs/stow-cache-v2-1.88.0:{tag}");
        assert!(stow_oci::verify::verify_payload_identity(&payload, &transport, digest).is_err());
    }

    /// The file pair a delta report reads: the emitted slice at
    /// generation 3 and its `.prev` sidecar at generation 2. The
    /// `dep-right` row is the delta's only addition — the two rows
    /// share a unit and differ in dependency context (stow#657), so the
    /// semantic report keeps both.
    fn report_fixture() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().expect("report fixture dir");
        let file = dir.path().join(index_tag(TARGET, RUSTC));
        let left = record_to_index_row(&shared_unit_record(&["dep-left"]));
        let right = record_to_index_row(&shared_unit_record(&["dep-right"]));
        std::fs::write(
            &file,
            stow_shim::encode_index(&prev_index(vec![left.clone(), right], 3))
                .expect("encode index"),
        )
        .expect("write index file");
        std::fs::write(
            prev_path(&file),
            stow_shim::encode_index(&prev_index(vec![left], 2)).expect("encode prev"),
        )
        .expect("write prev sidecar");
        (dir, file)
    }

    /// The one slice inside the report body a captured request
    /// carried — the tests post single-file reports.
    fn posted_report(request: &crate::test_server::CapturedRequest) -> serde_json::Value {
        let body: serde_json::Value =
            serde_json::from_slice(&request.body).expect("the report posts JSON");
        let slices = body["slices"].as_array().expect("a slices array");
        assert_eq!(slices.len(), 1, "a single-file report carries one slice");
        slices[0].clone()
    }

    /// A slice's published history held in memory: each manifest under
    /// a digest naming its generation, linked to the one below it.
    struct FakeHistory {
        live: Option<String>,
        manifests: BTreeMap<String, (ArtifactIndex, Option<String>)>,
    }

    impl FakeHistory {
        /// `indexes`, oldest first, each linked to the one before it;
        /// the last is live.
        fn chain(indexes: Vec<ArtifactIndex>) -> Self {
            let mut manifests = BTreeMap::new();
            let mut previous: Option<String> = None;
            for index in indexes {
                let digest = format!("sha256:{:064}", manifests.len());
                manifests.insert(digest.clone(), (index, previous.replace(digest)));
            }
            Self {
                live: previous,
                manifests,
            }
        }

        fn manifest(&self, digest: &str) -> SliceManifest {
            let (index, previous) = self.manifests[digest].clone();
            SliceManifest { index, previous }
        }

        fn live_manifest(&self) -> SliceManifest {
            self.manifest(self.live.as_deref().expect("a live manifest"))
        }
    }

    impl SliceHistory for FakeHistory {
        fn live(
            &self,
            _target: &TargetTriple,
            _rustc_version: &WireRustcVersion,
        ) -> impl Future<Output = stow_types::error::Result<Option<SliceManifest>>> + Send {
            std::future::ready(Ok(self.live.as_deref().map(|digest| self.manifest(digest))))
        }

        fn linked(
            &self,
            _target: &TargetTriple,
            _rustc_version: &WireRustcVersion,
            manifest_digest: &str,
        ) -> impl Future<Output = stow_types::error::Result<SliceManifest>> + Send {
            std::future::ready(Ok(self.manifest(manifest_digest)))
        }
    }

    /// The registry connection a report that never needs a replay is
    /// handed: reaching it fails the test.
    fn no_history(
        _rustc: WireRustcVersion,
        _channel: IndexChannel,
    ) -> PullFut<'static, FakeHistory> {
        panic!("the report needed no replay")
    }

    /// The registry connection a replaying report is handed: the
    /// fixture slice's history from generation 1 to the file's 3.
    fn history_to_generation_3(
        _rustc: WireRustcVersion,
        _channel: IndexChannel,
    ) -> PullFut<'static, FakeHistory> {
        Box::pin(async {
            Ok(FakeHistory::chain(vec![
                prev_index(Vec::new(), 1),
                prev_index(vec![row("dep-left")], 2),
                prev_index(vec![row("dep-left"), row("dep-right")], 3),
            ]))
        })
    }

    fn row(dep: &str) -> ArtifactIndexRow {
        record_to_index_row(&shared_unit_record(&[dep]))
    }

    const fn held(generation: i64) -> HeldSlice {
        HeldSlice {
            generation,
            staged: None,
        }
    }

    /// `GET /api/v1/admin/status` holding the fixture slice at
    /// generation 1.
    const STATUS_AT_GENERATION_1: &str = r#"{"pending_miss":0,"pending_human":0,"ready":0,
        "in_flight":[],"targets":[],"dispatch_frozen":false,
        "index_slices":[{"target":"x86_64-unknown-linux-gnu","rustc_version":"1.88.0",
            "generation":1,"staged_generation":null}],
        "memory":{"resident_bytes":0,"normal_line_bytes":0,"small_line_bytes":0,
            "wasm_linear_bytes":null,"backlog_entries":0,"backlog_bytes":0}}"#;

    /// stow#1581: a delta report refused with the scheduler's 409 — it
    /// holds generation 1, not the base 2 the export extended — replays
    /// the slice from generation 1 along its published history: one
    /// delta per generation it lacks, never the slice's full membership.
    #[tokio::test]
    async fn a_conflicted_delta_replays_from_the_held_generation() {
        let server = crate::test_server::Loopback::start(vec![
            crate::test_server::Step::Respond {
                status: 409,
                retry_after: None,
                body: r#"{"error":"slice report base generation 2 conflicts with the live generation 1"}"#,
            },
            crate::test_server::Step::Respond {
                status: 200,
                retry_after: None,
                body: STATUS_AT_GENERATION_1,
            },
            crate::test_server::Step::Respond {
                status: 200,
                retry_after: None,
                body: r#"{"ok":true}"#,
            },
            crate::test_server::Step::Respond {
                status: 200,
                retry_after: None,
                body: r#"{"ok":true}"#,
            },
        ])
        .await;
        let (_dir, file) = report_fixture();
        index_report(
            &Edge::for_test(server.url.clone()),
            IndexReportArgs {
                file: vec![file],
                full: false,
            },
            &history_to_generation_3,
        )
        .await
        .expect("the replayed report succeeds");
        let requests = server.join().await;
        assert_eq!(requests.len(), 4, "the delta, the status, then two replays");
        assert_eq!(requests[1].head.uri.path(), "/api/v1/admin/status");
        for (request, base) in requests[2..].iter().zip([1, 2]) {
            let replay = posted_report(request);
            assert_eq!(replay["base_generation"], base);
            assert_eq!(replay["generation"], base + 1);
            assert_eq!(replay["added"].as_array().expect("added rows").len(), 1);
        }
    }

    /// A full report over the edge's request limit posts as consecutive
    /// bodies, each under it: the slice's parts arrive in order with one
    /// generation and part count, and together carry every row once.
    #[tokio::test]
    async fn a_full_report_over_the_body_limit_posts_in_parts() {
        let dir = tempfile::tempdir().expect("report dir");
        let file = dir.path().join(index_tag(TARGET, RUSTC));
        let rows: Vec<_> = (0..12_000)
            .map(|i| record_to_index_row(&shared_unit_record(&[&format!("dep-{i}")])))
            .collect();
        std::fs::write(
            &file,
            stow_shim::encode_index(&prev_index(rows, 7)).expect("encode index"),
        )
        .expect("write index file");
        let server = crate::test_server::Loopback::start(Vec::new()).await;
        index_report(
            &Edge::for_test(server.url.clone()),
            IndexReportArgs {
                file: vec![file],
                full: true,
            },
            &no_history,
        )
        .await
        .expect("the parts post");
        let requests = server.join().await;
        assert!(requests.len() > 1, "the report needs several bodies");
        let mut identities = BTreeSet::new();
        for (at, request) in requests.iter().enumerate() {
            assert!(request.body.len() <= stow_types::api::REQUEST_BODY_LIMIT_BYTES);
            let slice = posted_report(request);
            assert_eq!(slice["part"], at);
            assert_eq!(slice["parts"], requests.len());
            assert_eq!(slice["generation"], 7);
            assert!(slice.get("base_generation").is_none());
            for row in slice["added"].as_array().expect("added rows") {
                assert!(identities.insert(row["dependency_identity"].to_string()));
            }
        }
        assert_eq!(identities.len(), 12_000);
    }

    /// A body over the edge's limit fails on the client naming the
    /// route and the size, and nothing is sent.
    #[tokio::test]
    async fn a_body_over_the_edge_limit_is_refused_before_sending() {
        let server = crate::test_server::Loopback::start(Vec::new()).await;
        let edge = Edge::for_test(server.url.clone());
        let body = "x".repeat(stow_types::api::REQUEST_BODY_LIMIT_BYTES);
        let error = edge
            .post_json::<_, serde_json::Value>("/api/v1/admin/index/published", &body)
            .await
            .expect_err("an oversized body");
        let message = error.to_string();
        assert!(
            message.contains("/api/v1/admin/index/published"),
            "{message}"
        );
        assert!(
            message.contains(&format!("{}-byte body", body.len() + 2)),
            "{message}"
        );
        assert!(server.join().await.is_empty(), "nothing was sent");
    }

    /// A replay refused the same way stays an error — the recovery
    /// itself failed, and no further request goes out.
    #[tokio::test]
    async fn a_conflicted_replay_is_an_error() {
        let server = crate::test_server::Loopback::start(vec![
            crate::test_server::Step::Respond {
                status: 409,
                retry_after: None,
                body: r#"{"error":"slice report base generation 2 conflicts with the live generation 1"}"#,
            },
            crate::test_server::Step::Respond {
                status: 200,
                retry_after: None,
                body: STATUS_AT_GENERATION_1,
            },
            crate::test_server::Step::Respond {
                status: 409,
                retry_after: None,
                body: r#"{"error":"slice report still conflicts"}"#,
            },
        ])
        .await;
        let (_dir, file) = report_fixture();
        index_report(
            &Edge::for_test(server.url.clone()),
            IndexReportArgs {
                file: vec![file],
                full: false,
            },
            &history_to_generation_3,
        )
        .await
        .expect_err("a refused replay is an error");
        let requests = server.join().await;
        assert_eq!(requests.len(), 3, "the delta, the status, one replay");
    }

    /// An export whose slice gained only folded marks keeps the
    /// published header, and its report sends nothing for the slice:
    /// the publish leaves the tag in place, and the scheduler holds it.
    #[tokio::test]
    async fn an_unchanged_slice_reports_nothing() {
        let dir = tempfile::tempdir().expect("report dir");
        let file = dir.path().join(index_tag(TARGET, RUSTC));
        let index =
            stow_shim::encode_index(&prev_index(vec![row("dep-left")], 2)).expect("encode index");
        std::fs::write(&file, &index).expect("write index file");
        std::fs::write(prev_path(&file), &index).expect("write prev sidecar");
        assert!(
            slice_report_for(&file, false)
                .await
                .expect("the report reads")
                .is_none()
        );
        let server = crate::test_server::Loopback::start(Vec::new()).await;
        index_report(
            &Edge::for_test(server.url.clone()),
            IndexReportArgs {
                file: vec![file],
                full: false,
            },
            &no_history,
        )
        .await
        .expect("nothing to report");
        assert!(server.join().await.is_empty(), "nothing was posted");
    }

    /// A delta refused with anything but the generation conflict —
    /// here a plain 400 — is an error with no resync at all.
    #[tokio::test]
    async fn a_delta_refused_without_conflict_is_an_error() {
        let server = crate::test_server::Loopback::start(vec![crate::test_server::Step::Respond {
            status: 400,
            retry_after: None,
            body: r#"{"error":"malformed report"}"#,
        }])
        .await;
        let (_dir, file) = report_fixture();
        index_report(
            &Edge::for_test(server.url.clone()),
            IndexReportArgs {
                file: vec![file],
                full: false,
            },
            &no_history,
        )
        .await
        .expect_err("a non-conflict refusal is an error");
        let requests = server.join().await;
        assert_eq!(requests.len(), 1, "no resync follows a non-409 refusal");
    }

    /// stow#1049: a publish that died between the index and folded
    /// tags leaves an index with no folded companion. The next export
    /// extends it with an empty folded set — every record refolds onto
    /// the published rows — instead of refusing the state.
    #[test]
    fn an_index_without_its_folded_companion_is_extended() {
        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        let published = record("aaaa1111");
        let new = record("bbbb2222");
        let prev = prev_index(vec![record_to_index_row(&published)], 4);
        let tags = vec![
            index_tag(TARGET, RUSTC),
            records_tag(RUSTC, "aaaa1111", BUILD),
            records_tag(RUSTC, "bbbb2222", BUILD),
        ];
        let by_tag = BTreeMap::from([
            (tags[1].clone(), vec![published]),
            (tags[2].clone(), vec![new]),
        ]);
        let pass = block_on(export_pass(
            &tags,
            pull_only_prev(prev, BTreeSet::new()),
            pull_records_by_tag(by_tag),
            false,
            &rustc,
        ))
        .expect("the orphaned index is extended");
        assert_eq!(pass.pulled, 2, "an empty folded set refolds every record");
        let slice = target_slice(&pass);
        assert_eq!(slice.index.header.generation, 5);
        assert_eq!(slice.index.rows.len(), 2);
        assert_eq!(slice.folded.len(), 2, "the next publish writes the pair");
    }

    /// A pass that folds only records the slice already serves adds
    /// folded marks and no content: the slice keeps its published
    /// header, so the generation it reports is the one its tag carries.
    #[test]
    fn a_pass_that_adds_no_content_keeps_the_published_generation() {
        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        let published = record("aaaa1111");
        let prev = prev_index(vec![record_to_index_row(&published)], 4);
        let tags = vec![
            index_tag(TARGET, RUSTC),
            records_tag(RUSTC, "aaaa1111", BUILD),
        ];
        let by_tag = BTreeMap::from([(tags[1].clone(), vec![published])]);
        let pass = block_on(export_pass(
            &tags,
            pull_only_prev(prev.clone(), BTreeSet::new()),
            pull_records_by_tag(by_tag),
            false,
            &rustc,
        ))
        .expect("the pass");
        let slice = target_slice(&pass);
        assert_eq!(slice.index.header, prev.header);
        assert_eq!(slice.folded.len(), 1, "the mark is still published");
    }

    /// stow#1049: a report that failed after its slices went live is
    /// retried by the next run, and stow#1581: what the scheduler lacks
    /// is replayed from the generation it holds, one delta per
    /// generation, never as the slice's full membership; a slice it
    /// holds is left alone.
    #[test]
    fn the_reconcile_replays_only_what_the_scheduler_lacks() {
        let history = FakeHistory::chain(vec![
            prev_index(vec![row("a")], 1),
            prev_index(vec![row("a"), row("b")], 2),
            prev_index(vec![row("b"), row("c")], 3),
            prev_index(vec![row("b"), row("c"), row("d")], 4),
        ]);
        let replay = |held| {
            block_on(recovery_reports(&history, history.live_manifest(), held))
                .expect("the history holds the base")
        };
        // The lost report of generation 4, and of 3 and 4.
        let lost = replay(Some(held(3)));
        assert_eq!(lost.len(), 1);
        assert_eq!((lost[0].base_generation, lost[0].generation), (Some(3), 4));
        assert_eq!((lost[0].added.len(), lost[0].retired.len()), (1, 0));
        let two = replay(Some(held(2)));
        assert_eq!(
            two.iter()
                .map(|report| (report.base_generation, report.generation))
                .collect::<Vec<_>>(),
            [(Some(2), 3), (Some(3), 4)]
        );
        assert_eq!((two[0].added.len(), two[0].retired.len()), (1, 1));
        // Held at the live generation: nothing to send.
        assert_eq!(
            replay(Some(held(4))),
            [] as [stow_types::api::PublishedSlice; 0]
        );
        // An interrupted staged report behind the live generation
        // recovers by replaying the delta from the held generation —
        // part 0 supersedes the staged state instead of re-sending the
        // whole slice (stow#1614).
        let interrupted = replay(Some(HeldSlice {
            generation: 3,
            staged: Some(4),
        }));
        assert_eq!(interrupted.len(), 1);
        assert_eq!(
            (interrupted[0].base_generation, interrupted[0].generation),
            (Some(3), 4)
        );
        assert_eq!(
            (interrupted[0].added.len(), interrupted[0].retired.len()),
            (1, 0)
        );
        // No base — a scheduler holding nothing, or an incomplete full
        // resync staged at the live generation itself — takes the live
        // slice in full.
        for no_base in [
            None,
            Some(HeldSlice {
                generation: 4,
                staged: Some(4),
            }),
        ] {
            let full = replay(no_base);
            assert_eq!(full.len(), 1);
            assert_eq!((full[0].base_generation, full[0].generation), (None, 4));
            assert_eq!(full[0].added.len(), 3);
        }
    }

    /// stow#1614: a delta over `SLICE_REPORT_PART_BYTES` stays a delta
    /// rather than degrading into a full slice report.
    #[test]
    fn a_delta_over_one_part_stays_a_delta() {
        let base_rows: Vec<_> = (0..10).map(|i| row(&format!("base-{i:04}"))).collect();
        let mut next_rows = base_rows.clone();
        next_rows.extend((0..3_500).map(|i| row(&format!("added-crate-{i:05}"))));
        let prev = prev_index(base_rows, 292);
        let live = prev_index(next_rows, 293);
        let delta = delta_slice(&prev, &live).expect("delta");
        assert!(
            stow_types::api::json_len(&delta).expect("len")
                > stow_types::api::SLICE_REPORT_PART_BYTES,
            "fixture delta exceeds one part"
        );
        assert_eq!(delta.base_generation, Some(292));
        assert_eq!(delta.generation, 293);
        assert_eq!(delta.added.len(), 3_500);
        let bodies = stow_types::api::PublishedRunReport::into_bodies(
            vec![delta],
            stow_types::api::SLICE_REPORT_PART_BYTES,
            stow_types::api::REQUEST_BODY_LIMIT_BYTES,
        )
        .expect("split bodies");
        assert!(bodies.len() > 1);
        assert!(
            bodies
                .iter()
                .flat_map(|body| &body.slices)
                .all(|part| part.base_generation == Some(292))
        );
    }

    #[test]
    fn a_recovered_slice_cannot_alias_the_held_first_generation() {
        let mut root = prev_index(vec![row("b")], 1);
        root.header.generated_at = "2026-12-14T15:00:01.123456Z".to_owned();
        let generation = super::recovery_generation(&root.header.generated_at).unwrap();
        root.header.generation = generation;
        let history = FakeHistory::chain(vec![root, prev_index(vec![row("c")], generation + 1)]);
        let replay = block_on(recovery_reports(
            &history,
            history.live_manifest(),
            Some(held(1)),
        ))
        .unwrap();
        assert_eq!(replay.len(), 2);
        assert_eq!(replay[0].base_generation, None);
        assert_eq!(replay[0].generation, generation);
        assert_eq!(replay[1].base_generation, Some(generation));
    }

    /// A first publish at generation 1 links the manifest it
    /// replaced: a scheduler holding a generation from before it replays
    /// from that publish's own full report, then the deltas above it.
    #[test]
    fn the_replay_starts_at_a_full_publish_after_the_held_generation() {
        let history = FakeHistory::chain(vec![
            prev_index(vec![row("a")], 4),
            prev_index(vec![row("a"), row("b")], 5),
            prev_index(vec![row("b")], 1),
            prev_index(vec![row("b"), row("c")], 2),
        ]);
        let replay = block_on(recovery_reports(
            &history,
            history.live_manifest(),
            Some(held(5)),
        ))
        .expect("the replay");
        assert_eq!(
            replay
                .iter()
                .map(|report| (report.base_generation, report.generation))
                .collect::<Vec<_>>(),
            [(None, 1), (Some(1), 2)]
        );
    }

    /// A history that does not reach the held generation — a manifest
    /// above it links no predecessor, or a link skips a generation — is
    /// an error naming the slice, never a silent full report.
    #[test]
    fn a_history_without_the_held_base_is_an_error() {
        let mut history = FakeHistory::chain(vec![
            prev_index(vec![row("a")], 2),
            prev_index(vec![row("a"), row("b")], 3),
        ]);
        let unlinked = FakeHistory {
            live: history.live.clone(),
            manifests: history
                .manifests
                .iter()
                .map(|(digest, (index, _))| (digest.clone(), (index.clone(), None)))
                .collect(),
        };
        let error = block_on(recovery_reports(
            &unlinked,
            unlinked.live_manifest(),
            Some(held(2)),
        ))
        .expect_err("no link down to generation 2");
        let message = error.to_string();
        assert!(
            message.contains(TARGET) && message.contains("`full`"),
            "{message}"
        );
        // Generation 3 linking generation 1 skips the held generation 2.
        let oldest = history.manifests.keys().next().expect("a manifest").clone();
        history
            .manifests
            .get_mut(&oldest)
            .expect("oldest")
            .0
            .header
            .generation = 1;
        let error = block_on(recovery_reports(
            &history,
            history.live_manifest(),
            Some(held(2)),
        ))
        .expect_err("a skipped generation");
        assert!(error.to_string().contains("not 2"), "{error}");
    }

    /// The join resolves a leaderboard digest to its crate identity
    /// through a fixture slice's row and leaves a digest no slice
    /// carries marked unresolved (stow#889).
    #[test]
    fn join_leaderboard_resolves_digests_through_slice_rows() {
        let index = prev_index(vec![record_to_index_row(&record("ab12"))], 1);
        let digest = index.rows[0].bundle_digest.clone();
        let joined = join_leaderboard(
            vec![
                DigestLeaderboardRow {
                    name: digest,
                    hits: 30.0,
                },
                DigestLeaderboardRow {
                    name: "sha256:unpublished".to_owned(),
                    hits: 20.0,
                },
            ],
            &[index],
        );
        assert_eq!(joined.len(), 2);
        let identity = joined[0].identity.as_ref().expect("resolved identity");
        assert_eq!(identity.crate_name, "serde");
        assert_eq!(identity.version, "1.0.0");
        assert_eq!(identity.target, TARGET);
        assert_eq!(identity.rustc_version, RUSTC);
        assert_eq!(joined[0].hits, 30.0);
        assert!(joined[1].identity.is_none());
        assert_eq!(joined[1].hits, 20.0);
    }

    /// The scripted answers of one anonymous probe: the challenge, the
    /// token and the tag listing.
    fn probe_steps(
        base: &str,
        token: crate::test_server::Step,
        tags: crate::test_server::Step,
    ) -> Vec<crate::test_server::Step> {
        use crate::test_server::Step;
        vec![
            Step::RespondWith {
                status: 401,
                retry_after: None,
                headers: vec![(
                    "www-authenticate".to_owned(),
                    format!("Bearer realm=\"{base}/token\",service=\"mock-registry\""),
                )],
                body: "",
            },
            token,
            tags,
        ]
    }

    fn respond(status: u16, body: &'static str) -> crate::test_server::Step {
        crate::test_server::Step::Respond {
            status,
            retry_after: None,
            body,
        }
    }

    const TOKEN: &str = r#"{"token":"t"}"#;
    const NAME_UNKNOWN: &str =
        r#"{"errors":[{"code":"NAME_UNKNOWN","message":"repository name not known"}]}"#;
    const DENIED: &str =
        r#"{"errors":[{"code":"DENIED","message":"requested access to the resource is denied"}]}"#;

    async fn probe(
        script: impl FnOnce(&str) -> Vec<crate::test_server::Step>,
        rustcs: &[&str],
    ) -> stow_types::error::Result<Vec<String>> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let server = crate::test_server::Loopback::start_on(listener, url.clone(), script(&url));
        let base = stow_oci::RegistryBase::parse(&url).expect("registry base");
        let http = stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT)
            .await
            .expect("registry http");
        let candidates = rustcs
            .iter()
            .map(|rustc| WireRustcVersion::parse(*rustc).expect("rustc"))
            .collect();
        // One in flight: the scripted server answers in arrival order.
        let result = probe_published(&base, &http, candidates, 1).await;
        let requests = server.join().await;
        if let Ok(published) = &result {
            // A package costs its token mint and one tag listing.
            assert!(requests.len() >= 2 * rustcs.len() || published.is_empty());
        }
        result.map(|published| published.iter().map(ToString::to_string).collect())
    }

    /// Present packages publish; a `403`/`DENIED` (GHCR's answer for an
    /// unpublished repository), a `404`/`NAME_UNKNOWN` and an empty tag
    /// list do not.
    #[test]
    fn probe_published_keeps_only_packages_holding_tags() {
        let published = block_on(probe(
            |base| {
                let mut steps = probe_steps(
                    base,
                    respond(200, TOKEN),
                    respond(200, r#"{"tags":["index.x86_64-unknown-linux-gnu.1.98.0"]}"#),
                );
                steps.extend(probe_steps(
                    base,
                    respond(200, TOKEN),
                    respond(404, NAME_UNKNOWN),
                ));
                // The token exchange is refused: the listing is never asked.
                steps.extend(
                    probe_steps(base, respond(403, DENIED), respond(200, TOKEN))
                        .into_iter()
                        .take(2),
                );
                steps.extend(probe_steps(
                    base,
                    respond(200, TOKEN),
                    respond(
                        200,
                        r#"{"name":"water-rs/stow-cache-v2-1.101.0","tags":null}"#,
                    ),
                ));
                steps.extend(probe_steps(
                    base,
                    respond(200, TOKEN),
                    respond(200, r#"{"tags":["records-1.99.1-a"]}"#),
                ));
                steps
            },
            &["1.98.0", "1.99.0", "1.100.0", "1.101.0", "1.99.1"],
        ))
        .expect("probe");
        assert_eq!(published, ["1.98.0", "1.99.1"]);
    }

    /// Any other refusal fails the probe, naming the package.
    #[test]
    fn probe_published_fails_on_any_other_refusal() {
        let error = block_on(probe(
            |base| {
                probe_steps(
                    base,
                    respond(200, TOKEN),
                    respond(400, r#"{"errors":[{"code":"UNSUPPORTED","message":"no"}]}"#),
                )
            },
            &["1.98.0"],
        ))
        .expect_err("a refusal is not 'unpublished'");
        assert!(
            error.to_string().contains("stow-cache-v2-1.98.0"),
            "{error}"
        );
    }

    /// stow#1393: the published slices are found by probing the
    /// `index.<target>.<rustc>` manifest of every `CI_TARGET_TRIPLES`
    /// entry, never by listing the package's tags, and a target with no
    /// published slice is skipped rather than an error.
    #[test]
    fn published_slices_probe_each_target_without_listing_tags() {
        block_on(async {
            // The session's `/v2/` challenge, answered without asking for a
            // token, then one absent manifest per target.
            let steps = std::iter::once(respond(200, "{}"))
                .chain(CI_TARGET_TRIPLES.iter().map(|_| respond(404, "")))
                .collect::<Vec<_>>();
            let server = crate::test_server::Loopback::start(steps).await;
            let base = stow_oci::RegistryBase::parse(&server.url).expect("registry base");
            let http = stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT)
                .await
                .expect("registry http");
            let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
            let repository = cache_repository(&rustc);
            let ctx = PullContext {
                session: base.session(&repository, &http),
                repository,
                trust: stow_oci::verify::Trust::MockKey(std::path::PathBuf::new()),
                channel: IndexChannel::Live,
            };
            let slices = published_slices(&ctx, &rustc).await;
            let paths = server
                .join()
                .await
                .iter()
                .map(|request| request.head.uri.path().to_owned())
                .collect::<Vec<_>>();
            let slices = slices.unwrap_or_else(|error| panic!("{error}: {paths:?}"));
            assert!(slices.is_empty(), "no target has a published slice");
            let (challenge, manifests) = paths.split_first().expect("the challenge");
            assert_eq!(challenge, "/v2/");
            // The pulls run concurrently, so their arrival order is not
            // the target order.
            let asked = manifests
                .iter()
                .map(|path| path.rsplit('/').next().expect("a path segment"))
                .collect::<std::collections::BTreeSet<_>>();
            let expected = CI_TARGET_TRIPLES
                .iter()
                .map(|target| format!("index.{target}.{RUSTC}"))
                .collect::<Vec<_>>();
            assert_eq!(manifests.len(), expected.len(), "{paths:?}");
            assert_eq!(
                asked,
                expected.iter().map(String::as_str).collect(),
                "{paths:?}"
            );
        });
    }

    fn record_for_target(
        target: &str,
        task_id: &str,
        kind: ArtifactKind,
        crate_name: &str,
    ) -> ArtifactRecord {
        let mut r = record(task_id);
        let is_script = kind == ArtifactKind::BuildScript;
        r.target = TargetTriple::parse(target).expect("target");
        r.crate_name = CrateName::parse(crate_name).expect("crate name");
        r.artifact_kind = kind;
        if is_script {
            r.crate_types = vec![RustCrateType::Bin];
            r.unit_shape.side = stow_types::public_cache::UnitSide::Host;
        }
        r
    }

    fn owner_tag(library: &ArtifactRecord) -> String {
        let mut index = prev_index(Vec::new(), 1);
        index.header.target = library.target.clone();
        let owner = index.row_task_id(&record_to_index_row(library)).unwrap();
        records_tag(RUSTC, &owner, BUILD)
    }

    fn run_recovery_export(
        stored_indexes: &BTreeMap<String, ArtifactIndex>,
        stored_folded: &BTreeMap<String, Vec<String>>,
        by_tag: &BTreeMap<String, Vec<ArtifactRecord>>,
        tags: &[String],
        rustc: &WireRustcVersion,
    ) -> (ExportPass, Vec<String>) {
        let pulled = Mutex::new(Vec::<String>::new());
        let pass = block_on(export_pass(
            tags,
            |ftag| {
                let got = stored_folded.get(ftag).map(|folded| {
                    let (target, rustc_str) = folded_tag_parts(ftag).expect("folded tag");
                    let itag = index_tag(target, rustc_str);
                    (
                        (
                            TargetTriple::parse(target).expect("target"),
                            WireRustcVersion::parse(rustc_str).expect("rustc"),
                        ),
                        previous(
                            stored_indexes[&itag].clone(),
                            folded.iter().cloned().collect(),
                        ),
                    )
                });
                Box::pin(async move { Ok(got) })
            },
            |tag| {
                pulled.lock().unwrap().push(tag.to_owned());
                let records = by_tag[tag].clone();
                Box::pin(async move {
                    Ok(BuildRecords {
                        local_build: None,
                        artifacts: records,
                        local_programs: Vec::new(),
                        rustc_full_version: Some(PRERELEASE_A.to_owned()),
                        provisional: false,
                    })
                })
            },
            false,
            rustc,
        ))
        .expect("recovery export pass");
        (pass, pulled.into_inner().unwrap())
    }

    fn prepared_from_slice(slice: &SliceExport) -> PreparedSlice {
        let index_bytes = stow_shim::encode_index(&slice.index).expect("encode index");
        let channel = slice.index.header.channel();
        let index_name = channel.index_tag(slice.target.as_str(), slice.rustc_version.as_str());
        let folded_name = channel.folded_tag(slice.target.as_str(), slice.rustc_version.as_str());
        let lookup_name = format!("{index_name}.lookup.json");
        let summary = IndexExportSummary {
            target: slice.target.as_str().to_owned(),
            rustc_version: slice.rustc_version.as_str().to_owned(),
            tag: index_name.clone(),
            folded_tag: folded_name.clone(),
            index_file: index_name.clone(),
            folded_file: folded_name.clone(),
            lookup_file: lookup_name,
            rows: slice.index.header.row_count,
            bytes: index_bytes.len(),
            sha256: sha256_digest(&index_bytes),
            content_sha256: content_sha256(&slice.index).expect("content sha"),
            provisional: channel.is_provisional(),
        };
        PreparedSlice {
            summary,
            rustc_version: slice.rustc_version.clone(),
            channel,
            index_path: std::path::PathBuf::from(index_name),
            folded_path: std::path::PathBuf::from(folded_name),
            index_bytes,
            folded: slice.folded.clone(),
        }
    }

    #[test]
    fn merge_exports_orders_host_slices_before_cross_slices() {
        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        let slices = merge_exports(
            BTreeMap::new(),
            &BTreeSet::new(),
            BTreeMap::new(),
            &BTreeMap::new(),
            &BTreeMap::new(),
            &rustc,
            ExportOptions::default(),
        )
        .expect("merge exports");
        let targets: Vec<&str> = slices.iter().map(|s| s.target.as_str()).collect();
        assert_eq!(
            targets,
            vec![
                "aarch64-apple-darwin",
                "aarch64-unknown-linux-gnu",
                "x86_64-pc-windows-msvc",
                "x86_64-unknown-linux-gnu",
                "aarch64-apple-ios",
                "aarch64-apple-ios-sim",
                "aarch64-linux-android",
                "aarch64-pc-windows-msvc",
                "wasm32-unknown-unknown",
            ]
        );
    }

    struct SimulatedPublish {
        summaries: Vec<IndexPublishSummary>,
        events: Vec<String>,
        indexes: BTreeMap<String, ArtifactIndex>,
        folded: BTreeMap<String, Vec<String>>,
    }

    fn simulate_publish(
        pass: &ExportPass,
        include_targets: &[&str],
        fail_target: &str,
    ) -> SimulatedPublish {
        let prepared: Vec<PreparedSlice> = pass
            .slices
            .iter()
            .filter(|s| include_targets.contains(&s.target.as_str()))
            .map(prepared_from_slice)
            .collect();
        let events = Mutex::new(Vec::<String>::new());
        let indexes = Mutex::new(BTreeMap::<String, ArtifactIndex>::new());
        let folded = Mutex::new(BTreeMap::<String, Vec<String>>::new());
        let summaries = block_on(publish_pass(
            &prepared,
            &pass.shared_tags,
            |slice| {
                let (target, tag) = (slice.summary.target.clone(), slice.summary.tag.clone());
                let index = ArtifactIndex::decode(&slice.index_bytes).expect("decode");
                events.lock().unwrap().push(format!("index:{target}"));
                let result = if target == fail_target {
                    Err(stow_error!("simulated failure for {fail_target}"))
                } else {
                    indexes.lock().unwrap().insert(tag, index);
                    Ok(("sha256:00".to_owned(), "published"))
                };
                Box::pin(async move { result })
            },
            |slice, filtered| {
                events
                    .lock()
                    .unwrap()
                    .push(format!("folded:{}", slice.summary.target));
                folded
                    .lock()
                    .unwrap()
                    .insert(slice.summary.folded_tag.clone(), filtered);
                Box::pin(async { Ok(()) })
            },
        ));
        SimulatedPublish {
            summaries,
            events: events.into_inner().unwrap(),
            indexes: indexes.into_inner().unwrap(),
            folded: folded.into_inner().unwrap(),
        }
    }

    /// Regression for the cross-target build-script loss incident: a
    /// cross-target crate with a `build.rs` publishes one `records-*` artifact
    /// carrying target-side `Rlib`s (`aarch64-linux-android`) and a
    /// host-side `BuildScript` (`x86_64-unknown-linux-gnu`). When the runner
    /// host slice fails in phase 1:
    /// 1. Every cross slice on that host is skipped (`skipped-host-failed`),
    ///    never published or reported without its host slice.
    /// 2. Unrelated runner families (`aarch64-apple-darwin` + `aarch64-apple-ios`)
    ///    still publish both `index.*` and `folded.*`.
    /// 3. Neither `folded.x86_64-unknown-linux-gnu` nor
    ///    `folded.aarch64-linux-android` is written, so the next export
    ///    re-pulls the shared `records-*` tag and publishes both the `Rlib`
    ///    and the `BuildScript`.
    #[test]
    fn publish_pass_gates_cross_slices_when_host_fails_and_preserves_recovery() {
        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        let (linux_host, linux_cross) = ("x86_64-unknown-linux-gnu", "aarch64-linux-android");
        let (mac_host, ios_cross) = ("aarch64-apple-darwin", "aarch64-apple-ios");
        let crc_rlib = record_for_target(linux_cross, "aaaa1111", ArtifactKind::Rlib, "crc32fast");
        let ios_rlib = record_for_target(ios_cross, "bbbb2222", ArtifactKind::Rlib, "crc32fast");
        let crc_tag = owner_tag(&crc_rlib);
        let ios_tag = owner_tag(&ios_rlib);
        let crc_script = record_for_target(
            linux_host,
            "aaaa1112",
            ArtifactKind::BuildScript,
            "crc32fast",
        );
        let by_tag = BTreeMap::from([
            (crc_tag.clone(), vec![crc_rlib.clone(), crc_script.clone()]),
            (
                ios_tag.clone(),
                vec![
                    ios_rlib,
                    record_for_target(mac_host, "bbbb2223", ArtifactKind::BuildScript, "crc32fast"),
                ],
            ),
        ]);
        let tags = vec![crc_tag.clone(), ios_tag.clone()];
        let pass1 = block_on(export_pass(
            &tags,
            pull_no_prev(),
            pull_records_by_tag(by_tag.clone()),
            false,
            &rustc,
        ))
        .expect("export pass 1");
        assert_eq!(
            pass1.shared_tags.get(&crc_tag),
            Some(&vec![
                index_tag(linux_cross, RUSTC),
                index_tag(linux_host, RUSTC),
            ])
        );
        let sim = simulate_publish(
            &pass1,
            &[linux_host, linux_cross, mac_host, ios_cross],
            linux_host,
        );
        assert_eq!(
            sim.events,
            vec![
                format!("index:{mac_host}"),
                format!("index:{linux_host}"),
                format!("index:{ios_cross}"),
                format!("folded:{mac_host}"),
                format!("folded:{ios_cross}"),
            ]
        );
        let by_target: BTreeMap<&str, &IndexPublishSummary> = sim
            .summaries
            .iter()
            .map(|s| (s.target.as_str(), s))
            .collect();
        assert!(by_target[mac_host].index_published && by_target[mac_host].folded_published);
        assert!(by_target[ios_cross].index_published && by_target[ios_cross].folded_published);
        assert_eq!(by_target[linux_host].outcome, "failed");
        assert_eq!(by_target[linux_cross].outcome, "skipped-host-failed");

        let mut next_tags: Vec<String> = sim.folded.keys().cloned().collect();
        next_tags.extend([crc_tag.clone(), ios_tag]);
        let (pass2, pulled) =
            run_recovery_export(&sim.indexes, &sim.folded, &by_tag, &next_tags, &rustc);
        assert_eq!(pulled, vec![crc_tag]);
        let host_slice = pass2
            .slices
            .iter()
            .find(|s| s.target.as_str() == linux_host)
            .expect("host slice recovered");
        let cross_slice = pass2
            .slices
            .iter()
            .find(|s| s.target.as_str() == linux_cross)
            .expect("cross slice recovered");
        assert_eq!(
            host_slice.index.build_scripts,
            vec![record_to_index_row(&crc_script)]
        );
        assert_eq!(cross_slice.index.rows, vec![record_to_index_row(&crc_rlib)]);
    }

    /// Converse failure mode: the runner host slice succeeds in phase 1, then
    /// the cross-target slice fails in phase 1. Phase 2 MUST exclude the shared
    /// cross-build `records-*` tag from `folded.<host>` while still recording
    /// host-only tags, so the next export re-pulls ONLY the shared tag, keeps
    /// the host slice's generation unchanged (`content_sha256` equal), and
    /// publishes the missing cross slice `Rlib`s.
    #[test]
    fn publish_pass_excludes_shared_tags_from_host_folded_when_cross_fails_and_recovers() {
        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        let (linux_host, linux_cross) = ("x86_64-unknown-linux-gnu", "aarch64-linux-android");
        let host_only_tag = records_tag(RUSTC, "cccc3333", BUILD);
        let cross_rlib = record_for_target(linux_cross, "dddd4444", ArtifactKind::Rlib, "rustix");
        let shared_tag = owner_tag(&cross_rlib);
        let by_tag = BTreeMap::from([
            (
                host_only_tag.clone(),
                vec![record_for_target(
                    linux_host,
                    "cccc3333",
                    ArtifactKind::Rlib,
                    "serde",
                )],
            ),
            (
                shared_tag.clone(),
                vec![
                    cross_rlib.clone(),
                    record_for_target(linux_host, "dddd4445", ArtifactKind::BuildScript, "rustix"),
                ],
            ),
        ]);
        let tags = vec![host_only_tag.clone(), shared_tag.clone()];
        let pass1 = block_on(export_pass(
            &tags,
            pull_no_prev(),
            pull_records_by_tag(by_tag.clone()),
            false,
            &rustc,
        ))
        .expect("export pass 1");
        let sim = simulate_publish(&pass1, &[linux_host, linux_cross], linux_cross);
        let by_target: BTreeMap<&str, &IndexPublishSummary> = sim
            .summaries
            .iter()
            .map(|s| (s.target.as_str(), s))
            .collect();
        assert!(by_target[linux_host].index_published && by_target[linux_host].folded_published);
        assert!(
            !by_target[linux_cross].index_published && !by_target[linux_cross].folded_published
        );

        let host_ftag = folded_tag(linux_host, RUSTC);
        assert_eq!(
            sim.folded.get(&host_ftag),
            Some(&vec![host_only_tag.clone()]),
            "host folded keeps host-only tag and excludes shared tag whose cross slice failed"
        );
        assert!(
            !sim.folded.contains_key(&folded_tag(linux_cross, RUSTC)),
            "failed cross slice writes no folded tag"
        );

        let next_tags = vec![host_ftag, host_only_tag, shared_tag.clone()];
        let (pass2, pulled) =
            run_recovery_export(&sim.indexes, &sim.folded, &by_tag, &next_tags, &rustc);
        assert_eq!(pulled, vec![shared_tag.clone()]);
        let host_slice = pass2
            .slices
            .iter()
            .find(|s| s.target.as_str() == linux_host)
            .expect("host slice");
        let cross_slice = pass2
            .slices
            .iter()
            .find(|s| s.target.as_str() == linux_cross)
            .expect("cross slice");
        assert_eq!(host_slice.index.header.generation, 1);
        assert!(host_slice.folded.contains(&shared_tag));
        assert_eq!(
            cross_slice.index.rows,
            vec![record_to_index_row(&cross_rlib)]
        );
        assert_eq!(cross_slice.folded, vec![shared_tag]);
    }

    #[test]
    fn publish_pass_allows_cross_only_slice_when_host_was_not_in_pass() {
        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        let linux_cross = "aarch64-linux-android";
        let tag = records_tag(RUSTC, "eeee5555", BUILD);
        let rlib = record_for_target(linux_cross, "eeee5555", ArtifactKind::Rlib, "byteorder");
        let pass = block_on(export_pass(
            std::slice::from_ref(&tag),
            pull_no_prev(),
            pull_records_by_tag(BTreeMap::from([(tag.clone(), vec![rlib])])),
            false,
            &rustc,
        ))
        .expect("export pass");
        let prepared: Vec<PreparedSlice> = pass
            .slices
            .iter()
            .filter(|s| s.target.as_str() == linux_cross)
            .map(prepared_from_slice)
            .collect();
        let summaries = block_on(publish_pass(
            &prepared,
            &pass.shared_tags,
            |_slice| Box::pin(async { Ok(("sha256:22".to_owned(), "published")) }),
            |_slice, _filtered| Box::pin(async { Ok(()) }),
        ));
        assert_eq!(summaries.len(), 1);
        assert!(summaries[0].index_published && summaries[0].folded_published);
    }

    #[tokio::test]
    async fn index_report_and_reconcile_post_host_slices_before_cross_slices() {
        let dir = tempfile::tempdir().expect("report dir");
        let make_index = |target: &str| ArtifactIndex {
            outputs: stow_types::index::TaskOutputs::default(),
            header: ArtifactIndexHeader {
                format_version: ARTIFACT_INDEX_FORMAT_VERSION,
                target: TargetTriple::parse(target).expect("target"),
                rustc_version: WireRustcVersion::parse(RUSTC).expect("rustc"),
                rustc_full_version: Some(PRERELEASE_A.to_owned()),
                provisional: false,
                generated_at: "2026-01-01T00:00:00Z".to_owned(),
                generation: 1,
                row_count: 1,
            },
            rows: vec![record_to_index_row(&record_for_target(
                target,
                "aaaa1111",
                ArtifactKind::Rlib,
                "serde",
            ))],
            build_scripts: Vec::new(),
            local_programs: Vec::new(),
        };
        let android = "aarch64-linux-android";
        let linux_cross = "wasm32-unknown-unknown";
        let linux_host = "x86_64-unknown-linux-gnu";

        let android_file = dir.path().join(index_tag(android, RUSTC));
        let host_file = dir.path().join(index_tag(linux_host, RUSTC));
        std::fs::write(
            &android_file,
            stow_shim::encode_index(&make_index(android)).expect("encode android"),
        )
        .expect("write android");
        std::fs::write(
            &host_file,
            stow_shim::encode_index(&make_index(linux_host)).expect("encode host"),
        )
        .expect("write host");

        let server = crate::test_server::Loopback::start(Vec::new()).await;
        // Pass cross file BEFORE host file; `index_report` must sort host first.
        index_report(
            &Edge::for_test(server.url.clone()),
            IndexReportArgs {
                file: vec![android_file, host_file],
                full: true,
            },
            &no_history,
        )
        .await
        .expect("index report");
        let requests = server.join().await;
        let body: serde_json::Value =
            serde_json::from_slice(&requests[0].body).expect("report JSON");
        let reported_targets: Vec<&str> = body["slices"]
            .as_array()
            .expect("slices array")
            .iter()
            .map(|s| s["target"].as_str().expect("target"))
            .collect();
        assert_eq!(reported_targets, vec![linux_host, android]);

        // Reconcile given cross slices ahead of host slice must also post host first.
        let server = crate::test_server::Loopback::start(Vec::new()).await;
        let live = vec![
            SliceManifest {
                index: make_index(android),
                previous: None,
            },
            SliceManifest {
                index: make_index(linux_cross),
                previous: None,
            },
            SliceManifest {
                index: make_index(linux_host),
                previous: None,
            },
        ];
        let dummy_history = FakeHistory::chain(Vec::new());
        reconcile(
            &Edge::for_test(server.url.clone()),
            &dummy_history,
            live,
            &BTreeMap::new(),
        )
        .await
        .expect("reconcile");
        let requests = server.join().await;
        let body: serde_json::Value =
            serde_json::from_slice(&requests[0].body).expect("reconcile JSON");
        let reconciled_targets: Vec<&str> = body["slices"]
            .as_array()
            .expect("slices array")
            .iter()
            .map(|s| s["target"].as_str().expect("target"))
            .collect();
        assert_eq!(reconciled_targets, vec![linux_host, android, linux_cross]);
    }

    impl Default for ExportOptions<'_> {
        fn default() -> Self {
            Self {
                withdrawals: None,
                full: false,
                channel: IndexChannel::Live,
                rustc_full_version: PRERELEASE_A,
                promote_provisional: false,
            }
        }
    }

    const PRERELEASE_A: &str = "rustc 1.88.0 (a1b2c3d4e 2026-08-14)";
    const PRERELEASE_B: &str = "rustc 1.88.0 (f9e8d7c6b 2026-08-17)";

    #[test]
    fn provisional_records_never_enter_live_slices_before_promotion() {
        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        let tag = records_tag(RUSTC, "prov-task-1", BUILD);
        let tags = vec![tag];
        let no_prev = |_: &str| Box::pin(async { Ok(None) }) as PullFut<'static, _>;
        let pull_records = |_: &str| {
            Box::pin(async move {
                Ok(BuildRecords {
                    local_build: None,
                    artifacts: vec![record("aaaa1111")],
                    local_programs: Vec::new(),
                    rustc_full_version: Some(PRERELEASE_A.to_owned()),
                    provisional: true,
                })
            }) as PullFut<'static, BuildRecords>
        };

        let pass = block_on(export_pass_with(
            &tags,
            no_prev,
            pull_records,
            ExportOptions::default(),
            &rustc,
        ))
        .expect("live export");
        let target_slice = pass
            .slices
            .iter()
            .find(|s| s.target.as_str() == TARGET)
            .expect("target slice");
        assert!(
            target_slice.index.rows.is_empty(),
            "provisional records must never enter live slices before promotion"
        );
        assert!(
            !target_slice.index.header.provisional,
            "live slice must not be marked provisional"
        );
        assert!(
            target_slice.folded.is_empty(),
            "unpromoted provisional tags must not be marked folded in live slices"
        );
        assert_eq!(pass.new_records.artifacts, []);
    }

    #[test]
    fn export_rejects_unbound_records_on_both_channels() {
        let unbound = BuildRecords::default();
        for channel in [IndexChannel::Live, IndexChannel::Provisional] {
            let options = ExportOptions {
                channel,
                rustc_full_version: PRERELEASE_A,
                ..Default::default()
            };
            let record = BuildRecords {
                provisional: channel.is_provisional(),
                ..unbound.clone()
            };
            assert_eq!(
                classify_records(&record, options),
                RecordDisposition::DiscardAndMarkFolded
            );
        }
    }

    #[test]
    fn compiler_respin_recovers_early_records_and_leaves_other_channel_unfolded() {
        for channel in [IndexChannel::Live, IndexChannel::Provisional] {
            check_compiler_respin(channel);
        }
    }

    fn check_compiler_respin(channel: IndexChannel) {
        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        let tag_a = records_tag(RUSTC, "prov-a", BUILD);
        let tag_mismatch = records_tag(RUSTC, "prov-other", BUILD);
        let other = records_tag(RUSTC, "other-channel", BUILD);
        let tags = vec![tag_a.clone(), tag_mismatch.clone(), other.clone()];
        let pull_records = |tag: &str| {
            let is_a = tag == tag_a;
            let provisional = (tag != other) == channel.is_provisional();
            Box::pin(async move {
                Ok(BuildRecords {
                    local_build: None,
                    artifacts: vec![record(if is_a { "aaaa1111" } else { "bbbb2222" })],
                    local_programs: Vec::new(),
                    rustc_full_version: Some(
                        if is_a { PRERELEASE_A } else { PRERELEASE_B }.to_owned(),
                    ),
                    provisional,
                })
            }) as PullFut<'static, BuildRecords>
        };

        let candidate = |version| ExportOptions {
            withdrawals: None,
            full: false,
            channel,
            rustc_full_version: version,
            promote_provisional: false,
        };
        let pass1 = block_on(export_pass_with(
            &tags,
            no_prev,
            &pull_records,
            candidate(PRERELEASE_A),
            &rustc,
        ))
        .expect("initial export");
        let slice1 = pass1
            .slices
            .iter()
            .find(|s| s.target.as_str() == TARGET)
            .expect("target slice");
        assert_eq!(slice1.index.header.channel(), channel);
        assert_eq!(
            slice1.index.header.rustc_full_version.as_deref(),
            Some(PRERELEASE_A)
        );
        assert_eq!(slice1.index.rows.len(), 1);
        assert_eq!(slice1.index.rows[0].c_metadata.as_str(), "aaaa1111");
        assert!(slice1.folded.contains(&tag_a));
        assert!(
            slice1.folded.contains(&tag_mismatch),
            "mismatched record is marked folded so it is not re-pulled"
        );
        assert!(!slice1.folded.contains(&other));

        let prev_index_1 = slice1.index.clone();
        let prev_folded_1: BTreeSet<_> = slice1.folded.iter().cloned().collect();
        let mut tags2 = tags;
        tags2.extend([
            channel.index_tag(TARGET, RUSTC),
            channel.folded_tag(TARGET, RUSTC),
        ]);
        let pass2 = block_on(export_pass_with(
            &tags2,
            pull_only_prev(prev_index_1, prev_folded_1),
            pull_records,
            candidate(PRERELEASE_B),
            &rustc,
        ))
        .expect("export after compiler respin");
        let slice2 = pass2
            .slices
            .iter()
            .find(|s| s.target.as_str() == TARGET)
            .expect("target slice");
        assert_eq!(slice2.index.header.channel(), channel);
        assert_eq!(
            slice2.index.header.rustc_full_version.as_deref(),
            Some(PRERELEASE_B)
        );
        assert_eq!(slice2.index.header.generation, 2);
        assert_eq!(slice2.index.rows.len(), 1);
        assert_eq!(
            slice2.index.rows[0].c_metadata.as_str(),
            "bbbb2222",
            "old PRERELEASE_A rows must be evicted on respin"
        );
        assert_eq!(
            delta_base(slice2).rows[0].c_metadata.as_str(),
            "aaaa1111",
            "prev sidecar keeps pre-respin rows so delta report retires them"
        );
        assert!(slice2.folded.contains(&tag_mismatch));
        assert!(!slice2.folded.contains(&other));
    }

    fn check_live_root(index: &ArtifactIndex) {
        let generation = recovery_generation(&index.header.generated_at).unwrap();
        assert_eq!(index.header.generation, generation);
        assert!(
            block_on(read_prev_sidecar(&no_sidecar_file(), &index.header))
                .unwrap()
                .is_none()
        );
        let history = FakeHistory::chain(vec![index.clone()]);
        let replay = |held_generation| {
            block_on(recovery_reports(
                &history,
                history.live_manifest(),
                Some(held(held_generation)),
            ))
            .unwrap()
        };
        for provisional in [1, 4] {
            let reports = replay(provisional);
            assert_eq!(reports.len(), 1);
            let report = &reports[0];
            assert_eq!(report.base_generation, None);
            assert_eq!(report.generation, generation);
            assert_eq!(report.added, full_slice(index).unwrap().added);
        }
        assert_eq!(
            replay(generation),
            [] as [stow_types::api::PublishedSlice; 0]
        );
    }

    #[test]
    fn promotion_replays_only_the_unacknowledged_cross_build() {
        let rustc = WireRustcVersion::parse(RUSTC).unwrap();
        let host = "x86_64-unknown-linux-gnu";
        let target = "aarch64-linux-android";
        let library = record_for_target(target, "dddd4444", ArtifactKind::Rlib, "rustix");
        let script = record_for_target(host, "dddd4445", ArtifactKind::BuildScript, "rustix");
        let local = record_for_target(host, "cccc3333", ArtifactKind::Rlib, "serde");
        let shared = owner_tag(&library);
        let unrelated = owner_tag(&local);
        let records = BTreeMap::from([
            (shared.clone(), vec![library.clone(), script.clone()]),
            (unrelated.clone(), vec![local]),
        ]);
        let tags = vec![shared.clone(), unrelated];
        for target_mark in [true, false] {
            let mut pass = block_on(export_pass(
                &tags,
                pull_no_prev(),
                pull_records_by_tag(records.clone()),
                false,
                &rustc,
            ))
            .unwrap();
            let candidate = pass
                .slices
                .into_iter()
                .map(|mut slice| {
                    slice.index.header.provisional = true;
                    slice.index.header.rustc_full_version = Some(PRERELEASE_A.to_owned());
                    if !target_mark && slice.target.as_str() == target {
                        slice.folded.clear();
                    }
                    (
                        slice.target,
                        previous(slice.index, slice.folded.into_iter().collect()),
                    )
                })
                .collect();
            pass.slices = promote_pass(&rustc, PRERELEASE_A, false, candidate)
                .unwrap()
                .slices;
            pass.shared_tags.clear();
            for failed in [target, ""] {
                let sim = simulate_publish(&pass, &[host, target], failed);
                let mut next = tags.clone();
                next.extend(sim.folded.keys().cloned());
                let (recovered, pulled) =
                    run_recovery_export(&sim.indexes, &sim.folded, &records, &next, &rustc);
                if failed.is_empty() && target_mark {
                    assert_eq!(pulled, [] as [std::string::String; 0]);
                } else {
                    assert_eq!(pulled, std::slice::from_ref(&shared));
                    let cross = recovered
                        .slices
                        .iter()
                        .find(|s| s.target.as_str() == target)
                        .unwrap();
                    assert_eq!(cross.index.rows, [record_to_index_row(&library)]);
                }
                assert_eq!(
                    sim.indexes[&index_tag(host, RUSTC)].build_scripts,
                    [record_to_index_row(&script)]
                );
            }
        }
    }

    #[test]
    fn promotion_requires_the_observed_host_instance_before_acknowledging_a_conflict() {
        use stow_types::eligibility::{GeneratedConflict, InputInstance};
        let mut host = prev_index(Vec::new(), 4);
        host.header.provisional = true;
        host.header.rustc_full_version = Some(PRERELEASE_A.to_owned());
        let mut cross = host.clone();
        cross.header.target = TargetTriple::parse("wasm32-unknown-unknown").unwrap();
        let task = evidence_task(&cross, &record_to_index_row(&record("11111111")));
        let mut script = record_to_index_row(&record("55555555"));
        script.artifact_kind = ArtifactKind::BuildScript;
        script.compile_key = "5".repeat(64);
        let input = InputInstance {
            target: host.header.target.clone(),
            compile_key: script.compile_key.clone(),
            output_instance: script.output_instance.clone().unwrap(),
        };
        let proof = GeneratedConflict::observed(
            &task,
            PRERELEASE_A,
            UnitInvocation::for_task(task.target.as_str(), host.header.target.as_str()),
            BTreeSet::from([input]),
            "6".repeat(64),
            ["7".repeat(64), "8".repeat(64)],
            ["1".repeat(64), "9".repeat(64)],
        )
        .unwrap();
        cross
            .outputs
            .local_builds
            .insert(task.task_id.clone(), proof);
        let tag = records_tag(RUSTC, &task.task_id, BUILD);
        let mut replaced = script.clone();
        replaced.output_instance = Some("f".repeat(64));
        for (scripts, expected) in [
            (vec![script], true),
            (vec![replaced], false),
            (vec![], false),
        ] {
            host.build_scripts = scripts;
            let pass = promote_pass(
                &task.rustc_version,
                PRERELEASE_A,
                false,
                vec![
                    (
                        host.header.target.clone(),
                        previous(host.clone(), BTreeSet::new()),
                    ),
                    (
                        task.target.clone(),
                        previous(cross.clone(), BTreeSet::from([tag.clone()])),
                    ),
                ],
            )
            .unwrap();
            let live = pass
                .slices
                .iter()
                .find(|s| s.target == task.target)
                .unwrap();
            assert_eq!(
                live.index.outputs.local_builds.contains_key(&task.task_id),
                expected
            );
            assert_eq!(live.folded.contains(&tag), expected);
            assert_eq!(live.content_sha256, content_sha256(&live.index).unwrap());
            assert_eq!(
                report_rows(&live.index).unwrap().len(),
                usize::from(expected)
            );
        }
    }

    #[test]
    fn promote_pass_matching_commit_hash_promotes_provisional_slices_to_live() {
        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        let target = TargetTriple::parse(TARGET).expect("target");
        let mut prov_index = prev_index(vec![record_to_index_row(&record("aaaa1111"))], 4);
        prov_index.header.provisional = true;
        prov_index.header.rustc_full_version = Some(PRERELEASE_A.to_owned());
        let tag = owner_tag(&record("aaaa1111"));

        let pass = promote_pass(
            &rustc,
            PRERELEASE_A,
            false,
            vec![(target, previous(prov_index, BTreeSet::from([tag.clone()])))],
        )
        .expect("promote matching");

        assert_eq!(pass.summary.outcome, PromotionOutcome::Promoted);
        assert!(!pass.summary.needs_preheat);
        assert_eq!(pass.summary.promoted_rows, 1);
        assert_eq!(pass.summary.discarded_rows, 0);
        let live = pass
            .slices
            .iter()
            .find(|s| s.target.as_str() == TARGET)
            .expect("promoted target slice");
        assert!(!live.index.header.provisional);
        assert_eq!(live.content_sha256, content_sha256(&live.index).unwrap());
        check_live_root(&live.index);
        assert_eq!(
            live.index.header.rustc_full_version.as_deref(),
            Some(PRERELEASE_A)
        );
        assert_eq!(live.index.rows.len(), 1);
        assert_eq!(live.index.rows[0].c_metadata.as_str(), "aaaa1111");
        assert_eq!(live.folded, vec![tag]);
        assert!(live.prev.is_none());
    }

    #[test]
    fn promote_pass_mismatched_commit_hash_discards_provisional_rows_cleanly() {
        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        let target = TargetTriple::parse(TARGET).expect("target");
        let mut prov_index = prev_index(vec![record_to_index_row(&record("aaaa1111"))], 4);
        prov_index.header.provisional = true;
        prov_index.header.rustc_full_version = Some(PRERELEASE_A.to_owned());
        let tag = records_tag(RUSTC, "prov-task-1", BUILD);

        // Shipped release respun to PRERELEASE_B!
        let pass = promote_pass(
            &rustc,
            PRERELEASE_B,
            false,
            vec![(target, previous(prov_index, BTreeSet::from([tag])))],
        )
        .expect("discard respin");

        assert_eq!(pass.summary.outcome, PromotionOutcome::Discarded);
        assert!(pass.summary.needs_preheat);
        assert_eq!(pass.summary.promoted_rows, 0);
        assert_eq!(pass.summary.discarded_rows, 1);
        for slice in &pass.slices {
            assert!(!slice.index.header.provisional);
            check_live_root(&slice.index);
            assert_eq!(
                slice.index.header.rustc_full_version.as_deref(),
                Some(PRERELEASE_B)
            );
            assert!(
                slice.index.rows.is_empty(),
                "discarded respin must never serve provisional rows"
            );
            assert_eq!(slice.index.build_scripts, []);
            assert_eq!(slice.index.local_programs, []);
        }
        let target_slice = pass
            .slices
            .iter()
            .find(|s| s.target.as_str() == TARGET)
            .expect("target slice");
        assert_eq!(target_slice.folded, [] as [std::string::String; 0]);

        // The live publish succeeded but its full report was lost. The
        // scheduler still has generation 1 from the provisional channel.
        block_on(async {
            let server = crate::test_server::Loopback::start(vec![
                respond(200, STATUS_AT_GENERATION_1),
                respond(200, r#"{"ok":true}"#),
            ])
            .await;
            let edge = Edge::for_test(server.url.clone());
            let held = held_slices(&edge).await.unwrap();
            let history = FakeHistory::chain(vec![target_slice.index.clone()]);
            let summary = reconcile(&edge, &history, vec![history.live_manifest()], &held)
                .await
                .unwrap();
            assert_eq!(summary.full, 1);
            let requests = server.join().await;
            assert_eq!(requests.len(), 2);
            let posted = posted_report(&requests[1]);
            assert!(posted["base_generation"].is_null());
            assert_eq!(posted["generation"], target_slice.index.header.generation);
            assert_eq!(posted["added"], serde_json::json!([]));
        });
    }

    #[test]
    fn live_export_with_promote_provisional_handles_matching_and_respin_stragglers() {
        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        let tag_match = records_tag(RUSTC, "straggler-match", BUILD);
        let tag_respin = records_tag(RUSTC, "straggler-respin", BUILD);
        let tags = vec![tag_match.clone(), tag_respin.clone()];
        let no_prev = |_: &str| Box::pin(async { Ok(None) }) as PullFut<'static, _>;
        let match_id = tag_match.clone();
        let pull_records = move |tag: &str| {
            let is_match = tag == match_id;
            Box::pin(async move {
                Ok(BuildRecords {
                    local_build: None,
                    artifacts: vec![record(if is_match { "aaaa1111" } else { "bbbb2222" })],
                    local_programs: Vec::new(),
                    rustc_full_version: Some(if is_match {
                        PRERELEASE_B.to_owned()
                    } else {
                        PRERELEASE_A.to_owned()
                    }),
                    provisional: true,
                })
            }) as PullFut<'static, BuildRecords>
        };

        let pass = block_on(export_pass_with(
            &tags,
            no_prev,
            pull_records,
            ExportOptions {
                withdrawals: None,
                full: false,
                channel: IndexChannel::Live,
                rustc_full_version: PRERELEASE_B,
                promote_provisional: true,
            },
            &rustc,
        ))
        .expect("live export with promote_provisional");
        let slice = pass
            .slices
            .iter()
            .find(|s| s.target.as_str() == TARGET)
            .expect("target slice");
        assert!(!slice.index.header.provisional);
        check_live_root(&slice.index);
        assert_eq!(slice.index.rows.len(), 1);
        assert_eq!(slice.index.rows[0].c_metadata.as_str(), "aaaa1111");
        assert!(slice.folded.contains(&tag_match));
        assert!(
            slice.folded.contains(&tag_respin),
            "respin straggler is marked folded without contributing rows"
        );
    }

    #[test]
    fn promote_pass_handles_already_live_and_empty_provisional_sets() {
        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        let already = promote_pass(&rustc, PRERELEASE_A, true, Vec::new()).expect("already live");
        assert_eq!(already.summary.outcome, PromotionOutcome::AlreadyLive);
        assert!(!already.summary.needs_preheat);
        assert!(already.slices.is_empty());

        let none = promote_pass(&rustc, PRERELEASE_A, false, Vec::new()).expect("none");
        assert_eq!(none.summary.outcome, PromotionOutcome::None);
        assert!(none.summary.needs_preheat);
        assert!(none.slices.is_empty());
    }

    #[test]
    fn discover_promote_slices_stops_at_live_slices_without_probing_provisional() {
        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        let live_tag = IndexChannel::Live.index_tag(TARGET, RUSTC);
        let probed = std::sync::Mutex::new(Vec::<String>::new());

        let (live_exists, provisional_tags) = block_on(discover_promote_slices(&rustc, |tag| {
            probed.lock().expect("probed lock").push(tag.clone());
            let found = tag == live_tag;
            async move { Ok(found) }
        }))
        .expect("discover live");

        assert!(live_exists);
        assert_eq!(provisional_tags, [] as [std::string::String; 0]);
        let probed = probed.into_inner().expect("probed lock");
        assert_eq!(probed.len(), CI_TARGET_TRIPLES.len());
        assert!(
            probed
                .iter()
                .all(|tag| IndexChannel::Live.index_tag_parts(tag).is_some()),
            "only live index tags should be probed when a live slice exists: {probed:?}"
        );
    }

    #[test]
    fn discover_promote_slices_probes_provisional_index_and_folded_when_no_live_slice_exists() {
        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        let idx_only_target = CI_TARGET_TRIPLES[0];
        let folded_only_target = CI_TARGET_TRIPLES[1];
        let existing = BTreeSet::from([
            IndexChannel::Provisional.index_tag(idx_only_target, RUSTC),
            IndexChannel::Provisional.folded_tag(folded_only_target, RUSTC),
        ]);

        let (live_exists, provisional_tags) = block_on(discover_promote_slices(&rustc, |tag| {
            let found = existing.contains(&tag);
            async move { Ok(found) }
        }))
        .expect("discover provisional");

        assert!(!live_exists);
        assert_eq!(
            provisional_tags,
            vec![
                IndexChannel::Provisional.folded_tag(idx_only_target, RUSTC),
                IndexChannel::Provisional.folded_tag(folded_only_target, RUSTC),
            ]
        );
    }

    #[test]
    fn discover_promote_slices_fails_fast_on_probe_error() {
        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        let failing_tag = IndexChannel::Live.index_tag(CI_TARGET_TRIPLES[0], RUSTC);

        let err = block_on(discover_promote_slices(&rustc, |tag| {
            let fail = tag == failing_tag;
            async move {
                if fail {
                    Err(stow_error!("simulated registry 503"))
                } else {
                    Ok(false)
                }
            }
        }))
        .expect_err("transport error must not be treated as absent");

        assert!(err.to_string().contains("simulated registry 503"), "{err}");
    }

    #[tokio::test]
    async fn manifest_tag_exists_probes_head_manifest_without_listing_tags() {
        use axum::Router;
        use axum::extract::Path;
        use axum::http::{HeaderValue, StatusCode, header};
        use axum::response::IntoResponse;
        use axum::routing::{get, head};

        let present_tag = IndexChannel::Live.index_tag(TARGET, RUSTC);
        let present_for_route = present_tag.clone();

        let app = Router::new()
            .route(
                "/v2/{owner}/{repo}/tags/list",
                get(|| async {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "tags/list must not be called by index_promote",
                    )
                }),
            )
            .route(
                "/v2/{owner}/{repo}/manifests/{reference}",
                head(move |Path((_, _, reference)): Path<(String, String, String)>| {
                    let present_tag = present_for_route.clone();
                    async move {
                        if reference == present_tag {
                            (
                                StatusCode::OK,
                                [(
                                    header::HeaderName::from_static("docker-content-digest"),
                                    HeaderValue::from_static(
                                        "sha256:0000000000000000000000000000000000000000000000000000000000000001",
                                    ),
                                )],
                            )
                                .into_response()
                        } else if reference == "boom" {
                            (StatusCode::FORBIDDEN, "registry access denied").into_response()
                        } else {
                            (
                                StatusCode::NOT_FOUND,
                                r#"{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown"}]}"#,
                            )
                                .into_response()
                        }
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let rustc = WireRustcVersion::parse(RUSTC).expect("rustc");
        let repository = cache_repository(&rustc);
        let base = stow_oci::RegistryBase::parse(&format!("http://{addr}")).expect("base");
        let http = stow_oci::RegistryHttp::new(stow_oci::TransportPolicy::PATIENT)
            .await
            .expect("http");
        let session = base.session(&repository, &http);

        let (live_exists, provisional_tags) = discover_promote_slices(&rustc, |tag| {
            let session = &session;
            async move { manifest_tag_exists(session, &tag).await }
        })
        .await
        .expect("discover live over loopback");
        assert!(live_exists);
        assert_eq!(provisional_tags, [] as [std::string::String; 0]);

        assert!(
            !manifest_tag_exists(
                &session,
                &IndexChannel::Provisional.index_tag(TARGET, RUSTC)
            )
            .await
            .expect("absent tag returns false")
        );
        assert!(
            manifest_tag_exists(&session, "boom").await.is_err(),
            "non-404 status must fail fast"
        );

        server.abort();
    }
}
