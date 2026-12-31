//! One-time retention of live bundles that shared their registry tag.

use std::collections::{BTreeMap, BTreeSet};

use futures_util::{StreamExt as _, TryStreamExt as _};
use stow_oci::{RegistryCredentials, RegistryHttp, TransportPolicy, WriteBudget};
use stow_types::artifact::ArtifactKind;
use stow_types::identity::WireRustcVersion;
use stow_types::index::{ArtifactIndex, ArtifactIndexHeader, TaskOutput};
use stow_types::records::{
    BuildRecords, Withdrawals, parse_records_tag, record_to_index_row, task_id_hash,
};
use stow_types::registry::{
    BUNDLE_TAG_SUFFIX, bundle_oci_reference, cache_repository, oci_reference_tag, row_oci_reference,
};
use stow_types::stow_error;

use super::{PullContext, published_slices, registry_base};

#[derive(clap::Args)]
pub struct Args {
    #[arg(long)]
    rustc_version: String,
    /// Restrict writes to bundles with this hexadecimal SHA-256 prefix.
    #[arg(long)]
    prefix: String,
}

struct Owner<'a> {
    task: &'a str,
    header: &'a ArtifactIndexHeader,
    host: &'a ArtifactIndexHeader,
    key: &'a str,
    output: &'a TaskOutput,
}

#[derive(Default)]
struct Plan<'a> {
    ready: BTreeMap<String, (&'a str, u64)>,
    // A sibling can already have disappeared through withdrawal or
    // replacement. Check the old tag even if only one layer remains.
    singletons: BTreeMap<String, (&'a str, u64)>,
    scripts: BTreeMap<&'a str, Owner<'a>>,
}

fn destination(reference: &str, digest: &str) -> stow_types::error::Result<String> {
    let dest = bundle_oci_reference(reference, digest)
        .ok_or_else(|| stow_error!("invalid bundle {reference} {digest}"))?;
    oci_reference_tag(&dest)
        .map(str::to_owned)
        .ok_or_else(|| stow_error!("invalid destination {dest}"))
}

fn collisions<'a>(
    indexes: impl Iterator<Item = &'a ArtifactIndex> + Clone,
    withdrawn: &Withdrawals,
    prefix: &str,
) -> stow_types::error::Result<Plan<'a>> {
    let mut groups = BTreeMap::<String, BTreeMap<&str, u64>>::new();
    let mut selected = BTreeMap::new();
    for index in indexes.clone() {
        if index.header.provisional {
            return Err(stow_error!("refusing provisional index"));
        }
        for row in index.rows.iter().chain(&index.build_scripts) {
            if withdrawn.excludes_row(row) {
                return Err(stow_error!("ineligible row {}", row.bundle_digest));
            }
            let reference = row_oci_reference(&index.header, row);
            if row.artifact_kind == ArtifactKind::BuildScript {
                let key = (&index.header.rustc_version, row.compile_key.as_str());
                if selected
                    .insert(key, (row, reference.clone(), &index.header))
                    .is_some()
                {
                    return Err(stow_error!("duplicate host script {}", row.compile_key));
                }
            }
            let sizes = groups.entry(reference).or_default();
            if let Some(old) = sizes.insert(&row.bundle_digest, row.bundle_size)
                && old != row.bundle_size
            {
                return Err(stow_error!(
                    "inconsistent bundle size for {}",
                    row.bundle_digest
                ));
            }
        }
    }
    let mut plan = Plan::default();
    let mut shared = BTreeSet::new();
    let matches = |digest: &str| {
        digest
            .strip_prefix("sha256:")
            .is_some_and(|d| d.starts_with(prefix))
    };
    // Owners live in target slices, but only one row survives in the host lookup.
    // Mark the selected row even when the other digest belongs to another prefix.
    for index in indexes {
        for (task, scripts) in &index.outputs.scripts {
            for (key, output) in scripts {
                if index
                    .outputs
                    .missing
                    .get(task)
                    .is_some_and(|keys| keys.contains_key(key))
                    || withdrawn.contains(&output.bundle_digest)
                {
                    continue;
                }
                let (winner, reference, host) = selected
                    .get(&(&index.header.rustc_version, key.as_str()))
                    .ok_or_else(|| stow_error!("no host script for {key} from {task}"))?;
                if winner.bundle_digest != output.bundle_digest {
                    shared.insert(reference.as_str());
                    if matches(&output.bundle_digest) {
                        plan.scripts.insert(
                            output.bundle_digest.as_str(),
                            Owner {
                                task,
                                header: &index.header,
                                host,
                                key,
                                output,
                            },
                        );
                    }
                }
            }
        }
    }
    for (reference, layers) in groups {
        let singleton = layers.len() == 1 && !shared.contains(reference.as_str());
        for (digest, size) in layers {
            if !matches(digest) {
                continue;
            }
            if singleton {
                plan.singletons.insert(reference.clone(), (digest, size));
            } else {
                plan.ready
                    .insert(destination(&reference, digest)?, (digest, size));
            }
        }
    }
    Ok(plan)
}

impl<'a> Plan<'a> {
    fn recover(
        &mut self,
        tag: &str,
        records: &BuildRecords,
        policy: &Withdrawals,
    ) -> stow_types::error::Result<()> {
        for record in &records.artifacts {
            let Some((digest, owner)) = self.scripts.get_key_value(record.bundle_digest.as_str())
            else {
                continue;
            };
            // Native and explicit-target records can carry the same bytes.
            // Keep looking until the signed owner's spelling is present.
            if record.unit_shape.invocation != owner.output.invocation {
                continue;
            }
            let (node, task) = super::script_owner(tag, records)?;
            if task != owner.task
                || node.rustc_version != owner.header.rustc_version
                || node.target != owner.header.target
                || record.rustc_version != node.rustc_version
                || record.target != owner.host.target
                || record.compile_key != owner.key
                || record.artifact_kind != ArtifactKind::BuildScript
                || policy.excludes_record(record)
                || record.oci_reference
                    != row_oci_reference(owner.host, &record_to_index_row(record))
            {
                return Err(stow_error!(
                    "inconsistent signed script in {tag} for {}",
                    owner.task
                ));
            }
            let dest = destination(&record.oci_reference, digest)?;
            self.ready.insert(dest, (*digest, record.bundle_size));
            self.scripts.remove(record.bundle_digest.as_str());
        }
        Ok(())
    }

    async fn resolve(
        mut self,
        history: &PullContext,
        policy: &Withdrawals,
    ) -> stow_types::error::Result<BTreeMap<String, (&'a str, u64)>> {
        let mut owners = BTreeMap::<_, BTreeSet<_>>::new();
        let mut targets = BTreeSet::new();
        for owner in self.scripts.values() {
            let header = owner.header;
            owners
                .entry(header.rustc_version.as_str())
                .or_default()
                .insert(task_id_hash(owner.task));
            targets.insert((&header.target, &header.rustc_version));
        }
        let mut lists = futures_util::stream::iter(targets)
            .map(|(target, version)| history.verified_folded(target, version))
            .buffer_unordered(super::PREV_PULL_CONCURRENCY);
        let mut tags = BTreeSet::new();
        while let Some(list) = lists.try_next().await? {
            let list = list.ok_or_else(|| stow_error!("missing signed script history"))?;
            tags.extend(list.tags.into_iter().filter(|tag| {
                parse_records_tag(tag).is_some_and(|r| {
                    owners
                        .get(r.rustc_version)
                        .is_some_and(|tasks| tasks.contains(r.task_hash))
                })
            }));
        }
        let mut reads = futures_util::stream::iter(&tags)
            .map(|tag| async move { history.records(tag).await.map(|r| (tag, r)) })
            .buffer_unordered(super::RECORDS_PULL_CONCURRENCY);
        while let Some((tag, records)) = reads.try_next().await? {
            self.recover(tag, &records, policy)?;
        }
        if let Some((digest, owner)) = self.scripts.first_key_value() {
            return Err(stow_error!("no signed script {digest} for {}", owner.task));
        }
        let inspected = futures_util::stream::iter(self.singletons)
            .map(|(reference, (digest, size))| async move {
                if still_tagged(&history.session, &reference, digest, size).await? {
                    return Ok::<_, stow_types::error::Error>(None);
                }
                Ok(Some((destination(&reference, digest)?, (digest, size))))
            })
            .buffer_unordered(super::PREV_PULL_CONCURRENCY);
        futures_util::pin_mut!(inspected);
        while let Some(entry) = inspected.try_next().await? {
            if let Some((tag, layer)) = entry {
                self.ready.insert(tag, layer);
            }
        }
        Ok(self.ready)
    }
}

// The old tag is useful only as proof that the exact signed layer
// remains referenced. Never use its contents to construct a write.
async fn still_tagged(
    session: &stow_oci::RegistrySession,
    reference: &str,
    digest: &str,
    size: u64,
) -> stow_types::error::Result<bool> {
    let tag = oci_reference_tag(reference)
        .ok_or_else(|| stow_error!("invalid artifact reference {reference}"))?;
    let old = session.reference(&format!("{tag}{BUNDLE_TAG_SUFFIX}"))?;
    match session.pull_manifest(&old).await {
        Ok((bytes, _)) => Ok(bytes == stow_oci::bundle_manifest(digest, size)?),
        Err(e) if e.is_not_found() && !e.is_package_missing() => Ok(false),
        Err(e) => Err(stow_error!("inspect {old}: {e}")),
    }
}

pub async fn run(args: Args) -> stow_types::error::Result<()> {
    if args.prefix.is_empty()
        || args.prefix.len() > 64
        || !args
            .prefix
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return Err(stow_error!("expected a lowercase SHA-256 prefix"));
    }
    let version = WireRustcVersion::parse(args.rustc_version)
        .map_err(|e| stow_error!("rustc version: {e}"))?;
    let policy = Withdrawals::load()?;
    let history = PullContext::connect(&version).await?;
    let slices = published_slices(&history, &version).await?;
    if slices.is_empty() {
        return Err(stow_error!("no signed indexes for {version}"));
    }
    let tags = collisions(slices.iter().map(|s| &s.index), &policy, &args.prefix)?
        .resolve(&history, &policy)
        .await?;
    let credentials = RegistryCredentials::from_env()?;
    let http = RegistryHttp::new(TransportPolicy::PATIENT).await?;
    let budget = WriteBudget::from_env()?;
    let session =
        registry_base()?.push_session(&cache_repository(&version), &credentials, &http, &budget);
    let checked = tags.len();
    // Only manifests are transferred. Use the same bound as index reads.
    let retained = futures_util::stream::iter(tags)
        .map(|(tag, (digest, size))| {
            let session = &session;
            async move {
                let reference = session.reference(&tag)?;
                let created = stow_oci::retain_bundle(session, &reference, digest, size).await?;
                tracing::info!(tag, digest, created, "verified bundle reference");
                Ok::<_, stow_types::error::Error>(usize::from(created))
            }
        })
        .buffer_unordered(super::PREV_PULL_CONCURRENCY)
        .try_fold(0, |a, n| async move { Ok(a + n) })
        .await?;
    tracing::info!(%version,prefix=args.prefix,checked,retained,"verified live bundle references");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index_cmd::tests::{prev_index, record};
    use stow_types::records::{BuildRun, records_tag};

    #[tokio::test]
    async fn only_the_exact_singleton_manifest_keeps_its_original_tag() {
        use axum::{Router, http::StatusCode, routing::get};
        use stow_types::registry::sha256_digest;

        let digest = sha256_digest(b"live");
        let version = WireRustcVersion::parse("1.100.1").unwrap();
        let repo = cache_repository(&version);
        let original = stow_oci::bundle_manifest(&digest, 4).unwrap();
        let scope = format!("/v2/{}/manifests", repo.as_str());
        let server = Router::new()
            .route("/live.bundle", get(move || async move { original }))
            .route(
                "/gone.bundle",
                get(|| async {
                    (
                        StatusCode::NOT_FOUND,
                        axum::Json(serde_json::json!({"errors":[{"code":"MANIFEST_UNKNOWN"}]})),
                    )
                }),
            )
            .route(
                "/denied.bundle",
                get(|| async {
                    (
                        StatusCode::FORBIDDEN,
                        axum::Json(serde_json::json!({"errors":[{"code":"DENIED"}]})),
                    )
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().nest(&scope, server);
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let base = stow_oci::RegistryBase::parse(&format!("http://{addr}")).unwrap();
        let http = RegistryHttp::new(TransportPolicy::PATIENT).await.unwrap();
        let session = base.session(&repo, &http);
        let live = repo.reference("live");
        let gone = repo.reference("gone");
        let denied = repo.reference("denied");
        let moved = sha256_digest(b"next");
        let (found, changed, wrong_size, missing, refused) = tokio::join!(
            still_tagged(&session, &live, &digest, 4),
            still_tagged(&session, &live, &moved, 4),
            still_tagged(&session, &live, &digest, 5),
            still_tagged(&session, &gone, &digest, 4),
            still_tagged(&session, &denied, &digest, 4),
        );
        task.abort();
        assert!(found.unwrap());
        assert!(!changed.unwrap());
        assert!(!wrong_size.unwrap());
        assert!(!missing.unwrap());
        assert!(refused.is_err());
    }

    #[test]
    fn retain_both_prefixes_of_a_shared_host_script_from_different_targets() {
        let mut lib = record("aaaa1111");
        lib.target = stow_types::identity::TargetTriple::parse("aarch64-linux-android").unwrap();
        let mut target = prev_index(vec![record_to_index_row(&lib)], 1);
        target.header.target = lib.target.clone();
        let task = target.row_task_id(&target.rows[0]).unwrap();
        let mut script = record("bbbb2222");
        script.artifact_kind = ArtifactKind::BuildScript;
        script.bundle_digest = format!("sha256:{}", "b".repeat(64));
        let mut host = prev_index(Vec::new(), 1);
        let mut winner = record_to_index_row(&script);
        winner.bundle_digest = format!("sha256:{}", "a".repeat(64));
        winner.bundle_size += 10;
        script.oci_reference = row_oci_reference(&host.header, &winner);
        host.build_scripts.push(winner.clone());
        target
            .outputs
            .scripts
            .entry(task.clone())
            .or_default()
            .insert(
                script.compile_key.clone(),
                TaskOutput {
                    bundle_digest: script.bundle_digest.clone(),
                    invocation: script.unit_shape.invocation,
                },
            );
        let tag = records_tag(
            target.header.rustc_version.as_str(),
            &task,
            BuildRun {
                run_id: 10,
                run_attempt: 1,
            },
        );
        let records = BuildRecords {
            local_build: None,
            artifacts: vec![lib, script.clone()],
            ..Default::default()
        };
        let live = Withdrawals::default();
        let pick = |prefix| collisions([&target, &host].into_iter(), &live, prefix).unwrap();
        let selected = pick("a");
        assert!(selected.scripts.is_empty() && selected.singletons.is_empty());
        assert_eq!(
            selected.ready.values().copied().collect::<Vec<_>>(),
            [(winner.bundle_digest.as_str(), winner.bundle_size)]
        );
        let mut hidden = pick("b");
        assert!(hidden.ready.is_empty());
        assert_eq!(hidden.scripts.len(), 1);
        hidden.recover(&tag, &records, &live).unwrap();
        assert!(hidden.scripts.is_empty());
        assert_eq!(
            hidden.ready.values().copied().collect::<Vec<_>>(),
            [(script.bundle_digest.as_str(), script.bundle_size)]
        );
        let mut other = script.clone();
        other.unit_shape.invocation = stow_types::public_cache::UnitInvocation::Target;
        assert_ne!(other.unit_shape.invocation, script.unit_shape.invocation);
        for at in [1, 2] {
            let mut both = records.clone();
            both.artifacts.insert(at, other.clone());
            let mut plan = pick("b");
            plan.recover(&tag, &both, &live).unwrap();
            assert!(plan.scripts.is_empty());
            assert_eq!(plan.ready, hidden.ready);
        }
        let mut wrong_invocation = records.clone();
        wrong_invocation.artifacts[1] = other;
        let mut pending = pick("b");
        pending.recover(&tag, &wrong_invocation, &live).unwrap();
        assert_eq!(pending.scripts.len(), 1);
        assert!(pending.ready.is_empty());
        let mut foreign = records.clone();
        foreign.artifacts[0].crate_name =
            stow_types::identity::CrateName::parse("foreign").unwrap();
        assert!(pick("b").recover(&tag, &foreign, &live).is_err());
        let mut wrong = records.clone();
        wrong.artifacts[1].compile_key.push('a');
        assert!(pick("b").recover(&tag, &wrong, &live).is_err());
        let policy = Withdrawals::parse(&script.bundle_digest).unwrap();
        assert!(pick("b").recover(&tag, &records, &policy).is_err());
        let withdrawn = collisions([&host, &target].into_iter(), &policy, "").unwrap();
        assert!(withdrawn.ready.is_empty() && withdrawn.scripts.is_empty());
        assert_eq!(
            withdrawn.singletons[&script.oci_reference],
            (winner.bundle_digest.as_str(), winner.bundle_size)
        );
        target.outputs.missing = target.outputs.scripts.clone();
        let missing = collisions([&target, &host].into_iter(), &live, "").unwrap();
        assert!(missing.ready.is_empty() && missing.scripts.is_empty());
    }

    #[test]
    fn inspect_singletons_and_retain_distinct_live_layers() {
        let mut a = record_to_index_row(&record("aaaa1111"));
        a.bundle_digest = format!("sha256:{}", "a".repeat(64));
        a.output_instance = Some("1".repeat(64));
        let mut b = a.clone();
        b.bundle_digest = format!("sha256:{}", "b".repeat(64));
        b.output_instance = Some("2".repeat(64));
        let live = Withdrawals::default();
        let mut index = prev_index(vec![a.clone(), a.clone()], 1);
        let one = collisions([&index].into_iter(), &live, "a").unwrap();
        assert!(one.ready.is_empty());
        assert_eq!(
            one.singletons[&row_oci_reference(&index.header, &a)],
            (a.bundle_digest.as_str(), a.bundle_size)
        );
        let other_prefix = collisions([&index].into_iter(), &live, "b").unwrap();
        assert!(other_prefix.ready.is_empty() && other_prefix.singletons.is_empty());
        index.rows.push(b.clone());
        let tags = collisions([&index].into_iter(), &live, "aa").unwrap().ready;
        assert_eq!(tags.len(), 1);
        assert_eq!(
            tags.values().next(),
            Some(&(a.bundle_digest.as_str(), a.bundle_size))
        );
        assert!(
            collisions(
                [&index].into_iter(),
                &Withdrawals::parse(&b.bundle_digest).unwrap(),
                "a"
            )
            .is_err()
        );
        index.header.provisional = true;
        assert!(collisions([&index].into_iter(), &live, "a").is_err());
        index.header.provisional = false;
        index.rows[0].bundle_size += 1;
        assert!(collisions([&index].into_iter(), &live, "a").is_err());
        index.rows.clear();
        index.build_scripts = vec![a, b];
        assert_eq!(
            collisions([&index].into_iter(), &live, "b")
                .unwrap()
                .ready
                .len(),
            1
        );
    }
}
