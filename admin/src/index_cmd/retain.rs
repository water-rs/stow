//! One-time retention of live bundles that shared their registry tag.

use std::collections::BTreeMap;

use futures_util::{StreamExt as _, TryStreamExt as _};
use stow_oci::{RegistryCredentials, RegistryHttp, TransportPolicy, WriteBudget};
use stow_types::identity::WireRustcVersion;
use stow_types::index::ArtifactIndex;
use stow_types::records::Withdrawals;
use stow_types::registry::{
    bundle_oci_reference, cache_repository, oci_reference_tag, row_oci_reference,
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

fn collisions<'a>(
    indexes: impl Iterator<Item = &'a ArtifactIndex>,
    withdrawn: &Withdrawals,
    prefix: &str,
) -> stow_types::error::Result<BTreeMap<String, (&'a str, u64)>> {
    let mut groups = BTreeMap::<String, BTreeMap<&str, u64>>::new();
    for index in indexes {
        if index.header.provisional {
            return Err(stow_error!("refusing provisional index"));
        }
        for row in index.rows.iter().chain(&index.build_scripts) {
            if withdrawn.excludes_row(row) {
                return Err(stow_error!("ineligible row {}", row.bundle_digest));
            }
            let reference = row_oci_reference(&index.header, row);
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
    let mut tags = BTreeMap::new();
    for (reference, layers) in groups {
        if layers.len() < 2 {
            continue;
        }
        for (digest, size) in layers {
            let dest = bundle_oci_reference(&reference, digest)
                .ok_or_else(|| stow_error!("invalid bundle {reference} {digest}"))?;
            let tag = oci_reference_tag(&dest)
                .ok_or_else(|| stow_error!("invalid destination {dest}"))?;
            if digest
                .strip_prefix("sha256:")
                .is_some_and(|d| d.starts_with(prefix))
            {
                tags.insert(tag.to_owned(), (digest, size));
            }
        }
    }
    Ok(tags)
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
    let tags = collisions(slices.iter().map(|s| &s.index), &policy, &args.prefix)?;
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
    use stow_types::records::record_to_index_row;

    #[test]
    fn retention_requires_distinct_eligible_bundles_at_the_same_reference() {
        let mut a = record_to_index_row(&record("aaaa1111"));
        a.bundle_digest = format!("sha256:{}", "a".repeat(64));
        a.output_instance = Some("1".repeat(64));
        let mut b = a.clone();
        b.bundle_digest = format!("sha256:{}", "b".repeat(64));
        b.output_instance = Some("2".repeat(64));
        let live = Withdrawals::default();
        let mut index = prev_index(vec![a.clone(), a.clone()], 1);
        assert!(
            collisions([&index].into_iter(), &live, "a")
                .unwrap()
                .is_empty()
        );
        index.rows.push(b.clone());
        let tags = collisions([&index].into_iter(), &live, "aa").unwrap();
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
            collisions([&index].into_iter(), &live, "b").unwrap().len(),
            1
        );
    }
}
