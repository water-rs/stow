//! The stable rustc a lane builds against, read straight from the Rust
//! release channel manifest — the same `channel-rust-stable.toml` lookup
//! the preheat workflows used to leave to the edge's scheduler-cached
//! copy. `pkg.rustc.version` parses to the numeric portion only
//! (`"1.98.1 (hash date)"` → `1.98.1`). The release history the launch
//! model's stable-release cadence counts is read from here too.

use stow_types::identity::{
    ChannelRustcRelease, STABLE_DIST_SERVER, WireRustcVersion, parse_channel_rustc_release,
    parse_channel_rustc_version,
};
use stow_types::stow_error;
use stow_types::transient::{Backoff, is_transient_status, retry_after_hint};
use zenwave::{Client as _, ResponseExt as _};

/// Manifest endpoint for the stable channel.
const CHANNEL_MANIFEST_URL: &str = "https://static.rust-lang.org/dist/channel-rust-stable.toml";

/// The list of every channel manifest ever published, one
/// `static.rust-lang.org/dist/<date>/channel-rust-<name>.toml` line each.
const MANIFESTS_URL: &str = "https://static.rust-lang.org/manifests.txt";

/// Rust's published release notes — one `Version X.Y.Z (YYYY-MM-DD)`
/// heading per stable release, point releases included.
const RELEASE_NOTES_URL: &str =
    "https://raw.githubusercontent.com/rust-lang/rust/master/RELEASES.md";

/// `GET url` → the response body.
pub async fn get_text(url: &str) -> stow_types::error::Result<String> {
    read_text(url, crate::REQUEST_TIMEOUT).await
}

/// One deadline covers the connection, redirects, body and all backoff.
/// Only an interrupted transfer can retry after a successful status.
/// Decode complete documents once, outside the retry loop.
async fn read_text(url: &str, timeout: std::time::Duration) -> stow_types::error::Result<String> {
    let request = async {
        let mut budget = Backoff::new();
        loop {
            let mut client = zenwave::client();
            let request = client
                .get(url)
                .map_err(|error| stow_error!("GET {url}: {error}"))?;
            let (message, hint) = match request.await {
                Ok(response) if response.status() == zenwave::StatusCode::OK => {
                    match response.into_bytes().await {
                        Ok(bytes) => {
                            return String::from_utf8(bytes.to_vec())
                                .map_err(|error| stow_error!("decode {url}: {error}"));
                        }
                        Err(error) => (error.to_string(), None),
                    }
                }
                Ok(response) => {
                    let status = response.status();
                    if !is_transient_status(status.as_u16()) {
                        return Err(stow_error!("GET {url}: HTTP {status}"));
                    }
                    (status.to_string(), retry_after_hint(response.headers()))
                }
                Err(error) => {
                    let retry = match &error {
                        zenwave::Error::Http { status, .. } => is_transient_status(status.as_u16()),
                        zenwave::Error::Io(_) => true,
                        _ => error.is_network_error() || error.is_timeout(),
                    };
                    if !retry {
                        return Err(stow_error!("GET {url}: {error}"));
                    }
                    let hint = error.response().and_then(|r| retry_after_hint(r.headers()));
                    (error.to_string(), hint)
                }
            };
            let Some(wait) = budget.next_wait(hint) else {
                return Err(stow_error!("GET {url}: {message}"));
            };
            tracing::warn!(%url, error = %message, ?wait, "retrying interrupted download");
            tokio::time::sleep(wait).await;
        }
    };
    tokio::time::timeout(timeout, request)
        .await
        .map_err(|_| stow_error!("GET {url} exceeded {timeout:?}"))?
}

/// `GET channel-rust-stable.toml` → the stable rustc version.
///
/// # Errors
/// Transport, status, or manifest-shape failures.
pub async fn stable_rustc_version() -> stow_types::error::Result<WireRustcVersion> {
    parse_channel_rustc_version(&get_text(CHANNEL_MANIFEST_URL).await?)
}

/// `GET https://static.rust-lang.org/dist/channel-rust-<version>.toml` → the
/// shipped stable release's full `rustc --version` string and commit hash.
///
/// Fails with an HTTP error when `<version>` has not yet shipped on
/// `static.rust-lang.org`, so release-day promotion can never read a
/// pre-release manifest by mistake.
///
/// # Errors
/// Transport, status (including `404` for an unshipped release), or
/// manifest-shape failures.
pub async fn shipped_rustc_release(
    version: &WireRustcVersion,
) -> stow_types::error::Result<ChannelRustcRelease> {
    let url = format!("{STABLE_DIST_SERVER}/dist/channel-rust-{version}.toml");
    let release = parse_channel_rustc_release(&get_text(&url).await?)?;
    if release.version != *version {
        return Err(stow_error!(
            "{url} advertised rustc {}, expected {version}",
            release.version
        ));
    }
    Ok(release)
}

/// `GET RELEASES.md` → Rust's release history, newest first.
///
/// # Errors
/// Transport or status failures.
pub async fn release_notes() -> stow_types::error::Result<String> {
    get_text(RELEASE_NOTES_URL).await
}

/// `GET manifests.txt` → every stable rustc release, oldest first.
///
/// # Errors
/// Transport or status failures, or a manifest list of an unknown shape.
pub async fn stable_releases() -> stow_types::error::Result<Vec<WireRustcVersion>> {
    parse_stable_releases(&get_text(MANIFESTS_URL).await?)
}

/// The stable releases `manifests.txt` lists: the
/// `channel-rust-<major>.<minor>.<patch>.toml` entries, once each however
/// often a release was re-published. The `channel-rust-stable.toml`,
/// `-beta`, `-nightly`, `<major>.<minor>` and pre-release entries are not
/// releases. Every line must be a `channel-rust-*.toml` path, so a reply
/// of another shape fails instead of reading as "no releases".
fn parse_stable_releases(text: &str) -> stow_types::error::Result<Vec<WireRustcVersion>> {
    let mut releases = std::collections::BTreeSet::new();
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let name = line
            .rsplit('/')
            .next()
            .and_then(|file| file.strip_prefix("channel-rust-"))
            .and_then(|file| file.strip_suffix(".toml"))
            .ok_or_else(|| stow_error!("manifests.txt line `{line}` is not a channel manifest"))?;
        if let Ok(version) = semver::Version::parse(name)
            && version.pre.is_empty()
            && version.build.is_empty()
        {
            releases.insert(version);
        }
    }
    if releases.is_empty() {
        return Err(stow_error!("manifests.txt lists no stable release"));
    }
    releases
        .into_iter()
        .map(|version| {
            WireRustcVersion::parse(version.to_string())
                .map_err(|error| stow_error!("release {version}: {error}"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{get_text, parse_stable_releases, read_text};
    use crate::test_server::{Loopback, Step};
    use std::time::Duration;

    fn reply(status: u16, body: &'static str) -> Step {
        Step::Respond {
            status,
            body,
            retry_after: None,
        }
    }

    fn interrupted() -> Step {
        Step::Stall {
            status: 200,
            body: "static.rust-lang.org/",
            content_length: 128,
        }
    }

    #[tokio::test]
    async fn interrupted_channel_download_resumes_with_a_whole_new_document() {
        let server = Loopback::start(vec![
            Step::Drop,
            interrupted(),
            reply(503, "busy"),
            reply(200, SAMPLE),
        ])
        .await;
        assert_eq!(get_text(&server.url).await.unwrap(), SAMPLE);
        assert_eq!(server.join().await.len(), 4);
    }

    #[tokio::test]
    async fn status_and_transport_errors_spend_one_budget() {
        let server = Loopback::start(vec![
            reply(429, "limited"),
            Step::Drop,
            reply(408, "timeout"),
            reply(502, "unavailable"),
            reply(200, SAMPLE),
        ])
        .await;
        let error = get_text(&server.url).await.unwrap_err();
        assert!(error.to_string().contains("502"), "{error}");
        assert_eq!(server.join().await.len(), 4);
    }

    #[tokio::test]
    async fn permanent_status_or_invalid_manifest_never_retries() {
        for status in [200, 206, 404] {
            let server =
                Loopback::start(vec![reply(status, "bad manifest"), reply(200, SAMPLE)]).await;
            let result = get_text(&server.url).await;
            if status == 200 {
                assert!(parse_stable_releases(&result.unwrap()).is_err());
            } else {
                assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains(&status.to_string())
                );
            }
            assert_eq!(server.join().await.len(), 1);
        }
    }

    #[tokio::test]
    async fn response_body_and_retry_after_share_the_download_deadline() {
        for step in [
            interrupted(),
            Step::Respond {
                status: 429,
                retry_after: Some(5),
                body: "busy",
            },
        ] {
            let server = Loopback::start(vec![step, reply(200, SAMPLE)]).await;
            let error = read_text(&server.url, Duration::from_secs(1))
                .await
                .unwrap_err();
            assert!(error.to_string().contains("exceeded"), "{error}");
            assert_eq!(server.join().await.len(), 1);
        }
    }

    const SAMPLE: &str = "\
static.rust-lang.org/dist/2016-03-08/channel-rust-nightly.toml
static.rust-lang.org/dist/2016-04-12/channel-rust-1.8.0.toml
static.rust-lang.org/dist/2016-04-14/channel-rust-1.8.0.toml
static.rust-lang.org/dist/2016-05-24/channel-rust-1.9.0.toml
static.rust-lang.org/dist/2026-10-01/channel-rust-1.99.0.toml
static.rust-lang.org/dist/2026-10-01/channel-rust-1.99.toml
static.rust-lang.org/dist/2026-10-01/channel-rust-stable.toml
static.rust-lang.org/dist/2026-10-15/channel-rust-1.99.1.toml
static.rust-lang.org/dist/2026-10-10/channel-rust-1.100.0-beta.2.toml
static.rust-lang.org/dist/2026-10-10/channel-rust-beta.toml
static.rust-lang.org/dist/2026-10-10/channel-rust-1.10.0.toml

";

    #[test]
    fn keeps_each_stable_release_once_in_version_order() {
        let releases = parse_stable_releases(SAMPLE).expect("parse");
        let names: Vec<String> = releases.iter().map(ToString::to_string).collect();
        assert_eq!(names, ["1.8.0", "1.9.0", "1.10.0", "1.99.0", "1.99.1"]);
    }

    #[test]
    fn a_reply_of_another_shape_fails() {
        for text in [
            "<html>moved</html>",
            "static.rust-lang.org/dist/2016-04-12/channel-rust-1.8.0.toml\nnot a path",
            "static.rust-lang.org/dist/2016-03-08/channel-rust-nightly.toml\n",
            "",
        ] {
            assert!(parse_stable_releases(text).is_err(), "{text:?}");
        }
    }
}
