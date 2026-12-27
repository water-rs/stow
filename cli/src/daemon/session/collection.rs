//! One automatic collector per cache directory. A session opening and a
//! lease being released have different collection policies. Keep the
//! latest request of each kind while a sweep is walking the filesystem.

use std::path::Path;
use std::sync::{Arc, OnceLock};

use tokio::sync::watch;

use crate::build_dirs::{self, Collected, Policy};
use crate::config::StowConfig;
use crate::state_db::StateDb;
use stow_types::error::Result;

#[derive(Clone, Debug, Default)]
pub(super) struct Collection(Arc<OnceLock<Requests>>);

impl Collection {
    pub(super) async fn drain(&self) {
        if let Some(requests) = self.0.get() {
            requests.shutdown.send_replace(());
            requests.shutdown.closed().await;
        }
    }

    pub(super) fn for_cache(&self, config: &StowConfig) -> Requests {
        self.0.get_or_init(|| {
            let dir = config.cache_dir.clone();
            let db = config.state_db.clone();
            let (requests, mut worker) = Worker::channel(super::build_dir_policy(config));
            tokio::spawn(async move {
                while let Some(result) = worker.next(&db, &dir).await {
                    if let Err(error) = result {
                        tracing::warn!(%error, cache_dir = %dir.display(), "build directory collection failed");
                    }
                }
            });
            requests
        }).clone()
    }
}

#[derive(Clone, Debug)]
pub(super) struct Requests {
    shutdown: watch::Sender<()>,
    open: watch::Sender<Policy>,
    release: watch::Sender<Policy>,
}

impl Requests {
    pub(super) fn opened(&self, policy: Policy) {
        self.open.send_replace(policy);
    }

    pub(super) fn released(&self, policy: Policy) {
        self.release.send_replace(policy);
    }
}

struct Worker {
    shutdown: watch::Receiver<()>,
    open: watch::Receiver<Policy>,
    release: watch::Receiver<Policy>,
}

impl Worker {
    fn channel(policy: Policy) -> (Requests, Self) {
        let (shutdown, stop) = watch::channel(());
        let (open, starts) = watch::channel(policy);
        let (release, ends) = watch::channel(policy);
        (
            Requests {
                shutdown,
                open,
                release,
            },
            Self {
                shutdown: stop,
                open: starts,
                release: ends,
            },
        )
    }

    async fn next(&mut self, db: &StateDb, dir: &Path) -> Option<Result<Option<Collected>>> {
        // Take the policy before awaiting any I/O. An event during that
        // I/O remains unread and causes a fresh check after this one.
        tokio::select! {
            // Drain accepted work before acknowledging shutdown. Session
            // exits take priority because they release directory leases.
            biased;
            Ok(()) = self.release.changed() => {
                let policy = *self.release.borrow_and_update();
                Some(async {
                    let pool = db.pool(dir).await?;
                    build_dirs::collect_after_session(&pool, dir, policy).await.inspect(|result| report(result.as_ref(), dir, "collected build directories after session"))
                }.await)
            }
            Ok(()) = self.open.changed() => {
                let policy = *self.open.borrow_and_update();
                Some(async {
                    let pool = db.pool(dir).await?;
                    build_dirs::collect_if_due(&pool, dir, policy).await.inspect(|result| report(result.as_ref(), dir, "collected build directories"))
                }.await)
            }
            _ = self.shutdown.changed() => None,
        }
    }
}

fn report(collected: Option<&Collected>, dir: &Path, message: &str) {
    if let Some(collected) = collected.filter(|c| !c.removed.is_empty()) {
        tracing::info!(
            cache_dir = %dir.display(),
            removed = collected.removed.len(),
            reclaimed_bytes = collected.reclaimed_bytes,
            locked = collected.locked.len(),
            "{message}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{Policy, StateDb, Worker, build_dirs};
    use std::time::Duration;

    fn pressure() -> Policy {
        Policy {
            min_free_bytes: u64::MAX,
            ..Policy::unbounded(Duration::MAX)
        }
    }

    #[tokio::test]
    async fn an_exit_during_a_sweep_rechecks_released_leases_once() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let db = StateDb::default();
        let pool = db.pool(dir).await.unwrap();
        let placed = dir
            .join(build_dirs::BUILD_DIR_PARENT)
            .join("aa/11111111111111");
        let lease = build_dirs::lease(&placed).unwrap();
        std::fs::write(placed.join("output"), b"compiled").unwrap();

        let (tx, mut worker) = Worker::channel(pressure());
        tx.opened(pressure());
        let first = {
            let mut first = std::pin::pin!(worker.next(&db, dir));
            // Hold the only writer until the first sweep has taken its request.
            let writer = pool.acquire().await.unwrap();
            assert!(futures_util::poll!(&mut first).is_pending());
            for _ in 0..8 {
                tx.released(pressure());
            }
            drop(writer);
            first.await.unwrap().unwrap().unwrap()
        };
        assert_eq!(
            first.removed,
            [] as [(std::path::PathBuf, build_dirs::Reason); 0]
        );
        assert_eq!(first.locked, std::slice::from_ref(&placed));
        drop(lease);
        tx.released(pressure());
        drop(tx);
        let next = worker.next(&db, dir).await.unwrap().unwrap().unwrap();
        assert_eq!(next.removed, [(placed, build_dirs::Reason::LowDisk)]);
        assert!(worker.next(&db, dir).await.is_none());
        db.close().await;
    }

    #[tokio::test]
    async fn shutdown_drains_pending_work_with_session_handles_alive() {
        let temp = tempfile::tempdir().unwrap();
        let db = StateDb::default();
        let (tx, mut worker) = Worker::channel(pressure());
        let collection = super::Collection::default();
        collection.0.set(tx.clone()).unwrap();
        tx.opened(pressure());
        tx.released(pressure());
        let ((), ()) = tokio::join!(collection.drain(), async move {
            for _ in 0..2 {
                worker.next(&db, temp.path()).await.unwrap().unwrap();
            }
            assert!(worker.next(&db, temp.path()).await.is_none());
            drop(worker);
            db.close().await;
        });
        assert!(tx.open.is_closed());
    }

    #[tokio::test]
    async fn a_failed_collection_leaves_both_triggers_usable() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let (tx, mut worker) = Worker::channel(pressure());
        tx.released(pressure());
        assert!(worker.next(&StateDb::closed(), dir).await.unwrap().is_err());
        let db = StateDb::default();
        for _ in 0..8 {
            tx.opened(pressure());
            tx.released(pressure());
        }
        for _ in 0..2 {
            assert!(worker.next(&db, dir).await.unwrap().unwrap().is_some());
        }
        assert!(futures_util::poll!(Box::pin(worker.next(&db, dir))).is_pending());
        tx.released(pressure());
        drop(tx);
        assert!(worker.next(&db, dir).await.unwrap().unwrap().is_some());
        assert!(worker.next(&db, dir).await.is_none());
        db.close().await;
    }
}
