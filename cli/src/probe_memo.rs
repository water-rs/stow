use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, RwLock};

use smol::lock::OnceCell;

/// A burst of build-script lookups should run each compiler probe once.
/// Only blocking lookup workers wait for an in-flight probe. The async
/// compiler path can read completed fingerprints and publish its own.
#[derive(Debug)]
pub struct ProbeMemo<K, V, const LIMIT: usize = { usize::MAX }> {
    entries: RwLock<HashMap<K, Arc<OnceCell<V>>>>,
}

impl<K, V, const LIMIT: usize> Default for ProbeMemo<K, V, LIMIT> {
    fn default() -> Self {
        Self {
            entries: RwLock::default(),
        }
    }
}

impl<K: Eq + Hash, V: Clone, const LIMIT: usize> ProbeMemo<K, V, LIMIT> {
    pub(crate) fn get(&self, key: &K) -> Option<V> {
        self.entries
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(key)?
            .get()
            .cloned()
    }

    fn update(&self, key: K, value: Option<V>) -> Arc<OnceCell<V>> {
        let mut entries = self
            .entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if entries.len() >= LIMIT && !entries.contains_key(&key) {
            entries.clear();
        }
        let cell = entries.entry(key).or_default();
        if let Some(value) = value {
            *cell = Arc::new(value.into());
        }
        let shared = Arc::clone(cell);
        drop(entries);
        shared
    }

    pub(crate) fn insert(&self, key: K, value: V) {
        self.update(key, Some(value));
    }

    /// Unsettled file identities cannot be shared. Leave failed probes
    /// uninitialized so the next caller can retry.
    pub(crate) fn probe<E>(
        &self,
        key: Option<K>,
        run: impl FnOnce() -> Result<V, E>,
    ) -> Result<V, E> {
        let Some(key) = key else { return run() };
        if let Some(value) = self.get(&key) {
            return Ok(value);
        }
        self.update(key, None)
            .get_or_try_init_blocking(run)
            .cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::ProbeMemo;
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn concurrent_probes_share_only_a_settled_identity() {
        let memo = ProbeMemo::<_, _>::default();
        let start = Barrier::new(8);
        let calls = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    start.wait();
                    let value = memo.probe(Some("cc"), || {
                        calls.fetch_add(1, Ordering::Relaxed);
                        assert_eq!(memo.get(&"cc"), None);
                        memo.probe(Some("c++"), || Ok::<_, ()>(42))
                    });
                    assert_eq!(value, Ok(42));
                });
            }
        });
        assert_eq!(calls.into_inner(), 1);
        assert_eq!(memo.get(&"c++"), Some(42));
        for expected in [1, 2] {
            assert_eq!(memo.probe(None, || Ok::<_, ()>(expected)), Ok(expected));
        }
    }

    #[test]
    fn failed_probes_retry_and_learned_fingerprints_replace_successes() {
        let memo = ProbeMemo::<_, _, 1>::default();
        assert_eq!(memo.probe(Some(1), || Err(())), Err(()));
        assert_eq!(memo.probe(Some(1), || Ok::<_, ()>(2)), Ok(2));
        memo.insert(1, 3);
        assert_eq!(memo.get(&1), Some(3));
        memo.insert(2, 4);
        assert_eq!(memo.get(&1), None);
        assert_eq!(memo.get(&2), Some(4));
    }
}
