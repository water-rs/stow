//! Watching the daemon's Unix listening socket and runtime directory so a
//! daemon whose endpoint is unlinked, moved, or replaced exits cleanly instead
//! of staying resident forever (stow#1839).
//!
//! On macOS the watch uses `kqueue` (`EVFILT_VNODE` on an `O_EVTONLY`
//! descriptor for the runtime directory); on Linux it uses `inotify` on the
//! runtime directory. Both wake the daemon only on filesystem events — zero
//! idle polling — and close automatically on `exec`.

use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

/// The filesystem identity of the bound Unix socket file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketIdentity {
    dev: u64,
    ino: u64,
}

impl SocketIdentity {
    /// Inspect `path` without following a final symlink. Returns `Ok(None)`
    /// when `path` or an ancestor directory is already absent.
    ///
    /// # Errors
    ///
    /// Inspecting `path` fails for a reason other than absence.
    pub fn of(path: &Path) -> io::Result<Option<Self>> {
        match std::fs::symlink_metadata(path) {
            Ok(metadata) => Ok(Some(Self {
                dev: metadata.dev(),
                ino: metadata.ino(),
            })),
            Err(error) if is_missing(&error) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Whether `path` currently resolves to this exact filesystem entry.
    #[must_use]
    pub fn matches(self, path: &Path) -> bool {
        Self::of(path).ok().flatten() == Some(self)
    }
}

fn is_missing(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(libc::ENOTDIR)
}

/// Resolves when the daemon's Unix socket or runtime directory is deleted,
/// moved, or replaced.
#[derive(Debug)]
pub struct EndpointWatch {
    endpoint: PathBuf,
    identity: Option<SocketIdentity>,
    watch: Option<imp::Watch>,
}

impl EndpointWatch {
    /// A watch that is already triggered because the endpoint disappeared
    /// before watching began.
    #[must_use]
    pub const fn already_gone(endpoint: PathBuf) -> Self {
        Self {
            endpoint,
            identity: None,
            watch: None,
        }
    }

    /// Arm a watch on `run_dir` and `endpoint` expecting `identity`.
    ///
    /// The kernel watch is registered before re-checking `endpoint`, so a
    /// deletion racing with startup is never missed.
    ///
    /// # Errors
    ///
    /// Creating or registering the OS watch fails.
    pub fn arm(run_dir: &Path, endpoint: PathBuf, identity: SocketIdentity) -> io::Result<Self> {
        let Some(watch) = imp::Watch::arm(run_dir, &endpoint)? else {
            return Ok(Self::already_gone(endpoint));
        };
        if !identity.matches(&endpoint) {
            return Ok(Self::already_gone(endpoint));
        }
        Ok(Self {
            endpoint,
            identity: Some(identity),
            watch: Some(watch),
        })
    }

    /// Wait until the endpoint or its runtime directory is removed, moved, or
    /// replaced.
    ///
    /// # Errors
    ///
    /// Waiting on the underlying kernel descriptor fails.
    pub async fn gone(self) -> io::Result<()> {
        let (Some(watch), Some(identity)) = (self.watch, self.identity) else {
            return Ok(());
        };
        watch.wait_gone(&self.endpoint, identity).await
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::ffi::CString;
    use std::io;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::Path;

    use tokio::io::Interest;
    use tokio::io::unix::AsyncFd;

    use super::{SocketIdentity, is_missing};

    /// `open(O_EVTONLY)` rejects Unix domain sockets (`EOPNOTSUPP`) on macOS,
    /// so we watch the runtime directory itself: unlinking or renaming
    /// `daemon.sock` delivers `NOTE_WRITE`, and removing, renaming, or
    /// revoking the runtime directory delivers `NOTE_DELETE` / `NOTE_RENAME` /
    /// `NOTE_REVOKE`.
    const VNODE_DIR_FLAGS: u32 =
        libc::NOTE_WRITE | libc::NOTE_DELETE | libc::NOTE_RENAME | libc::NOTE_REVOKE;

    fn open_evtonly(path: &Path) -> io::Result<Option<OwnedFd>> {
        let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "path contains an interior NUL byte",
            )
        })?;
        // SAFETY: `c_path` is NUL-terminated for the duration of `open`.
        let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_EVTONLY | libc::O_CLOEXEC) };
        if fd < 0 {
            let error = io::Error::last_os_error();
            if is_missing(&error) {
                return Ok(None);
            }
            return Err(error);
        }
        // SAFETY: `fd` is a newly opened descriptor owned exclusively here.
        Ok(Some(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    #[derive(Debug)]
    pub(super) struct Watch {
        queue: AsyncFd<OwnedFd>,
        run_dir_fd: OwnedFd,
    }

    impl Watch {
        pub(super) fn arm(run_dir: &Path, _endpoint: &Path) -> io::Result<Option<Self>> {
            let Some(run_dir_fd) = open_evtonly(run_dir)? else {
                return Ok(None);
            };
            // SAFETY: `kqueue` takes no pointers and returns a new descriptor or -1.
            let queue = unsafe { libc::kqueue() };
            if queue < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `queue` is a newly created kqueue descriptor owned here.
            let queue = unsafe { OwnedFd::from_raw_fd(queue) };
            // SAFETY: `F_SETFD` on a descriptor owned by this function.
            if unsafe { libc::fcntl(queue.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                return Err(io::Error::last_os_error());
            }
            let change = libc::kevent {
                ident: usize::try_from(run_dir_fd.as_raw_fd()).expect("non-negative fd"),
                filter: libc::EVFILT_VNODE,
                flags: libc::EV_ADD | libc::EV_CLEAR | libc::EV_RECEIPT,
                fflags: VNODE_DIR_FLAGS,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            // SAFETY: a zeroed `kevent` is plain integers and a null pointer.
            let mut receipt: libc::kevent = unsafe { std::mem::zeroed() };
            // SAFETY: one change in, one receipt out, both valid for the call.
            let registered = unsafe {
                libc::kevent(
                    queue.as_raw_fd(),
                    &raw const change,
                    1,
                    &raw mut receipt,
                    1,
                    std::ptr::null(),
                )
            };
            if registered < 0 {
                return Err(io::Error::last_os_error());
            }
            if registered == 1 && receipt.flags & libc::EV_ERROR != 0 && receipt.data != 0 {
                let errno = i32::try_from(receipt.data).expect("an errno fits i32");
                return Err(io::Error::from_raw_os_error(errno));
            }
            // SAFETY: `queue` is an `OwnedFd` owned exclusively by `AsyncFd`.
            let queue = unsafe { AsyncFd::register_with_interest(queue, Interest::READABLE) }?;
            Ok(Some(Self { queue, run_dir_fd }))
        }

        pub(super) async fn wait_gone(
            self,
            endpoint: &Path,
            identity: SocketIdentity,
        ) -> io::Result<()> {
            let run_dir_ident =
                usize::try_from(self.run_dir_fd.as_raw_fd()).expect("non-negative fd");
            loop {
                let mut guard = self.queue.readable().await?;
                let mut dir_removed = false;
                loop {
                    // SAFETY: a zeroed `kevent` is plain integers and a null pointer.
                    let mut events: [libc::kevent; 8] = unsafe { std::mem::zeroed() };
                    let result = guard.try_io(|queue| {
                        let timeout = libc::timespec {
                            tv_sec: 0,
                            tv_nsec: 0,
                        };
                        loop {
                            // SAFETY: zero changes, `events` holds 8 output slots, zero timeout.
                            let count = unsafe {
                                libc::kevent(
                                    queue.as_raw_fd(),
                                    std::ptr::null(),
                                    0,
                                    events.as_mut_ptr(),
                                    i32::try_from(events.len()).expect("8 fits i32"),
                                    &raw const timeout,
                                )
                            };
                            if count > 0 {
                                return Ok(usize::try_from(count).expect("positive kevent count"));
                            }
                            if count == 0 {
                                return Err(io::Error::from(io::ErrorKind::WouldBlock));
                            }
                            let error = io::Error::last_os_error();
                            if error.kind() != io::ErrorKind::Interrupted {
                                return Err(error);
                            }
                        }
                    });
                    match result {
                        Ok(Ok(count)) => {
                            for event in &events[..count] {
                                if event.filter == libc::EVFILT_VNODE
                                    && event.ident == run_dir_ident
                                    && event.fflags
                                        & (libc::NOTE_DELETE
                                            | libc::NOTE_RENAME
                                            | libc::NOTE_REVOKE)
                                        != 0
                                {
                                    dir_removed = true;
                                }
                            }
                        }
                        Ok(Err(error)) => return Err(error),
                        Err(_would_block) => break,
                    }
                }
                if dir_removed || !identity.matches(endpoint) {
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::ffi::CString;
    use std::io;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::Path;

    use tokio::io::Interest;
    use tokio::io::unix::AsyncFd;

    use super::{SocketIdentity, is_missing};

    /// Watch the runtime directory for unlinks (`IN_DELETE`), renames out
    /// (`IN_MOVED_FROM`), replacements moved in from another directory via
    /// `rename(2)` (`IN_MOVED_TO`, which Linux `fsnotify_move` emits on the
    /// destination directory without `IN_DELETE` or `IN_MOVED_FROM`), and
    /// removal or renaming of the directory itself (`IN_DELETE_SELF` /
    /// `IN_MOVE_SELF`).
    const WATCH_MASK: u32 = libc::IN_DELETE
        | libc::IN_MOVED_FROM
        | libc::IN_MOVED_TO
        | libc::IN_DELETE_SELF
        | libc::IN_MOVE_SELF;

    #[derive(Debug)]
    pub(super) struct Watch {
        fd: AsyncFd<OwnedFd>,
    }

    impl Watch {
        pub(super) fn arm(run_dir: &Path, _endpoint: &Path) -> io::Result<Option<Self>> {
            let c_dir = CString::new(run_dir.as_os_str().as_bytes()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "path contains an interior NUL byte",
                )
            })?;
            // SAFETY: `inotify_init1` takes only flags and returns a new fd or -1.
            let raw = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `raw` is a newly created inotify descriptor owned here.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            // SAFETY: `c_dir` is NUL-terminated for the duration of `inotify_add_watch`.
            let wd = unsafe { libc::inotify_add_watch(fd.as_raw_fd(), c_dir.as_ptr(), WATCH_MASK) };
            if wd < 0 {
                let error = io::Error::last_os_error();
                if is_missing(&error) {
                    return Ok(None);
                }
                return Err(error);
            }
            // SAFETY: `fd` is an `OwnedFd` owned exclusively by `AsyncFd`.
            let fd = unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE) }?;
            Ok(Some(Self { fd }))
        }

        pub(super) async fn wait_gone(
            self,
            endpoint: &Path,
            identity: SocketIdentity,
        ) -> io::Result<()> {
            let mut buffer = [0u8; 4096];
            loop {
                let mut guard = self.fd.readable().await?;
                loop {
                    let result = guard.try_io(|fd| {
                        // SAFETY: `buffer` is valid writable memory of `buffer.len()` bytes.
                        let read = unsafe {
                            libc::read(fd.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len())
                        };
                        if read >= 0 {
                            Ok(usize::try_from(read).expect("non-negative read count"))
                        } else {
                            Err(io::Error::last_os_error())
                        }
                    });
                    match result {
                        Ok(Ok(0)) | Err(_) => break,
                        Ok(Ok(_)) => {}
                        Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {}
                        Ok(Err(error)) => return Err(error),
                    }
                }
                if !identity.matches(endpoint) {
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
mod imp {
    use std::io;
    use std::path::Path;
    use std::time::Duration;

    use super::SocketIdentity;

    #[derive(Debug)]
    pub(super) struct Watch;

    impl Watch {
        pub(super) fn arm(_run_dir: &Path, _endpoint: &Path) -> io::Result<Option<Self>> {
            Ok(Some(Self))
        }

        pub(super) async fn wait_gone(
            self,
            endpoint: &Path,
            identity: SocketIdentity,
        ) -> io::Result<()> {
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            loop {
                interval.tick().await;
                if !identity.matches(endpoint) {
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;
    use std::time::Duration;

    use super::{EndpointWatch, SocketIdentity};

    const BOUND: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn unlinking_the_socket_triggers_the_watch() {
        let dir = tempfile::tempdir().expect("tempdir");
        let run_dir = dir.path().join("run");
        std::fs::create_dir(&run_dir).expect("run dir");
        let endpoint = run_dir.join("daemon.sock");
        let _listener = UnixListener::bind(&endpoint).expect("bind");
        let identity = SocketIdentity::of(&endpoint)
            .expect("inspect")
            .expect("socket exists");
        let watch = EndpointWatch::arm(&run_dir, endpoint.clone(), identity).expect("arm");

        std::fs::remove_file(&endpoint).expect("unlink socket");
        tokio::time::timeout(BOUND, watch.gone())
            .await
            .expect("watch resolved promptly")
            .expect("watch succeeded");
    }

    #[tokio::test]
    async fn removing_the_run_directory_triggers_the_watch() {
        let dir = tempfile::tempdir().expect("tempdir");
        let run_dir = dir.path().join("run");
        std::fs::create_dir(&run_dir).expect("run dir");
        let endpoint = run_dir.join("daemon.sock");
        let _listener = UnixListener::bind(&endpoint).expect("bind");
        let identity = SocketIdentity::of(&endpoint)
            .expect("inspect")
            .expect("socket exists");
        let watch = EndpointWatch::arm(&run_dir, endpoint, identity).expect("arm");

        std::fs::remove_dir_all(&run_dir).expect("remove run dir");
        tokio::time::timeout(BOUND, watch.gone())
            .await
            .expect("watch resolved promptly")
            .expect("watch succeeded");
    }

    #[tokio::test]
    async fn renaming_the_run_directory_triggers_the_watch() {
        let dir = tempfile::tempdir().expect("tempdir");
        let run_dir = dir.path().join("run");
        std::fs::create_dir(&run_dir).expect("run dir");
        let endpoint = run_dir.join("daemon.sock");
        let _listener = UnixListener::bind(&endpoint).expect("bind");
        let identity = SocketIdentity::of(&endpoint)
            .expect("inspect")
            .expect("socket exists");
        let watch = EndpointWatch::arm(&run_dir, endpoint, identity).expect("arm");

        std::fs::rename(&run_dir, dir.path().join("run-moved")).expect("rename run dir");
        tokio::time::timeout(BOUND, watch.gone())
            .await
            .expect("watch resolved promptly")
            .expect("watch succeeded");
    }

    #[tokio::test]
    async fn replacing_the_socket_triggers_the_watch_and_changes_identity() {
        let dir = tempfile::tempdir().expect("tempdir");
        let run_dir = dir.path().join("run");
        std::fs::create_dir(&run_dir).expect("run dir");
        let endpoint = run_dir.join("daemon.sock");
        let _listener = UnixListener::bind(&endpoint).expect("bind");
        let identity = SocketIdentity::of(&endpoint)
            .expect("inspect")
            .expect("socket exists");
        let watch = EndpointWatch::arm(&run_dir, endpoint.clone(), identity).expect("arm");

        std::fs::remove_file(&endpoint).expect("unlink");
        let _replacement = UnixListener::bind(&endpoint).expect("rebind");
        assert!(
            !identity.matches(&endpoint),
            "replacement socket has a new identity"
        );
        tokio::time::timeout(BOUND, watch.gone())
            .await
            .expect("watch resolved promptly")
            .expect("watch succeeded");
    }

    #[tokio::test]
    async fn atomically_renaming_a_socket_from_another_directory_over_endpoint_triggers_the_watch()
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let run_dir = dir.path().join("run");
        std::fs::create_dir(&run_dir).expect("run dir");
        let other_dir = dir.path().join("other");
        std::fs::create_dir(&other_dir).expect("other dir");
        let endpoint = run_dir.join("daemon.sock");
        let _listener = UnixListener::bind(&endpoint).expect("bind");
        let identity = SocketIdentity::of(&endpoint)
            .expect("inspect")
            .expect("socket exists");
        let watch = EndpointWatch::arm(&run_dir, endpoint.clone(), identity).expect("arm");

        let replacement_path = other_dir.join("replacement.sock");
        let _replacement = UnixListener::bind(&replacement_path).expect("bind replacement");
        std::fs::rename(&replacement_path, &endpoint).expect("atomic rename over endpoint");
        assert!(
            !identity.matches(&endpoint),
            "replacement socket has a new identity"
        );
        tokio::time::timeout(BOUND, watch.gone())
            .await
            .expect("watch resolved promptly")
            .expect("watch succeeded");
    }

    #[tokio::test]
    async fn unrelated_run_directory_churn_does_not_trigger_the_watch() {
        let dir = tempfile::tempdir().expect("tempdir");
        let run_dir = dir.path().join("run");
        std::fs::create_dir(&run_dir).expect("run dir");
        let other_dir = dir.path().join("other");
        std::fs::create_dir(&other_dir).expect("other dir");
        let endpoint = run_dir.join("daemon.sock");
        let _listener = UnixListener::bind(&endpoint).expect("bind");
        let identity = SocketIdentity::of(&endpoint)
            .expect("inspect")
            .expect("socket exists");
        let watch = EndpointWatch::arm(&run_dir, endpoint, identity).expect("arm");

        let scratch = run_dir.join("ready.sock");
        std::fs::write(&scratch, b"x").expect("write");
        std::fs::remove_file(&scratch).expect("remove");

        let other_file = other_dir.join("other-ready.sock");
        std::fs::write(&other_file, b"y").expect("write other");
        std::fs::rename(&other_file, run_dir.join("other-ready.sock"))
            .expect("rename into run dir");

        let pending = tokio::time::timeout(Duration::from_millis(150), watch.gone()).await;
        assert!(pending.is_err(), "unrelated churn must not fire the watch");
    }

    #[tokio::test]
    async fn an_already_missing_endpoint_resolves_immediately() {
        let dir = tempfile::tempdir().expect("tempdir");
        let run_dir = dir.path().join("run");
        std::fs::create_dir(&run_dir).expect("run dir");
        let endpoint = run_dir.join("daemon.sock");
        let _listener = UnixListener::bind(&endpoint).expect("bind");
        let identity = SocketIdentity::of(&endpoint)
            .expect("inspect")
            .expect("socket exists");
        std::fs::remove_file(&endpoint).expect("unlink before arm");

        let watch = EndpointWatch::arm(&run_dir, endpoint, identity).expect("arm");
        tokio::time::timeout(BOUND, watch.gone())
            .await
            .expect("resolved immediately")
            .expect("watch succeeded");
    }
}
