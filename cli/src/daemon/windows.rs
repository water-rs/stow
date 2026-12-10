//! Windows: per-user named-pipe security and logon-session inspection.
//!
//! A pipe created without a security descriptor takes the default one,
//! which lets every local user read it. The daemon's pipe instead carries
//! a protected DACL with a single entry granting the current user's SID
//! full access, is the first instance of its name, and rejects remote
//! clients. `tokio`'s `ServerOptions` has no safe way to attach a
//! descriptor (its `create_with_security_attributes_raw` is the only
//! entry and is `unsafe`), so the descriptor is built here with the Win32
//! calls and handed to it.
//!
//! Task Scheduler tasks registered with `<LogonType>InteractiveToken` can
//! only launch when the target user owns an active or disconnected
//! interactive WTS logon session; [`has_interactive_logon_session`] checks
//! that before the daemon start path asks the scheduler to run the task.

use std::ffi::c_void;
use std::io;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::path::Path;
use std::ptr;

use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::Foundation::{HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    EqualSid, GetTokenInformation, LookupAccountNameW, LookupAccountSidW, PSECURITY_DESCRIPTOR,
    PSID, SECURITY_ATTRIBUTES, SID_NAME_USE, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::RemoteDesktop::{
    WTS_CONNECTSTATE_CLASS, WTS_CURRENT_SERVER_HANDLE, WTS_INFO_CLASS, WTS_SESSION_INFOW,
    WTSActive, WTSDisconnected, WTSDomainName, WTSEnumerateSessionsW, WTSFreeMemory,
    WTSQuerySessionInformationW, WTSUserName,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Create one instance of the daemon's pipe, accessible to the current
/// user alone. `first` makes the call fail when the name already exists.
pub fn create_server(name: &Path, first: bool) -> io::Result<NamedPipeServer> {
    let sid = current_user_sid()?;
    // D:P — a protected DACL, inheriting nothing; one allow entry giving
    // generic-all (GA) to the user's SID.
    let sddl = format!("D:P(A;;GA;;;{sid})");
    let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated and outlives the call, and
    // `descriptor` receives a block this function frees with `LocalFree`.
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &raw mut descriptor,
            ptr::null_mut(),
        )
    };
    if converted == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>())
            .expect("SECURITY_ATTRIBUTES is a few bytes"),
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let mut options = ServerOptions::new();
    options
        .first_pipe_instance(first)
        .reject_remote_clients(true);
    // SAFETY: `attributes` is a valid `SECURITY_ATTRIBUTES` pointing at the
    // descriptor above, and both live until after the call.
    let created = unsafe {
        options.create_with_security_attributes_raw(name, ptr::from_mut(&mut attributes).cast())
    };
    // SAFETY: `descriptor` was allocated by the conversion above and is
    // not used again.
    unsafe { LocalFree(descriptor) };
    created
}

/// The string form of the SID of the user this process runs as.
pub fn current_user_sid() -> io::Result<String> {
    with_current_user_sid(sid_to_string)
}

/// Whether the current user owns an active or disconnected interactive WTS
/// logon session on the local machine.
///
/// A Windows Task Scheduler task with `<LogonType>InteractiveToken` only
/// launches when the user has such a session. Non-interactive logons such as
/// `Start-Process -Credential` (`CreateProcessWithLogonW`), OpenSSH without a
/// desktop login, `WinRM`, or service accounts have none, so the start path
/// spawns the daemon directly instead of waiting on Task Scheduler.
#[must_use]
pub fn has_interactive_logon_session() -> bool {
    match has_interactive_logon_session_inner() {
        Ok(present) => present,
        Err(error) => {
            tracing::debug!(
                %error,
                "could not query interactive Windows logon sessions; treating session as non-interactive"
            );
            false
        }
    }
}

fn has_interactive_logon_session_inner() -> io::Result<bool> {
    with_current_user_sid(|current_sid| {
        let current_account = lookup_account_sid(current_sid).ok();
        let mut raw_sessions: *mut WTS_SESSION_INFOW = ptr::null_mut();
        let mut count = 0_u32;
        // SAFETY: `raw_sessions` receives a WTS-allocated array freed by
        // `WtsMemory` below.
        if unsafe {
            WTSEnumerateSessionsW(
                WTS_CURRENT_SERVER_HANDLE,
                0,
                1,
                &raw mut raw_sessions,
                &raw mut count,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let _guard = WtsMemory(raw_sessions.cast());
        if raw_sessions.is_null() || count == 0 {
            return Ok(false);
        }
        let len = usize::try_from(count).expect("u32 fits usize");
        // SAFETY: `WTSEnumerateSessionsW` succeeded with `count` elements in
        // `raw_sessions`, which stays allocated until `_guard` drops.
        let sessions = unsafe { std::slice::from_raw_parts(raw_sessions, len) };
        for session in sessions {
            if !session_state_is_interactive(session.SessionId, session.State) {
                continue;
            }
            let Some(wts_user) = wts_query_string(session.SessionId, WTSUserName) else {
                continue;
            };
            if wts_user.is_empty() {
                continue;
            }
            let wts_domain = wts_query_string(session.SessionId, WTSDomainName).unwrap_or_default();
            if let Some((ref current_domain, ref current_user)) = current_account
                && account_matches(current_domain, current_user, &wts_domain, &wts_user)
            {
                return Ok(true);
            }
            let qualified = if wts_domain.is_empty() {
                wts_user
            } else {
                format!("{wts_domain}\\{wts_user}")
            };
            // SAFETY: `sid_buffer` holds a valid SID from `LookupAccountNameW`
            // and `current_sid` is the valid SID from the current process token.
            if let Some(mut sid_buffer) = lookup_account_name_sid(&qualified)
                && unsafe { EqualSid(sid_buffer.as_mut_ptr().cast(), current_sid) } != 0
            {
                return Ok(true);
            }
        }
        Ok(false)
    })
}

/// Session 0 is the non-interactive Services session since Windows Vista.
/// Task Scheduler `InteractiveToken` runs in both active (`WTSActive`) and
/// locked/disconnected (`WTSDisconnected`) interactive user sessions.
const fn session_state_is_interactive(session_id: u32, state: WTS_CONNECTSTATE_CLASS) -> bool {
    session_id != 0 && (state == WTSActive || state == WTSDisconnected)
}

fn account_matches(
    current_domain: &str,
    current_user: &str,
    session_domain: &str,
    session_user: &str,
) -> bool {
    if session_user.is_empty() || current_user.is_empty() {
        return false;
    }
    if current_user.to_lowercase() != session_user.to_lowercase() {
        return false;
    }
    if current_domain.is_empty() || session_domain.is_empty() {
        return true;
    }
    current_domain.to_lowercase() == session_domain.to_lowercase()
}

struct WtsMemory(*mut c_void);

impl Drop for WtsMemory {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: pointer was allocated by a WTS API call and is freed once.
            unsafe { WTSFreeMemory(self.0) };
        }
    }
}

fn wts_query_string(session_id: u32, info_class: WTS_INFO_CLASS) -> Option<String> {
    let mut buffer: *mut u16 = ptr::null_mut();
    let mut bytes = 0_u32;
    // SAFETY: `buffer` receives a WTS-allocated UTF-16 string freed by
    // `WtsMemory` below.
    if unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            session_id,
            info_class,
            &raw mut buffer,
            &raw mut bytes,
        )
    } == 0
    {
        return None;
    }
    let _guard = WtsMemory(buffer.cast());
    if buffer.is_null() || bytes < 2 {
        return Some(String::new());
    }
    let units_len = usize::try_from(bytes / 2).expect("u32 fits usize");
    // SAFETY: `WTSQuerySessionInformationW` returned `bytes` bytes of UTF-16
    // data in `buffer`, alive until `_guard` drops.
    let units = unsafe { std::slice::from_raw_parts(buffer, units_len) };
    let end = units
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(units.len());
    Some(String::from_utf16_lossy(&units[..end]))
}

fn with_current_user_sid<T>(f: impl FnOnce(PSID) -> io::Result<T>) -> io::Result<T> {
    let mut raw_token: HANDLE = ptr::null_mut();
    // SAFETY: `raw_token` receives a handle owned by `OwnedHandle` below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut raw_token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw_token` was returned by `OpenProcessToken` above.
    let token = unsafe { OwnedHandle::from_raw_handle(raw_token) };
    let mut needed = 0_u32;
    // SAFETY: a null buffer of length zero asks only for the size; the
    // call fails with `ERROR_INSUFFICIENT_BUFFER` and sets `needed`.
    unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            ptr::null_mut(),
            0,
            &raw mut needed,
        );
    }
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    // `u64` elements keep the buffer aligned for the `TOKEN_USER` the
    // system writes into it.
    let mut buffer = vec![0_u64; usize::try_from(needed).expect("u32 fits usize").div_ceil(8)];
    // SAFETY: the buffer is at least `needed` bytes.
    let filled = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            needed,
            &raw mut needed,
        )
    };
    if filled == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call above filled the buffer with a `TOKEN_USER` whose
    // `User.Sid` points into `buffer`, which outlives `f`.
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    f(user.User.Sid)
}

fn sid_to_string(sid: PSID) -> io::Result<String> {
    let mut text: *mut u16 = ptr::null_mut();
    // SAFETY: `sid` is a valid SID alive for the call; `text` receives a
    // block freed below.
    if unsafe { ConvertSidToStringSidW(sid, &raw mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `text` is a NUL-terminated UTF-16 string from the call above.
    let sid_text = unsafe {
        let mut length = 0;
        while *text.add(length) != 0 {
            length += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(text, length))
    };
    // SAFETY: `text` was allocated by the conversion and is not used again.
    unsafe { LocalFree(text.cast()) };
    Ok(sid_text)
}

fn lookup_account_sid(sid: PSID) -> io::Result<(String, String)> {
    let mut name_len = 0_u32;
    let mut domain_len = 0_u32;
    let mut use_kind: SID_NAME_USE = 0;
    // SAFETY: null buffers with zero lengths query the required buffer sizes.
    unsafe {
        LookupAccountSidW(
            ptr::null(),
            sid,
            ptr::null_mut(),
            &raw mut name_len,
            ptr::null_mut(),
            &raw mut domain_len,
            &raw mut use_kind,
        );
    }
    if name_len == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut name = vec![0_u16; usize::try_from(name_len).expect("u32 fits usize")];
    let mut domain = vec![0_u16; usize::try_from(domain_len.max(1)).expect("u32 fits usize")];
    // SAFETY: buffers are sized to the lengths reported above.
    let ok = unsafe {
        LookupAccountSidW(
            ptr::null(),
            sid,
            name.as_mut_ptr(),
            &raw mut name_len,
            domain.as_mut_ptr(),
            &raw mut domain_len,
            &raw mut use_kind,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let name_len = usize::try_from(name_len)
        .expect("u32 fits usize")
        .min(name.len());
    let domain_len = usize::try_from(domain_len)
        .expect("u32 fits usize")
        .min(domain.len());
    Ok((
        String::from_utf16_lossy(&domain[..domain_len]),
        String::from_utf16_lossy(&name[..name_len]),
    ))
}

fn lookup_account_name_sid(account: &str) -> Option<Vec<u64>> {
    let wide: Vec<u16> = account.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sid_bytes = 0_u32;
    let mut domain_len = 0_u32;
    let mut use_kind: SID_NAME_USE = 0;
    // SAFETY: `wide` is NUL-terminated; zero lengths query the required sizes.
    unsafe {
        LookupAccountNameW(
            ptr::null(),
            wide.as_ptr(),
            ptr::null_mut(),
            &raw mut sid_bytes,
            ptr::null_mut(),
            &raw mut domain_len,
            &raw mut use_kind,
        );
    }
    if sid_bytes == 0 {
        return None;
    }
    let mut sid = vec![
        0_u64;
        usize::try_from(sid_bytes)
            .expect("u32 fits usize")
            .div_ceil(8)
    ];
    let mut domain = vec![0_u16; usize::try_from(domain_len.max(1)).expect("u32 fits usize")];
    // SAFETY: `sid` and `domain` are sized to at least `sid_bytes` and `domain_len`.
    let ok = unsafe {
        LookupAccountNameW(
            ptr::null(),
            wide.as_ptr(),
            sid.as_mut_ptr().cast(),
            &raw mut sid_bytes,
            domain.as_mut_ptr(),
            &raw mut domain_len,
            &raw mut use_kind,
        )
    };
    (ok != 0).then_some(sid)
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::System::RemoteDesktop::{
        WTSActive, WTSConnected, WTSDisconnected, WTSIdle, WTSListen,
    };

    use super::{account_matches, session_state_is_interactive};

    #[test]
    fn only_nonzero_active_or_disconnected_sessions_are_interactive() {
        assert!(!session_state_is_interactive(0, WTSActive));
        assert!(!session_state_is_interactive(0, WTSDisconnected));
        assert!(session_state_is_interactive(1, WTSActive));
        assert!(session_state_is_interactive(2, WTSDisconnected));
        assert!(!session_state_is_interactive(1, WTSListen));
        assert!(!session_state_is_interactive(1, WTSConnected));
        assert!(!session_state_is_interactive(1, WTSIdle));
    }

    #[test]
    fn account_matching_is_case_insensitive_and_distinguishes_users() {
        assert!(account_matches(
            "HOST",
            "runneradmin",
            "host",
            "RunnerAdmin"
        ));
        assert!(!account_matches("HOST", "watere2e", "HOST", "runneradmin"));
        assert!(!account_matches("CORP", "alice", "HOST", "alice"));
        assert!(account_matches("HOST", "alice", "", "alice"));
        assert!(!account_matches("HOST", "alice", "HOST", ""));
    }
}
