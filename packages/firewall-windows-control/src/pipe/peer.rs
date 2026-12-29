use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{HANDLE, LUID};
use windows_sys::Win32::Security::{
    GetLengthSid, GetTokenInformation, RevertToSelf, TOKEN_QUERY, TOKEN_STATISTICS, TokenSessionId,
    TokenStatistics,
};
use windows_sys::Win32::System::Pipes::{GetNamedPipeClientSessionId, ImpersonateNamedPipeClient};
use windows_sys::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

use crate::security::{check, with_user_sid};

/// The kernel-authenticated user and logon of the caller. A reused session ID alone
/// cannot confirm a change from a previous logon.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CallerIdentity {
    sid: Vec<u8>,
    logon: (i32, u32),
    session: u32,
}

/// Trusted caller information captured after reading a complete request.
#[derive(Debug)]
pub struct Peer {
    pub identity: CallerIdentity,
    pub active_console: bool,
}

impl Peer {
    pub(crate) fn capture(pipe: HANDLE) -> io::Result<Self> {
        let mut session = 0;
        // SAFETY: pipe is open and connected, and session is valid for output.
        check(unsafe { GetNamedPipeClientSessionId(pipe, &mut session) })?;
        let identity = identity(&client_token(pipe)?)?;
        if identity.session != session {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "The firewall caller's token and connection sessions differ.",
            ));
        }
        let active_console = at_console(&identity);
        Ok(Self {
            identity,
            active_console,
        })
    }
}

fn client_token(pipe: HANDLE) -> io::Result<OwnedHandle> {
    // SAFETY: caller read the complete request from this connected pipe on this thread.
    check(unsafe { ImpersonateNamedPipeClient(pipe) })?;
    let _revert = Revert;
    let mut token: HANDLE = null_mut();
    // SAFETY: the pseudo handle identifies this thread. Opening as self permits TOKEN_QUERY on
    // a token at SecurityIdentification level without requiring any right in the caller's token.
    check(unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) })?;
    // SAFETY: OpenThreadToken returned a new handle with an exclusive owner.
    Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

struct Revert;

impl Drop for Revert {
    fn drop(&mut self) {
        // SAFETY: the guard is created only after this thread impersonates a pipe caller.
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

fn identity(token: &OwnedHandle) -> io::Result<CallerIdentity> {
    // SAFETY: with_user_sid gives access to a complete SID until the callback returns.
    let sid = with_user_sid(token, |sid| unsafe {
        std::slice::from_raw_parts(sid.cast::<u8>(), GetLengthSid(sid) as usize).to_vec()
    })?;
    let mut statistics = TOKEN_STATISTICS::default();
    let mut session = 0u32;
    let mut bytes = 0;
    // SAFETY: token is open and the buffers match the TokenSessionId and TokenStatistics ABI.
    unsafe {
        check(GetTokenInformation(
            token.as_raw_handle(),
            TokenSessionId,
            (&raw mut session).cast(),
            size_of::<u32>() as u32,
            &mut bytes,
        ))?;
        check(GetTokenInformation(
            token.as_raw_handle(),
            TokenStatistics,
            (&raw mut statistics).cast(),
            size_of::<TOKEN_STATISTICS>() as u32,
            &mut bytes,
        ))?;
    }
    let LUID { HighPart, LowPart } = statistics.AuthenticationId;
    Ok(CallerIdentity {
        sid,
        logon: (HighPart, LowPart),
        session,
    })
}

fn at_console(caller: &CallerIdentity) -> bool {
    // SAFETY: the call has no arguments and returns a snapshot of the physical console session.
    let active = unsafe { WTSGetActiveConsoleSessionId() };
    if matches!(active, 0 | u32::MAX) || caller.session != active {
        return false;
    }
    let mut user: HANDLE = null_mut();
    // SAFETY: user is valid for output. LocalSystem can query the logged-on user's primary token.
    if unsafe { WTSQueryUserToken(active, &mut user) } == 0 {
        return false;
    }
    // SAFETY: WTSQueryUserToken succeeded and returned a new, owned handle.
    let user = unsafe { OwnedHandle::from_raw_handle(user) };
    // SAFETY: the argument-free call rechecks the physical console after token capture.
    identity(&user).is_ok_and(|user| user == *caller)
        && unsafe { WTSGetActiveConsoleSessionId() == active }
}
