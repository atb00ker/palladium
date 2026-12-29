use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, IsWellKnownSid, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser, WinLocalSystemSid,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub(crate) fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain([0]).collect()
}

pub(crate) fn check(success: i32) -> io::Result<()> {
    if success == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    pub(crate) fn parse(text: &str) -> io::Result<Self> {
        let name = wide(text);
        let mut pointer = null_mut();
        // SAFETY: name is nul terminated and pointer is valid to receive the new descriptor.
        check(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                name.as_ptr(),
                SDDL_REVISION_1,
                &mut pointer,
                null_mut(),
            )
        })?;
        Ok(Self(pointer))
    }

    /// Wraps a descriptor allocated by Windows and freed by LocalFree.
    pub(crate) unsafe fn from_raw(pointer: PSECURITY_DESCRIPTOR) -> Self {
        Self(pointer)
    }

    pub(crate) fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.0
    }

    pub(crate) fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: Windows allocated the descriptor with LocalAlloc and ownership is exclusive.
        unsafe { LocalFree(self.0) };
    }
}

fn process_token() -> io::Result<OwnedHandle> {
    let mut token: HANDLE = null_mut();
    // SAFETY: GetCurrentProcess returns a process pseudo handle and token is a valid out pointer.
    check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) })?;
    // SAFETY: OpenProcessToken succeeded and returned a new handle owned by this process.
    Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

// A token user result embeds a pointer into its own buffer. Leave room for the largest SID,
// and use TOKEN_USER alignment and a callback to keep the buffer at a stable address.
pub(crate) fn with_user_sid<T>(
    token: &OwnedHandle,
    inspect: impl FnOnce(PSID) -> T,
) -> io::Result<T> {
    #[repr(C)]
    struct Buffer {
        user: TOKEN_USER,
        sid: [u8; windows_sys::Win32::Security::SECURITY_MAX_SID_SIZE as usize],
    }

    let mut buffer = Buffer {
        user: TOKEN_USER::default(),
        sid: [0; windows_sys::Win32::Security::SECURITY_MAX_SID_SIZE as usize],
    };
    let mut bytes = 0;
    // SAFETY: token is open and both out pointers are valid. The buffer can hold TOKEN_USER and
    // the largest possible SID, and remains in scope and in place until inspect returns.
    check(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            (&raw mut buffer).cast(),
            size_of::<Buffer>() as u32,
            &mut bytes,
        )
    })?;
    Ok(inspect(buffer.user.User.Sid))
}

pub(crate) fn require_system() -> io::Result<()> {
    let token = process_token()?;
    // SAFETY: with_user_sid supplies a valid SID for the duration of the callback.
    if !with_user_sid(&token, |sid| unsafe {
        IsWellKnownSid(sid, WinLocalSystemSid) != 0
    })? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "The firewall service must run as LocalSystem.",
        ));
    }
    Ok(())
}

/// Requires an elevated process for local administrator maintenance commands.
pub fn require_elevated() -> io::Result<()> {
    let token = process_token()?;
    let mut elevation = TOKEN_ELEVATION::default();
    let mut bytes = 0;
    // SAFETY: token is open and TokenElevation writes a TOKEN_ELEVATION to this output buffer.
    check(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&raw mut elevation).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut bytes,
        )
    })?;
    if elevation.TokenIsElevated == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Run this firewall maintenance command as an administrator.",
        ));
    }
    Ok(())
}
