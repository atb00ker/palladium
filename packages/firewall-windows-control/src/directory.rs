use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr::{null, null_mut};
use std::sync::Mutex;

use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, GENERIC_ALL, INVALID_HANDLE_VALUE, NO_ERROR,
};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, GetAce,
    GetLengthSid, GetSecurityDescriptorControl, INHERIT_ONLY_ACE, IsWellKnownSid,
    OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION, PSID, SE_DACL_PROTECTED,
    WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, CreateFileW, DELETE, FILE_ALL_ACCESS,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DELETE_CHILD,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    FILE_SHARE_READ, FILE_SHARE_WRITE, GetDriveTypeW, GetFileInformationByHandle, OPEN_EXISTING,
    READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE};
use windows_sys::Win32::System::WindowsProgramming::DRIVE_FIXED;
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath};

use crate::security::{Descriptor, check, require_system, wide};

const NAME: &str = "PalladiumFirewall";
const PRIVATE: &str = "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
// NT SERVICE\TrustedInstaller (S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)
// can own system directories in the parent path.
const TRUSTED_INSTALLER: [u8; 32] = [
    1, 6, 0, 0, 0, 0, 0, 5, 80, 0, 0, 0, 181, 137, 251, 56, 25, 132, 194, 203, 92, 108, 35, 109,
    87, 0, 119, 110, 192, 2, 100, 135,
];

struct Directory {
    path: PathBuf,
    // These opened without FILE_SHARE_DELETE so the service can keep using the checked path.
    _pinned: Vec<OwnedHandle>,
}

static DIRECTORY: Mutex<Option<Directory>> = Mutex::new(None);

/// Returns the protected Palladium directory under the system ProgramData known folder.
pub fn data_directory() -> io::Result<PathBuf> {
    require_system()?;
    let mut directory = DIRECTORY
        .lock()
        .map_err(|_| io::Error::other("The firewall data directory lock failed."))?;
    if let Some(directory) = directory.as_ref() {
        return Ok(directory.path.clone());
    }
    let folder = program_data()?;
    let mut pinned = Vec::new();
    for path in folder.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let handle = open_directory(path)?;
        let acl = Acl::load(&handle)?;
        if !acl.trusted_parent()? {
            return Err(untrusted(path));
        }
        pinned.push(handle);
    }
    let path = folder.join(NAME);
    let name = wide(&path);
    let descriptor = Descriptor::parse(PRIVATE)?;
    // SAFETY: name is nul terminated and the descriptor lives throughout the call.
    if let Err(error) = check(unsafe { CreateDirectoryW(name.as_ptr(), &descriptor.attributes()) })
        && error.raw_os_error() != Some(ERROR_ALREADY_EXISTS.cast_signed())
    {
        return Err(error);
    }
    let handle = open_directory(&path)?;
    if !Acl::load(&handle)?.private()? {
        return Err(untrusted(&path));
    }
    pinned.push(handle);
    *directory = Some(Directory {
        path: path.clone(),
        _pinned: pinned,
    });
    Ok(path)
}

fn program_data() -> io::Result<PathBuf> {
    let mut value = null_mut();
    // SAFETY: folder ID is valid, null selects the current machine's folder, output is writable.
    let result = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, null_mut(), &mut value) };
    if result < 0 {
        // SAFETY: SHGetKnownFolderPath can return an allocation that must be freed even on error.
        unsafe { CoTaskMemFree(value.cast()) };
        return Err(io::Error::from_raw_os_error(result));
    }
    // SAFETY: success returns a nul-terminated UTF-16 string that this call owns.
    let path = unsafe {
        let mut length = 0;
        while *value.add(length) != 0 {
            length += 1;
        }
        let path = OsString::from_wide(std::slice::from_raw_parts(value, length));
        CoTaskMemFree(value.cast());
        PathBuf::from(path)
    };
    let mut components = path.components();
    let local = matches!(components.next(), Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_)))
        && components.next() == Some(Component::RootDir)
        && components.clone().next().is_some()
        && components.all(|part| matches!(part, Component::Normal(_)));
    if !local {
        return Err(untrusted(&path));
    }
    let root = path.ancestors().last().ok_or_else(|| untrusted(&path))?;
    let root = wide(root);
    // SAFETY: root is the nul-terminated volume root, including its trailing backslash.
    if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED {
        return Err(untrusted(&path));
    }
    Ok(path)
}

fn open_directory(path: &Path) -> io::Result<OwnedHandle> {
    let name = wide(path);
    // SAFETY: name is nul terminated. Opening the object itself lets us reject a reparse point.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateFileW returned a new handle with an exclusive owner.
    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: handle is open and information is valid for output.
    check(unsafe { GetFileInformationByHandle(handle.as_raw_handle(), &mut information) })?;
    if information.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)
        != FILE_ATTRIBUTE_DIRECTORY
    {
        return Err(untrusted(path));
    }
    Ok(handle)
}

fn untrusted(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "The firewall data path is not a trusted directory: {}",
            path.display()
        ),
    )
}

struct Acl {
    descriptor: Descriptor,
    owner: PSID,
    dacl: *mut ACL,
}

impl Acl {
    fn load(handle: &OwnedHandle) -> io::Result<Self> {
        let (mut owner, mut dacl, mut descriptor) = (null_mut(), null_mut(), null_mut());
        // SAFETY: handle is open and the descriptor and its two interior pointers are writable.
        let result = unsafe {
            GetSecurityInfo(
                handle.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut descriptor,
            )
        };
        if result != NO_ERROR {
            return Err(io::Error::from_raw_os_error(result.cast_signed()));
        }
        // SAFETY: Windows allocated the security descriptor through LocalAlloc on success.
        let descriptor = unsafe { Descriptor::from_raw(descriptor) };
        Ok(Self {
            descriptor,
            owner,
            dacl,
        })
    }

    fn trusted_parent(&self) -> io::Result<bool> {
        if self.dacl.is_null() || !privileged(self.owner, true) {
            return Ok(false);
        }
        let write_security = FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL;
        for entry in self.entries() {
            let entry = entry?;
            let header = entry.header();
            if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0
                || u32::from(header.AceType) == ACCESS_DENIED_ACE_TYPE
            {
                continue;
            }
            if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE {
                return Ok(false);
            }
            let (access, sid) = entry.allowed();
            if access & write_security != 0 && !privileged(sid, true) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn private(&self) -> io::Result<bool> {
        if self.dacl.is_null() || !privileged(self.owner, false) {
            return Ok(false);
        }
        let (mut control, mut revision) = (0, 0);
        // SAFETY: descriptor owns the security descriptor returned by Windows.
        check(unsafe {
            GetSecurityDescriptorControl(self.descriptor.as_ptr(), &mut control, &mut revision)
        })?;
        if control & SE_DACL_PROTECTED == 0 {
            return Ok(false);
        }
        let mut principals = (false, false);
        for entry in self.entries() {
            let entry = entry?;
            let header = entry.header();
            if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE
                || u32::from(header.AceFlags) != (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)
            {
                return Ok(false);
            }
            let (access, sid) = entry.allowed();
            if access != FILE_ALL_ACCESS || !privileged(sid, false) {
                return Ok(false);
            }
            // SAFETY: allowed returned a valid SID from this ACL's allow ACE.
            if unsafe { IsWellKnownSid(sid, WinLocalSystemSid) } != 0 {
                principals.0 = true;
            } else {
                principals.1 = true;
            }
        }
        Ok(principals.0 && principals.1)
    }

    fn entries(&self) -> impl Iterator<Item = io::Result<Ace<'_>>> {
        // SAFETY: callers check that the DACL returned by Windows is non-null.
        let count = u32::from(unsafe { (*self.dacl).AceCount });
        (0..count).map(|index| {
            let mut entry = null_mut();
            // SAFETY: index is in range and entry is valid for output.
            check(unsafe { GetAce(self.dacl, index, &mut entry) })?;
            Ok(Ace {
                pointer: entry.cast(),
                _acl: self,
            })
        })
    }
}

struct Ace<'a> {
    pointer: *mut ACE_HEADER,
    _acl: &'a Acl,
}

impl Ace<'_> {
    fn header(&self) -> ACE_HEADER {
        // SAFETY: all ACEs returned by GetAce begin with a valid header and the ACL is live.
        unsafe { *self.pointer }
    }

    fn allowed(&self) -> (u32, PSID) {
        // SAFETY: callers checked that Windows returned this as an ACCESS_ALLOWED_ACE.
        unsafe {
            let entry = self.pointer.cast::<ACCESS_ALLOWED_ACE>();
            ((*entry).Mask, (&raw mut (*entry).SidStart).cast())
        }
    }
}

fn privileged(sid: PSID, allow_installer: bool) -> bool {
    if sid.is_null() {
        return false;
    }
    // SAFETY: the owner and ACE SID pointers are valid inside the live Windows descriptor.
    unsafe {
        IsWellKnownSid(sid, WinLocalSystemSid) != 0
            || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
            || (allow_installer
                && std::slice::from_raw_parts(sid.cast::<u8>(), GetLengthSid(sid) as usize)
                    == TRUSTED_INSTALLER)
    }
}
