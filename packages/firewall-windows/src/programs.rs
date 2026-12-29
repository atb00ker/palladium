use std::collections::HashSet;
use std::io;

use palladium_firewall::rules::{Mode, Policy, valid_application};
use windows::Win32::Globalization::{LCMAP_LOWERCASE, LCMapStringEx};
use windows::Win32::Security::Isolation::DeriveAppContainerSidFromAppContainerName;
use windows::Win32::Security::{CopySid, FreeSid, GetLengthSid, PSID};
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows::core::{HSTRING, w};

use crate::filters::Identity;

pub(crate) fn resolve(policy: &Policy) -> io::Result<Vec<Identity>> {
    let mut seen = HashSet::new();
    policy
        .apps
        .iter()
        .map(|app| {
            if app.skip_exit || !app.wifi || !app.mobile || app.mode == Mode::Except {
                return Err(invalid(
                    "Windows cannot enforce this rule mode, network restriction, or routing option",
                ));
            }
            if !valid_application(&app.app) {
                return Err(invalid("Invalid Windows application identity"));
            }
            let identity = if app.app.contains('\\') {
                Identity::Program(app_id(&app.app)?)
            } else {
                Identity::Package(package_sid(&app.app)?)
            };
            if !seen.insert(identity.clone()) {
                return Err(invalid(
                    "Two firewall rules name the same Windows application",
                ));
            }
            Ok(identity)
        })
        .collect()
}

fn app_id(path: &str) -> io::Result<Vec<u8>> {
    let (drive, rest) = path
        .split_once('\\')
        .ok_or_else(|| invalid("Expected a drive-qualified executable path"))?;
    let mut device = [0; 512];
    // SAFETY: the device name is NUL-terminated and the buffer is writable.
    if unsafe { QueryDosDeviceW(&HSTRING::from(drive), Some(&mut device)) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let end = device
        .iter()
        .position(|unit| *unit == 0)
        .ok_or_else(|| invalid("Invalid Windows drive mapping"))?;
    let device = String::from_utf16_lossy(&device[..end]);
    if !local_device(&device) {
        return Err(invalid(
            "Windows executable rules require a drive mapped directly to a local volume",
        ));
    }
    // WFP uses the native device path. Construct it lexically so LocalSystem never opens
    // a caller's path, follows a junction, or contacts a share using machine credentials.
    let native: Vec<_> = format!("{device}\\{rest}")
        .encode_utf16()
        .chain([0])
        .collect();
    let mut lowercase = vec![0; native.len()];
    // SAFETY: both UTF-16 buffers are live and the invariant locale is a NUL-terminated name.
    let length = unsafe {
        LCMapStringEx(
            w!(""),
            LCMAP_LOWERCASE,
            &native,
            Some(&mut lowercase),
            None,
            None,
            Default::default(),
        )
    };
    if length == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(lowercase[..length as usize]
        .iter()
        .flat_map(|unit| unit.to_le_bytes())
        .collect())
}

fn local_device(device: &str) -> bool {
    device
        .to_ascii_lowercase()
        .strip_prefix(r"\device\harddiskvolume")
        .is_some_and(|number| {
            !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
        })
}

fn package_sid(family: &str) -> io::Result<Vec<u32>> {
    let Some((name, publisher)) = family.rsplit_once('_') else {
        return Err(invalid(
            "A Windows app rule needs a full executable path or a package family name",
        ));
    };
    if !(3..=50).contains(&name.len())
        || name.contains('_')
        || publisher.len() != 13
        || !publisher.bytes().all(|byte| byte.is_ascii_alphanumeric())
    {
        return Err(invalid("Invalid Windows package family name"));
    }
    // SAFETY: the package family is a valid NUL-terminated string. Windows allocates the result.
    let sid = unsafe {
        DeriveAppContainerSidFromAppContainerName(&HSTRING::from(family.to_ascii_lowercase()))?
    };
    // SAFETY: the returned SID is valid. The destination is DWORD-aligned with enough space.
    unsafe {
        let length = GetLengthSid(sid);
        let mut copy = vec![0_u32; (length as usize).div_ceil(size_of::<u32>())];
        let result = CopySid(length, PSID(copy.as_mut_ptr().cast()), sid);
        FreeSid(sid);
        result?;
        Ok(copy)
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexical_id_matches_wfp_for_the_local_test_binary() {
        use std::ptr::null_mut;

        use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
            FwpmFreeMemory0, FwpmGetAppIdFromFileName0,
        };

        let path = std::env::current_exe().expect("test executable");
        let path = path.to_str().expect("Unicode test path");
        let path = path.strip_prefix(r"\\?\").unwrap_or(path);
        let lexical = app_id(path).expect("lexical test application ID");
        let mut blob = null_mut();
        // SAFETY: this is the trusted test executable, and the out pointer is writable.
        let result = unsafe { FwpmGetAppIdFromFileName0(&HSTRING::from(path), &mut blob) };
        crate::wfp::check(result).expect("native test application ID");
        // SAFETY: Windows returns a blob of its stated size, allocated until FwpmFreeMemory0.
        let native = unsafe {
            let id = std::slice::from_raw_parts((*blob).data, (*blob).size as usize).to_vec();
            FwpmFreeMemory0((&raw mut blob).cast());
            id
        };
        assert_eq!(native, lexical);
    }

    #[test]
    fn accepts_only_direct_local_drive_mappings() {
        assert!(local_device(r"\Device\HarddiskVolume4"));
        for mapping in [
            r"\Device\Mup\server\share",
            r"\??\C:\folder",
            r"\Device\HarddiskVolume4\folder",
        ] {
            assert!(!local_device(mapping));
        }
    }
}
