use std::io;

use palladium_firewall::rules::{Mode, Rules};
use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;

/// Whether this drive letter maps directly to a local volume for the current caller.
pub fn is_local_volume_drive(drive: u8) -> io::Result<bool> {
    if !drive.is_ascii_alphabetic() {
        return Ok(false);
    }
    let name = [u16::from(drive), u16::from(b':'), 0];
    let mut device = [0; 512];
    // SAFETY: name is NUL-terminated and device is writable for the supplied capacity.
    if unsafe { QueryDosDeviceW(name.as_ptr(), device.as_mut_ptr(), device.len() as u32) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let end = device
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(device.len());
    let target = String::from_utf16_lossy(&device[..end]);
    Ok(target
        .to_ascii_lowercase()
        .strip_prefix(r"\device\harddiskvolume")
        .is_some_and(|number| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit())))
}

/// Validates Windows options and app identities after shared rule validation.
pub fn validate_rule_options(rules: &Rules) -> Result<(), String> {
    for rule in &rules.apps {
        if rule.networks.is_some() || rule.skip_exit || rule.mode == Mode::Except {
            return Err(format!(
                "{} uses a firewall option unavailable on Windows.",
                rule.app
            ));
        }
        if !program_or_package(&rule.app) {
            return Err(format!(
                "{} needs a full executable path or an application package family name.",
                rule.app
            ));
        }
    }
    Ok(())
}

fn program_or_package(app: &str) -> bool {
    if app.contains('\\') {
        return true; // Rules::validate has already checked the absolute executable path.
    }
    app.rsplit_once('_').is_some_and(|(package, publisher)| {
        !package.contains('_')
            && (3..=50).contains(&package.len())
            && publisher.len() == 13
            && publisher.bytes().all(|byte| byte.is_ascii_alphanumeric())
    })
}
