use std::path::PathBuf;

/// Where AppArmor and Palladium live. Tests point it at a temporary folder.
#[derive(Debug, Clone)]
pub struct System {
    pub profiles: PathBuf,
    pub security: PathBuf,
    /// Reads `Y` while the AppArmor module is enabled.
    pub enabled: PathBuf,
    pub parsers: Vec<PathBuf>,
    pub lock: PathBuf,
    pub pkexec: PathBuf,
    pub helper: PathBuf,
}

impl Default for System {
    fn default() -> Self {
        Self {
            profiles: "/etc/apparmor.d".into(),
            security: "/sys/kernel/security/apparmor".into(),
            enabled: "/sys/module/apparmor/parameters/enabled".into(),
            parsers: [
                "/usr/sbin/apparmor_parser",
                "/sbin/apparmor_parser",
                "/usr/bin/apparmor_parser",
            ]
            .map(PathBuf::from)
            .into(),
            lock: "/run/palladium.lock".into(),
            pkexec: "/usr/bin/pkexec".into(),
            helper: "/usr/lib/palladium/apply".into(),
        }
    }
}
