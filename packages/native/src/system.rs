use std::path::{Path, PathBuf};
use std::process::Command;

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
    /// Folders of desktop entries, the most important first.
    pub applications: Vec<PathBuf>,
    pub package_query: PathBuf,
    /// Where apt remembers which packages came along with another one.
    pub package_states: PathBuf,
    /// Prints the system log.
    pub journal: PathBuf,
    /// Tells whether AppArmor starts with the system.
    pub service_query: PathBuf,
    /// Names the distribution.
    pub release: PathBuf,
    pub processes: PathBuf,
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
            applications: application_folders(),
            package_query: "/usr/bin/dpkg-query".into(),
            package_states: "/var/lib/apt/extended_states".into(),
            journal: "/usr/bin/journalctl".into(),
            service_query: "/usr/bin/systemctl".into(),
            release: "/etc/os-release".into(),
            processes: "/proc".into(),
        }
    }
}

/// Starts one of the system's own programs. An AppImage points variables at the libraries it carries,
/// and those must not reach them.
pub(crate) fn command(program: &Path) -> Command {
    let mut command = Command::new(program);
    command
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C");
    command
}

fn application_folders() -> Vec<PathBuf> {
    let folder = |name: &str| std::env::var_os(name).filter(|value| !value.is_empty());
    let own = folder("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| folder("HOME").map(|home| PathBuf::from(home).join(".local/share")));
    let shared = folder("XDG_DATA_DIRS").unwrap_or_else(|| "/usr/local/share:/usr/share".into());
    // An AppImage adds its own folder, which only holds Palladium, and can leave an empty name.
    let image = folder("APPDIR");
    let is_shared = |path: &PathBuf| {
        path.is_absolute() && !image.as_ref().is_some_and(|image| path.starts_with(image))
    };
    own.into_iter()
        .chain(std::env::split_paths(&shared).filter(is_shared))
        .map(|folder| folder.join("applications"))
        .collect()
}
