//! Saved, confirmed Windows policy. The service opens this under its private data directory.

use std::io::{self, Read, Write};
use std::path::Path;

use palladium_firewall::contract::{Damage, MAX_REQUEST};
use palladium_firewall::rules::{Mode, Policy, Rules};
use palladium_firewall_windows::WindowsFirewall;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

const POLICY: &str = "firewall.json";
const BACKUP: &str = "firewall.good";

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Saved {
    pub rules: Rules,
    pub on: bool,
}

impl Saved {
    pub fn policy(&self) -> Result<Policy, String> {
        let policy = self.rules.validate().map_err(|error| error.to_string())?;
        for rule in &self.rules.apps {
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
        WindowsFirewall::validate_policy_size(&policy).map_err(|error| error.to_string())?;
        Ok(if self.on { policy } else { Policy::default() })
    }

    pub fn load(directory: &Path) -> Result<Option<(Self, Option<Damage>)>, String> {
        let primary = read(&directory.join(POLICY));
        match primary {
            Ok(Some(saved)) => Ok(Some((saved, None))),
            primary => match (primary, read(&directory.join(BACKUP))) {
                (_, Ok(Some(saved))) => Ok(Some((saved, Some(Damage::Copy)))),
                (Ok(None), Ok(None)) => Ok(None),
                _ => Err("Palladium has no valid saved firewall policy. Existing filters remain in force.".into()),
            },
        }
    }

    pub fn commit<E>(
        &self,
        directory: &Path,
        engine: &mut E,
        load: impl FnOnce(&mut E) -> io::Result<()>,
        restore: impl FnOnce(&mut E) -> io::Result<()>,
    ) -> Result<(), String> {
        let bytes = serde_json::to_vec(self).map_err(|error| error.to_string())?;
        if bytes.len() as u64 > MAX_REQUEST {
            return Err("The Windows firewall policy exceeds 1 MiB.".into());
        }
        let write_error = |error: io::Error| format!("Cannot save the firewall policy: {error}");
        let primary = prepare(directory, &bytes).map_err(write_error)?;
        let backup = prepare(directory, &bytes).map_err(write_error)?;
        // A recovery copy must never describe a different generation from the primary.
        // If it is the only good copy, repair the primary before invalidating it.
        if let Some((saved, Some(Damage::Copy))) = Self::load(directory)? {
            let recovered = serde_json::to_vec(&saved).map_err(|error| error.to_string())?;
            prepare(directory, &recovered)
                .and_then(|file| {
                    file.persist(directory.join(POLICY))
                        .map(|_| ())
                        .map_err(|error| error.error)
                })
                .map_err(write_error)?;
        }
        match std::fs::remove_file(directory.join(BACKUP)) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(write_error(error)),
        }
        load(engine)
            .map_err(|error| format!("Cannot apply the Windows firewall policy: {error}"))?;
        if let Err(error) = primary.persist(directory.join(POLICY)) {
            let error = write_error(error.error);
            return match restore(engine) {
                Ok(()) => Err(error),
                Err(restore) => Err(format!(
                    "{error}. Restoring the previous filters failed: {restore}"
                )),
            };
        }
        if let Err(error) = backup.persist(directory.join(BACKUP)) {
            tracing::warn!(error = %error.error, "firewall.rules.copy_failed");
        }
        Ok(())
    }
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

fn read(path: &Path) -> Result<Option<Saved>, String> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    let mut bytes = Vec::new();
    file.take(MAX_REQUEST + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() as u64 > MAX_REQUEST {
        return Err("The Windows firewall policy exceeds 1 MiB.".into());
    }
    let saved: Saved = serde_json::from_slice(&bytes).map_err(|error| error.to_string())?;
    saved.policy()?;
    Ok(Some(saved))
}

fn prepare(directory: &Path, bytes: &[u8]) -> io::Result<NamedTempFile> {
    let mut file = NamedTempFile::new_in(directory)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use palladium_firewall::rules::AppRule;

    #[test]
    fn rejects_options_windows_cannot_enforce_even_when_off() {
        let mut saved = Saved {
            rules: Rules {
                apps: vec![AppRule {
                    app: r"C:\Windows\System32\curl.exe".into(),
                    mode: Mode::Except,
                    sites: vec!["example.com".into()],
                    networks: None,
                    skip_exit: false,
                }],
            },
            on: false,
        };
        assert!(saved.policy().is_err());
        saved.rules.apps[0].mode = Mode::Limit;
        assert!(saved.policy().is_ok());
        saved.rules.apps[0].app = "org.mozilla.firefox".into();
        assert!(saved.policy().is_err());
    }

    #[test]
    fn applies_dns_limits_even_when_off() {
        use palladium_firewall_windows::MAX_DNS_NAMES;

        let mut saved = Saved {
            rules: Rules {
                apps: vec![AppRule {
                    app: r"C:\Windows\System32\curl.exe".into(),
                    mode: Mode::Limit,
                    sites: (0..MAX_DNS_NAMES)
                        .map(|name| format!("site{name}.example"))
                        .collect(),
                    networks: None,
                    skip_exit: false,
                }],
            },
            on: false,
        };
        assert!(saved.policy().is_ok());
        saved.rules.apps[0].sites.push("another.example".into());
        assert!(saved.policy().is_err());
        saved.on = true;
        assert!(saved.policy().is_err());
    }

    #[test]
    fn keeps_last_saved_policy_after_kernel_rejection_and_recovers_backup() {
        let directory = tempfile::tempdir().expect("private temporary directory");
        let confirmed = Saved {
            on: true,
            ..Saved::default()
        };
        confirmed
            .commit(directory.path(), &mut (), |_| Ok(()), |_| Ok(()))
            .expect("save");
        assert!(
            Saved::default()
                .commit(
                    directory.path(),
                    &mut (),
                    |_| Err(io::Error::other("WFP error")),
                    |_| Ok(())
                )
                .is_err()
        );
        assert_eq!(
            Saved::load(directory.path()).expect("read"),
            Some((confirmed.clone(), None))
        );
        confirmed
            .commit(directory.path(), &mut (), |_| Ok(()), |_| Ok(()))
            .expect("restore redundancy");
        std::fs::write(directory.path().join(POLICY), b"corrupt").expect("damage primary");
        assert_eq!(
            Saved::load(directory.path()).expect("read backup"),
            Some((confirmed, Some(Damage::Copy)))
        );
        assert!(
            Saved::default()
                .commit(
                    directory.path(),
                    &mut (),
                    |_| Err(io::Error::other("WFP error")),
                    |_| Ok(())
                )
                .is_err()
        );
        let (recovered, damage) = Saved::load(directory.path())
            .expect("read")
            .expect("policy");
        assert!(recovered.on);
        assert_eq!(damage, None);
    }
}
