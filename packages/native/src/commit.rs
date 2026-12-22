//! The privileged change. No request selects a directory, parser, command or raw policy.

use std::fs::{self, File, Metadata, Permissions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use palladium_domain::Refusal;
use palladium_domain::policy::Policy;
use palladium_domain::rule::{Impact, Rule, Transition, UNIX_SETUP};
use rustix::fs::{FlockOperation, Gid, Mode, OFlags, Uid};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::files::Trust;
use crate::{Error, System};

/// The largest request the helper reads.
pub const REQUEST_LIMIT: usize = 128 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub filename: String,
    /// The revision the person reviewed.
    pub revision: String,
    pub rules: Vec<Rule>,
    /// Whether the person confirmed the new high-impact rules on their own.
    #[serde(default)]
    pub accept_high_impact: bool,
}

/// A compiled change that has not touched the disk or the kernel.
pub(crate) struct Candidate {
    policy: Policy,
    local: Option<Vec<u8>>,
    original: Vec<u8>,
    replacement: Vec<u8>,
}

impl System {
    /// Applies a request read from the desktop. Only the root helper calls this.
    pub fn apply_request(&self, payload: &[u8]) -> Result<(), Error> {
        if payload.len() > REQUEST_LIMIT {
            return Err(Error::refused("Request too large."));
        }
        let request: Request =
            serde_json::from_slice(payload).map_err(|_| Error::refused("Invalid request."))?;
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let lock = rustix::fs::open(&self.lock, flags, Mode::RUSR | Mode::WUSR)?;
        match rustix::fs::flock(&lock, FlockOperation::NonBlockingLockExclusive) {
            Err(rustix::io::Errno::WOULDBLOCK) => return Err(Error::Busy),
            result => result?,
        }
        let result = self.commit(&request);
        // Closing alone would keep the lock while any process still shares the descriptor.
        rustix::fs::flock(&lock, FlockOperation::Unlock)?;
        result
    }

    /// Checks and compiles a request without loading it.
    pub(crate) fn prepare(&self, request: &Request, trust: Trust) -> Result<Candidate, Error> {
        let policy = self.inspect(&request.filename, trust)?;
        if policy.revision() != request.revision {
            return Err(Error::refused(
                "Another edit changed this profile. Refresh and review it again.",
            ));
        }
        let local = policy.updated(&request.rules)?;
        self.features()?.check(&request.rules)?;
        for rule in &request.rules {
            if let Rule::Abstraction(rule) = rule {
                self.check_abstraction(&rule.name, trust)?;
            }
        }
        let candidate = policy.preview(local.as_deref());
        let names = self.names(&policy.source.text)?;
        let child = format!("{}//", policy.source.name);
        let is_own = |name: &String| *name == policy.source.name || name.starts_with(&child);
        if !names.contains(&policy.source.name)
            || !names.iter().all(is_own)
            || self.names(&candidate)? != names
        {
            return Err(Error::refused(
                "The parser found an unexpected profile. No changes were made.",
            ));
        }
        if request
            .rules
            .iter()
            .any(|rule| matches!(rule, Rule::Dbus(_)))
        {
            // D-Bus mediation needs Unix socket mediation. On a kernel newer than the parser the
            // second can be missing, and the parser reports that only for Unix socket rules.
            let local = local.as_deref().unwrap_or_default();
            self.compile(&policy.preview(Some(&[local, UNIX_SETUP.as_bytes()].concat())))?;
        }
        Ok(Candidate {
            original: self.compile(&policy.source.text)?,
            replacement: self.compile(&candidate)?,
            policy,
            local,
        })
    }

    fn commit(&self, request: &Request) -> Result<(), Error> {
        // Both binaries exist before anything touches the disk. Loading either skips all caches.
        let candidate = self.prepare(request, Trust::Administrator)?;
        let Candidate {
            policy,
            local,
            original,
            replacement,
        } = &candidate;
        check_impact(policy, request)?;
        self.check_loaded(&policy.source.name)?;
        self.check_targets(&request.rules)?;
        let path = self.profiles.join("local").join(&request.filename);
        let metadata = policy
            .local
            .is_some()
            .then(|| fs::symlink_metadata(&path))
            .transpose()?;
        if let Some(metadata) = &metadata {
            check_metadata(&path, metadata)?;
        }
        if *policy != self.inspect(&request.filename, Trust::Administrator)? {
            return Err(Error::refused(
                "Policy files changed during review. Refresh before retrying.",
            ));
        }
        let install = |local: Option<&[u8]>, binary: &[u8]| {
            install(&path, local, metadata.as_ref())?;
            self.load(binary)?;
            self.check_loaded(&policy.source.name)
        };
        if install(local.as_deref(), replacement).is_ok() {
            return Ok(());
        }
        install(policy.local.as_deref(), original).map_err(|_| {
            Error::refused(
                "Recovery incomplete. Ask an administrator to verify the local file and reload AppArmor now.",
            )
        })?;
        Err(Error::refused(
            "Reload failed. The previous disk policy was restored and reloaded.",
        ))
    }

    fn check_loaded(&self, name: &str) -> Result<(), Error> {
        let expected = format!("{name} (enforce)");
        if !self.loaded()?.lines().any(|line| line == expected) {
            return Err(Error::refused(
                "This profile is not loaded in enforce mode. Check it with aa-status.",
            ));
        }
        Ok(())
    }

    /// A program sent to a profile that is not loaded cannot start.
    fn check_targets(&self, rules: &[Rule]) -> Result<(), Error> {
        let loaded = self.loaded()?;
        for rule in rules {
            if let Rule::Execute(rule) = rule
                && rule.transition == Transition::Profile
                && let Some(profile) = &rule.profile
                && !loaded.lines().any(|line| {
                    line.rsplit_once(" (")
                        .is_some_and(|(name, _)| name == profile)
                })
            {
                return Err(Refusal::new(format!("The profile {profile} is not loaded.")).into());
            }
        }
        Ok(())
    }

    fn loaded(&self) -> Result<String, Error> {
        let profiles = fs::read(self.security.join("profiles"))?;
        Ok(String::from_utf8_lossy(&profiles).into_owned())
    }
}

/// Rules already in place were confirmed when they were added.
fn check_impact(policy: &Policy, request: &Request) -> Result<(), Error> {
    let is_new_risk = |rule: &&Rule| rule.impact() == Impact::High && !policy.rules.contains(rule);
    match request.rules.iter().find(is_new_risk) {
        Some(rule) if !request.accept_high_impact => Err(Refusal::new(format!(
            "Confirm the high-impact change first. {}.",
            rule.review().title
        ))
        .into()),
        _ => Ok(()),
    }
}

fn check_metadata(path: &Path, metadata: &Metadata) -> Result<(), Error> {
    let attributes = rustix::fs::llistxattr(path, &mut [0_u8; 0])?;
    if attributes > 0 || metadata.mode() & 0o7000 != 0 {
        return Err(Error::refused(
            "This local file has special permissions or attributes. Ask an administrator to edit it.",
        ));
    }
    Ok(())
}

/// Replaces the local file in one step, keeping the owner and mode it had.
fn install(path: &Path, content: Option<&[u8]>, metadata: Option<&Metadata>) -> Result<(), Error> {
    let folder = path
        .parent()
        .ok_or_else(|| Error::refused("Choose an installed profile."))?;
    match content {
        Some(content) => {
            let mut stage = tempfile::Builder::new()
                .prefix(".palladium-")
                .tempfile_in(folder)?;
            stage.write_all(content)?;
            set_metadata(&stage, metadata)?;
            stage.as_file().sync_all()?;
            stage.persist(path).map_err(|error| error.error)?;
        }
        None => match fs::remove_file(path) {
            Err(error) if error.kind() != ErrorKind::NotFound => return Err(error.into()),
            _ => {}
        },
    }
    Ok(File::open(folder)?.sync_all()?)
}

fn set_metadata(stage: &NamedTempFile, metadata: Option<&Metadata>) -> Result<(), Error> {
    if let Some(metadata) = metadata {
        rustix::fs::fchown(
            stage,
            Some(Uid::from_raw(metadata.uid())),
            Some(Gid::from_raw(metadata.gid())),
        )?;
    }
    let mode = metadata.map_or(0o644, |metadata| metadata.mode() & 0o777);
    Ok(stage
        .as_file()
        .set_permissions(Permissions::from_mode(mode))?)
}
