//! Files and running profiles that change together, or go back together.

use std::fs::{self, File, Metadata, Permissions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rustix::fs::{Gid, Uid};
use tempfile::NamedTempFile;

use crate::mode::{Marker, Mode};
use crate::{Error, System};

pub(crate) struct FileChange {
    path: PathBuf,
    metadata: Option<Metadata>,
    before: Option<Vec<u8>>,
    after: Option<Vec<u8>>,
}

/// A compiled profile, and how the kernel has to list it once it is loaded.
pub(crate) struct Load {
    pub name: String,
    pub binary: Vec<u8>,
    pub mode: Mode,
}

/// Names with the policy text to unload.
type Unloads = Vec<(String, Vec<u8>)>;

#[derive(Default)]
pub(crate) struct Plan {
    pub files: Vec<FileChange>,
    pub markers: Vec<Marker>,
    pub load: Vec<Load>,
    pub unload: Unloads,
    pub undo_load: Vec<Load>,
    pub undo_unload: Unloads,
}

impl FileChange {
    pub fn create(path: PathBuf, after: Option<Vec<u8>>) -> Result<Self, Error> {
        if fs::symlink_metadata(&path).is_ok() {
            return Err(Error::refused(
                "A policy file for this already exists. Refresh and review the list.",
            ));
        }
        Self::replace(path, None, after)
    }

    pub fn replace(
        path: PathBuf,
        before: Option<Vec<u8>>,
        after: Option<Vec<u8>>,
    ) -> Result<Self, Error> {
        let metadata = before
            .is_some()
            .then(|| fs::symlink_metadata(&path))
            .transpose()?;
        if let Some(metadata) = &metadata {
            check_metadata(&path, metadata)?;
        }
        Ok(Self {
            path,
            metadata,
            before,
            after,
        })
    }

    fn install(&self) -> Result<(), Error> {
        install(&self.path, self.after.as_deref(), self.metadata.as_ref())
    }

    fn restore(&self) -> Result<(), Error> {
        install(&self.path, self.before.as_deref(), self.metadata.as_ref())
    }
}

impl System {
    pub(crate) fn run(&self, plan: &Plan) -> Result<(), Error> {
        let install = || {
            plan.files.iter().try_for_each(FileChange::install)?;
            plan.markers.iter().try_for_each(Marker::install)?;
            self.load_all(&plan.load)?;
            self.unload_all(&plan.unload)
        };
        if install().is_ok() {
            return Ok(());
        }
        let restore = || {
            plan.markers.iter().try_for_each(Marker::restore)?;
            plan.files.iter().rev().try_for_each(FileChange::restore)?;
            self.load_all(&plan.undo_load)?;
            self.unload_all(&plan.undo_unload)
        };
        restore().map_err(|_| {
            Error::refused(
                "Recovery incomplete. Ask an administrator to verify the local file and reload AppArmor now.",
            )
        })?;
        Err(Error::refused(
            "Reload failed. The previous disk policy was restored and reloaded.",
        ))
    }

    fn load_all(&self, profiles: &[Load]) -> Result<(), Error> {
        for profile in profiles {
            self.load(&profile.binary)?;
            self.check_loaded(&profile.name, profile.mode)?;
        }
        Ok(())
    }

    fn unload_all(&self, profiles: &Unloads) -> Result<(), Error> {
        for (name, text) in profiles {
            if self.is_loaded(name)? {
                self.unload(text)?;
            }
            if self.is_loaded(name)? {
                return Err(Error::refused("The profile is still loaded."));
            }
        }
        Ok(())
    }
}

fn check_metadata(path: &Path, metadata: &Metadata) -> Result<(), Error> {
    let attributes = rustix::fs::llistxattr(path, &mut [0_u8; 0])?;
    if attributes > 0 || metadata.mode() & 0o7000 != 0 {
        return Err(Error::refused(
            "This policy file has special permissions or attributes. Ask an administrator to edit it.",
        ));
    }
    Ok(())
}

/// Replaces a file in one step, keeping the owner and mode it had.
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
