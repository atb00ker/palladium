use std::fs;
use std::io;
use std::path::Path;

use palladium_domain::features::Features;

use crate::System;

const DEPTH_LIMIT: usize = 4;

impl System {
    pub(crate) fn features(&self) -> io::Result<Features> {
        let mut features = Features::default();
        collect(
            &self.security.join("features"),
            "",
            DEPTH_LIMIT,
            &mut features,
        )?;
        Ok(features)
    }
}

fn collect(folder: &Path, prefix: &str, depth: usize, features: &mut Features) -> io::Result<()> {
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let name = format!("{prefix}{}", entry.file_name().to_string_lossy());
        if !entry.file_type()?.is_dir() {
            features.insert(&name, &fs::read_to_string(entry.path())?);
        } else if depth > 0 {
            collect(&entry.path(), &format!("{name}/"), depth - 1, features)?;
        }
    }
    Ok(())
}
