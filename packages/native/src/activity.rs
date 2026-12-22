//! What happens on this machine right now, apart from the files.

use std::fs;
use std::path::Path;

use palladium_domain::attachment::Attachment;
use serde::Serialize;

use crate::System;
use crate::blocked::Blocked;

#[derive(Debug, Clone, Serialize)]
pub struct Activity {
    /// Nothing when this user may not read the system log.
    pub blocked: Option<Vec<Blocked>>,
    /// The profile files of apps that started before their rules did.
    pub restart: Vec<String>,
}

impl System {
    pub fn activity(&self) -> Activity {
        Activity {
            blocked: self.blocked(),
            restart: self.outdated_apps(),
        }
    }

    /// Looks at the programs of this user only. A profile reaches a program when it starts.
    fn outdated_apps(&self) -> Vec<String> {
        let namespace = |process: &Path| fs::read_link(process.join("ns/mnt")).ok();
        let own = namespace(&self.processes.join("self"));
        let programs: Vec<String> = fs::read_dir(&self.processes)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.path())
            .filter(|process| is_unconfined(process))
            // In a container or a Flatpak, the same path is another program.
            .filter(|process| namespace(process) == own)
            .filter_map(|process| fs::read_link(process.join("exe")).ok())
            .filter_map(|program| program.into_os_string().into_string().ok())
            .collect();
        let is_outdated = |attachment: &Attachment| {
            !attachment.is_unconfined && programs.iter().any(|program| attachment.covers(program))
        };
        let running = self.running();
        self.attachments()
            .into_iter()
            .filter(|(_, attachments)| attachments.iter().any(is_outdated))
            .map(|(filename, _)| filename)
            .filter(|filename| self.is_limited(filename, running.as_ref()))
            .collect()
    }
}

fn is_unconfined(process: &Path) -> bool {
    let read = |file: &str| fs::read_to_string(process.join("attr").join(file));
    read("apparmor/current")
        .or_else(|_| read("current"))
        .is_ok_and(|label| {
            let label = label.trim_end_matches(['\n', '\0']);
            label == "unconfined" || label.ends_with(" (unconfined)")
        })
}
