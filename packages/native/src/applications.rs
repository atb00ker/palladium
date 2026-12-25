//! The applications in the desktop's menu, and which profile covers them.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use palladium_domain::attachment::Attachment;
use palladium_domain::display::one_line;
use serde::Serialize;

use crate::System;
use crate::files::{Trust, read_policy};
pub use crate::packages::Origin;

/// Programs that run others. A profile on one of them would cover far more than one app.
const SHARED: [&str; 14] = [
    "bash",
    "bwrap",
    "dash",
    "env",
    "flatpak",
    "gapplication",
    "gjs",
    "java",
    "node",
    "perl",
    "sh",
    "snap",
    "systemd-run",
    "xdg-open",
];

/// An application without a profile that limits it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Application {
    pub name: String,
    pub path: String,
    pub origin: Origin,
}

/// What a profile is about, for a person who does not know its file name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Subject {
    /// The name in the desktop's menu.
    pub name: Option<String>,
    /// Canonical executable path when the profile covers an installed program.
    pub path: Option<String>,
    pub origin: Origin,
    /// False for a profile that allows everything, and for one whose program is not installed.
    pub is_limiting: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Applications {
    pub unprotected: Vec<Application>,
    /// By profile filename.
    pub subjects: BTreeMap<String, Subject>,
}

impl System {
    pub fn applications(&self) -> Applications {
        let menu = self.menu();
        let attachments = self.attachments();
        let programs: Vec<Option<String>> = attachments
            .iter()
            .map(|(_, items)| installed_program(items))
            .collect();
        let paths: Vec<String> = menu
            .keys()
            .chain(programs.iter().flatten())
            .cloned()
            .collect();
        let packages = self.packages(&paths);
        let subjects = attachments
            .iter()
            .zip(&programs)
            .map(|((filename, items), program)| {
                let subject = Subject {
                    name: program.as_ref().and_then(|path| menu.get(path)).cloned(),
                    path: program.clone(),
                    origin: program
                        .as_ref()
                        .map_or(Origin::System, |path| packages.origin(path)),
                    is_limiting: items.is_empty() || items.iter().any(is_limiting),
                };
                (filename.clone(), subject)
            })
            .collect();
        let is_limited = |path: &str| {
            attachments
                .iter()
                .flat_map(|(_, items)| items)
                .any(|item| !item.is_unconfined && item.covers(path))
        };
        let mut unprotected: Vec<Application> = menu
            .iter()
            .filter(|(path, _)| !is_limited(path))
            .map(|(path, name)| Application {
                name: name.clone(),
                path: path.clone(),
                origin: packages.origin(path),
            })
            .collect();
        unprotected.sort_by_cached_key(|application| application.name.to_lowercase());
        Applications {
            unprotected,
            subjects,
        }
    }

    /// The programs each profile file is for. Disabled files count: turning one back on would
    /// otherwise clash with a new profile.
    pub(crate) fn attachments(&self) -> Vec<(String, Vec<Attachment>)> {
        self.loadable_profile_names()
            .map(|filename| {
                let text = read_policy(&self.profiles.join(&filename), Trust::Any);
                let text = text.unwrap_or_default();
                let attachments = Attachment::read(&String::from_utf8_lossy(&text));
                (filename, attachments)
            })
            .collect()
    }

    /// Name by program. An entry in an earlier folder hides one with the same file name.
    fn menu(&self) -> BTreeMap<String, String> {
        let mut seen = BTreeSet::new();
        let mut menu = BTreeMap::new();
        for folder in &self.applications {
            let mut entries: Vec<PathBuf> = fs::read_dir(folder)
                .into_iter()
                .flatten()
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| path.extension().is_some_and(|kind| kind == "desktop"))
                .collect();
            entries.sort();
            for entry in entries {
                if !seen.insert(entry.file_name().map(ToOwned::to_owned)) {
                    continue;
                }
                let Some((name, command)) = fs::read_to_string(&entry)
                    .ok()
                    .and_then(|text| read_entry(&text))
                else {
                    continue;
                };
                if let Some(program) = find_program(&command) {
                    let name = if name.is_empty() {
                        one_line(program.rsplit('/').next().unwrap_or(&program), 80)
                    } else {
                        name
                    };
                    menu.entry(program)
                        .and_modify(|known: &mut String| *known = shared_name(known, &name))
                        .or_insert(name);
                }
            }
        }
        menu
    }
}

fn is_limiting(attachment: &Attachment) -> bool {
    let mut programs = attachment.programs().peekable();
    !attachment.is_unconfined
        && (programs.peek().is_none() || programs.any(|path| Path::new(path).is_file()))
}

fn installed_program(attachments: &[Attachment]) -> Option<String> {
    let mut programs = attachments.iter().flat_map(Attachment::programs);
    let program = programs.find(|path| Path::new(path).is_file())?;
    let path = fs::canonicalize(program).ok()?;
    path.into_os_string().into_string().ok()
}

/// "LibreOffice" for "LibreOffice Calc" and "LibreOffice Writer", which start the same program.
/// The first name when they share no word.
fn shared_name(first: &str, second: &str) -> String {
    let words: Vec<&str> = first
        .split(' ')
        .zip(second.split(' '))
        .take_while(|(one, other)| one == other)
        .map(|(word, _)| word)
        .collect();
    if words.is_empty() {
        first.to_owned()
    } else {
        words.join(" ")
    }
}

/// The name and command of an application shown in the menu.
fn read_entry(text: &str) -> Option<(String, String)> {
    let fields: BTreeMap<&str, &str> = text
        .lines()
        .skip_while(|line| line.trim() != "[Desktop Entry]")
        .skip(1)
        .take_while(|line| !line.starts_with('['))
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.trim(), value.trim()))
        .collect();
    let is = |key: &str| fields.get(key) == Some(&"true");
    if fields.get("Type") != Some(&"Application") || is("NoDisplay") || is("Hidden") {
        return None;
    }
    Some((
        one_line(fields.get("Name")?, 80),
        (*fields.get("Exec")?).to_owned(),
    ))
}

/// The program a desktop entry starts, past `env` and its variables and behind any links.
fn find_program(command: &str) -> Option<String> {
    let program = words(command)
        .into_iter()
        .find(|word| word != "env" && word != "/usr/bin/env" && !word.contains('='))?;
    let path = if program.starts_with('/') {
        PathBuf::from(program)
    } else {
        std::env::split_paths(&std::env::var_os("PATH")?)
            .map(|folder| folder.join(&program))
            .find(|path| path.is_file())?
    };
    let path = fs::canonicalize(path).ok().filter(|path| path.is_file())?;
    let name = path.file_name()?.to_str()?;
    let is_shared = SHARED.contains(&name) || name.starts_with("python");
    (!is_shared).then(|| path.to_str().map(str::to_owned))?
}

/// Splits a command at spaces outside double quotes.
fn words(command: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut is_quoted = false;
    let mut letters = command.chars();
    while let Some(letter) = letters.next() {
        match letter {
            '"' => is_quoted = !is_quoted,
            '\\' if is_quoted => words
                .last_mut()
                .into_iter()
                .for_each(|word| word.extend(letters.next())),
            ' ' if !is_quoted => words.push(String::new()),
            _ => words
                .last_mut()
                .into_iter()
                .for_each(|word| word.push(letter)),
        }
    }
    words.retain(|word| !word.is_empty());
    words
}
