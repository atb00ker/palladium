//! Tells the programs a person chose to install from those that came with the system.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::process::{Command, Stdio};

use serde::Serialize;

use crate::System;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// Part of the default installation, or brought along by another package.
    System,
    /// Installed on purpose.
    User,
}

/// Who owns some files, and which packages belong to the system.
pub(crate) struct Packages {
    owners: HashMap<String, String>,
    system: BTreeSet<String>,
}

impl System {
    /// Asks dpkg about `paths` at once. Other package managers have no answer, so only the
    /// location decides there.
    pub(crate) fn packages(&self, paths: &[String]) -> Packages {
        // Packages from before the merged /usr list their programs under /bin.
        let paths = paths.iter().flat_map(|path| {
            let short = path
                .strip_prefix("/usr")
                .filter(|path| path.starts_with('/'));
            [Some(path.as_str()), short].into_iter().flatten()
        });
        let mut search = vec!["-S".to_owned(), "--".to_owned()];
        search.extend(paths.map(escape));
        let mut owners = HashMap::new();
        for line in self.query(&search).lines() {
            if let Some((package, path)) = line.split_once(": ")
                && !package.starts_with("diversion ")
            {
                let package = package.split([':', ',']).next().unwrap_or(package);
                owners.insert(path.to_owned(), package.to_owned());
            }
        }
        Packages {
            owners,
            system: self.system_packages(),
        }
    }

    fn system_packages(&self) -> BTreeSet<String> {
        let format = "-f=${Package}\\t${Priority}\\t${Section}\\t${Depends}, ${Recommends}\\n";
        let mut system = BTreeSet::new();
        for line in self.query(&["-W".to_owned(), format.to_owned()]).lines() {
            let mut fields = line.splitn(4, '\t');
            let (Some(name), Some(priority), Some(section), Some(needs)) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            if matches!(priority, "required" | "important" | "standard") {
                system.insert(name.to_owned());
            }
            // The desktop itself, such as ubuntu-desktop, names everything it installs.
            if section.ends_with("metapackages") || name.starts_with("task-") {
                system.insert(name.to_owned());
                system.extend(
                    needs
                        .split([',', '|'])
                        .filter_map(|need| need.split_whitespace().next())
                        .map(str::to_owned),
                );
            }
        }
        let states = fs::read_to_string(&self.package_states).unwrap_or_default();
        for entry in states.split("\n\n") {
            if entry.lines().any(|line| line == "Auto-Installed: 1") {
                system.extend(
                    entry
                        .lines()
                        .filter_map(|line| line.strip_prefix("Package: "))
                        .map(str::to_owned),
                );
            }
        }
        system
    }

    /// Paths without an owner make dpkg fail, and it still prints the others.
    fn query(&self, arguments: &[String]) -> String {
        Command::new(&self.package_query)
            .args(arguments)
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
            .unwrap_or_default()
    }
}

impl Packages {
    pub fn origin(&self, path: &str) -> Origin {
        let owner = self
            .owners
            .get(path)
            .or_else(|| self.owners.get(path.strip_prefix("/usr")?));
        let is_system = match owner {
            Some(package) => self.system.contains(package),
            None => {
                !path.starts_with("/usr/local/")
                    && ["/usr/", "/bin/", "/sbin/", "/lib", "/etc/"]
                        .iter()
                        .any(|folder| path.starts_with(folder))
            }
        };
        if is_system {
            Origin::System
        } else {
            Origin::User
        }
    }
}

fn escape(path: &str) -> String {
    path.chars()
        .flat_map(|letter| {
            let escape = "*?[\\".contains(letter).then_some('\\');
            escape.into_iter().chain([letter])
        })
        .collect()
}
