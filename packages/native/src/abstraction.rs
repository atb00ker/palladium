//! Readable shared policy and the profiles that reference it.

use std::collections::{BTreeMap, BTreeSet};

use palladium_domain::policy::declarations;
use serde::Serialize;

use crate::files::{Trust, read_policy};
use crate::{Error, System};

#[derive(Serialize)]
pub struct AbstractionSource {
    pub text: String,
    pub includes: Vec<String>,
    pub users: Vec<AbstractionUser>,
}

#[derive(Serialize)]
pub struct AbstractionUser {
    pub filename: String,
    pub label: String,
}

fn policy_name(path: &str) -> bool {
    path.len() <= 255
        && path.split('/').all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._+-".contains(&byte))
        })
}

pub(crate) fn includes(text: &[u8]) -> impl Iterator<Item = &str> {
    std::str::from_utf8(text)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            let rule = line
                .trim_start()
                .strip_prefix('#')
                .unwrap_or(line.trim_start());
            let mut words = rule.split_whitespace();
            if words.next()? != "include" {
                return None;
            }
            let target = match words.next()? {
                "if" if words.next()? == "exists" => words.next()?,
                path => path,
            };
            let path = target.strip_prefix('<')?.strip_suffix('>')?;
            (policy_name(path)
                && ["abstractions/", "local/", "tunables/"]
                    .iter()
                    .any(|prefix| path.starts_with(prefix)))
            .then_some(path)
        })
}

impl System {
    pub fn abstraction_source(&self, name: &str) -> Result<AbstractionSource, Error> {
        if !policy_name(name) {
            return Err(Error::refused("Choose an installed abstraction."));
        }
        let target = format!("abstractions/{name}");
        let bytes = self.shared_source(&target)?;
        let text = String::from_utf8(bytes)
            .map_err(|_| Error::refused("This abstraction is not UTF-8 text."))?;
        let nested = includes(text.as_bytes())
            .filter_map(|path| path.strip_prefix("abstractions/").map(str::to_owned))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut graph = BTreeMap::new();
        let mut users = Vec::new();
        for filename in self.loadable_profile_names() {
            let Ok(source) = read_policy(&self.profiles.join(&filename), Trust::Any) else {
                continue;
            };
            for declaration in declarations(&source) {
                if self.references(includes_in(declaration.text), &target, &mut graph) {
                    users.push(AbstractionUser {
                        filename: filename.clone(),
                        label: declaration.label,
                    });
                }
            }
        }
        users.sort_by(|first, second| {
            (&first.filename, &first.label).cmp(&(&second.filename, &second.label))
        });
        Ok(AbstractionSource {
            text,
            includes: nested,
            users,
        })
    }

    fn shared_source(&self, path: &str) -> Result<Vec<u8>, Error> {
        let root = self.profiles.canonicalize()?;
        let candidate = root.join(path);
        if !candidate.canonicalize()?.starts_with(&root) {
            return Err(Error::refused(
                "This include resolves outside the AppArmor directory.",
            ));
        }
        read_policy(&candidate, Trust::Any)
    }

    fn references(
        &self,
        mut pending: Vec<String>,
        target: &str,
        graph: &mut BTreeMap<String, Vec<String>>,
    ) -> bool {
        let mut visited = BTreeSet::new();
        while let Some(path) = pending.pop() {
            if path == target {
                return true;
            }
            if visited.len() >= 512 {
                break;
            }
            if visited.insert(path.clone()) {
                pending.extend(
                    graph
                        .entry(path.clone())
                        .or_insert_with(|| {
                            let candidate = self.profiles.join(&path);
                            if candidate
                                .symlink_metadata()
                                .is_ok_and(|entry| entry.is_dir())
                                && candidate
                                    .canonicalize()
                                    .ok()
                                    .zip(self.profiles.canonicalize().ok())
                                    .is_some_and(|(path, root)| path.starts_with(root))
                            {
                                return std::fs::read_dir(candidate)
                                    .into_iter()
                                    .flatten()
                                    .flatten()
                                    .filter_map(|entry| entry.file_name().into_string().ok())
                                    .map(|name| format!("{path}/{name}"))
                                    .filter(|name| policy_name(name))
                                    .collect();
                            }
                            self.shared_source(&path)
                                .map_or_else(|_| Vec::new(), |text| includes_in(&text))
                        })
                        .iter()
                        .cloned(),
                );
            }
        }
        false
    }
}

fn includes_in(text: &[u8]) -> Vec<String> {
    includes(text).map(str::to_owned).collect()
}
