//! Readable shared policy and the profiles that reference it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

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

pub(crate) fn policy_name(path: &str) -> bool {
    path.len() <= 255
        && path.split('/').all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._+-".contains(&byte))
        })
}

/// The include token in an AppArmor directive, including its delimiters.
pub(crate) fn include_token(line: &str) -> Result<Option<&str>, ()> {
    let rule = line.trim_start();
    let directive = rule.strip_prefix('#').unwrap_or(rule);
    let Some(rest) = directive.strip_prefix("include") else {
        return Ok(None);
    };
    if !rule.starts_with('#') && !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
        return Ok(None);
    }
    let rest = rest.trim_start();
    let token = if let Some(rest) = rest
        .strip_prefix("if")
        .filter(|rest| rest.starts_with(char::is_whitespace))
    {
        rest.trim_start()
            .strip_prefix("exists")
            .filter(|rest| rest.starts_with(char::is_whitespace))
            .ok_or(())?
            .trim_start()
    } else {
        rest
    };
    let end = match token.as_bytes().first() {
        Some(b'<') => token[1..].find('>').ok_or(())? + 2,
        Some(b'"') => token[1..].find('"').ok_or(())? + 2,
        Some(_) => token.find(char::is_whitespace).unwrap_or(token.len()),
        None => return Err(()),
    };
    let suffix = token[end..].trim_start();
    if !suffix.is_empty() && !suffix.starts_with('#') {
        return Err(());
    }
    Ok(Some(&token[..end]))
}

pub(crate) fn include_name<'a>(root: &Path, token: &'a str) -> Option<&'a str> {
    let path = if let Some(path) = token
        .strip_prefix('<')
        .and_then(|path| path.strip_suffix('>'))
    {
        path
    } else {
        let path = token
            .strip_prefix('"')
            .and_then(|path| path.strip_suffix('"'))
            .unwrap_or(token);
        if path.starts_with('/') {
            let root = root.to_str()?.trim_end_matches('/');
            path.strip_prefix(root)?.strip_prefix('/')?
        } else {
            path
        }
    };
    policy_name(path).then_some(path)
}

pub(crate) fn includes<'a>(text: &'a [u8], root: &Path) -> impl Iterator<Item = &'a str> {
    std::str::from_utf8(text)
        .unwrap_or_default()
        .lines()
        .filter_map(move |line| include_name(root, include_token(line).ok()??))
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
        let nested = includes(text.as_bytes(), &self.profiles)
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
                if self.references(self.includes_in(declaration.text), &target, &mut graph) {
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
                                .map_or_else(|_| Vec::new(), |text| self.includes_in(&text))
                        })
                        .iter()
                        .cloned(),
                );
            }
        }
        false
    }
    fn includes_in(&self, text: &[u8]) -> Vec<String> {
        includes(text, &self.profiles).map(str::to_owned).collect()
    }
}
