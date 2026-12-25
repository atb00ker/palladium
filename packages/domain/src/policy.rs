//! Recognizes a conservative subset of distribution profiles and manages one local tail.

use std::ops::Range;
use std::sync::LazyLock;

use regex::bytes::Regex;
use sha2::{Digest, Sha256};

use crate::Refusal;
use crate::rule::{Rule, render};

/// The largest policy file Palladium reads or writes.
pub const SIZE_LIMIT: usize = 1024 * 1024;

const MARKER: &[u8] = b"\n# Palladium rules v1 ";
const BACKUP_SUFFIXES: [&str; 7] = [
    ".dpkg-new",
    ".dpkg-old",
    ".dpkg-dist",
    ".rpmnew",
    ".rpmsave",
    ".bak",
    ".orig",
];

static HEADER: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        r#"^[ \t]*(?:profile[ \t]+(?:"([^"\n]+)"|([\w./+-]+))|(/[\w./+-]+))(?:[ \t]+[^\n]*)?[ \t]+\{[ \t]*(?:#[^\n]*)?$"#,
    )
});
static BLOCK_START: LazyLock<Regex> = LazyLock::new(|| compile(r"[ \t]\{[ \t]*(?:#[^\n]*)?$"));
static BLOCK_END: LazyLock<Regex> = LazyLock::new(|| compile(r"^[ \t]*\}[ \t]*(?:#[^\n]*)?$"));
static LOCAL_INCLUDE: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        r"^[ \t]*#?include[ \t]+(if[ \t]+exists[ \t]+)?<local/([a-zA-Z0-9_.+-]+)>[ \t]*(?:#[^\n]*)?$",
    )
});
static PROFILE_END: LazyLock<Regex> =
    LazyLock::new(|| compile(r"\A(?:\s|#[^\n]*\n)*\}(?:\s|#[^\n]*\n?)*\z"));

fn compile(pattern: &str) -> Regex {
    Regex::new(&format!("(?m-u){pattern}")).expect("the pattern is a valid constant")
}

/// Whether `filename` can name an installed profile, as opposed to a path or a backup.
pub fn is_profile_filename(filename: &str) -> bool {
    let is_allowed = |byte: u8| byte.is_ascii_alphanumeric() || b"_.+-".contains(&byte);
    let starts_well = filename
        .bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
    starts_well && filename.len() <= 200 && filename.bytes().all(is_allowed)
}

/// Whether the distribution loader considers the filename. Some files the editor refuses can
/// still supply a loaded label.
pub fn is_loadable_profile_filename(filename: &str) -> bool {
    is_profile_filename(filename)
        && !filename.contains(".dpkg-")
        && ![
            ".rpmnew", ".rpmsave", ".pacnew", ".pacsave", ".orig", ".rej",
        ]
        .iter()
        .any(|suffix| filename.ends_with(suffix))
}

pub fn check_filename(filename: &str) -> Result<(), Refusal> {
    let is_backup = BACKUP_SUFFIXES
        .iter()
        .any(|suffix| filename.ends_with(suffix));
    if !is_profile_filename(filename) || is_backup {
        return Err(Refusal::new("Choose an installed profile."));
    }
    Ok(())
}

/// The vendor file of one profile, checked for a shape that is safe to extend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub name: String,
    pub text: Vec<u8>,
    /// Whether the profile still loads without its local file.
    pub is_local_optional: bool,
    /// Whether the file itself says to log what the profile does not allow, and to allow it.
    pub is_complain: bool,
    /// Where the profile starts, after the feature ABI and variables.
    start: usize,
    include: Range<usize>,
}

/// One editable profile: the vendor file, the administrator's local text and Palladium's rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub source: Source,
    pub local: Option<Vec<u8>>,
    /// The local text that Palladium does not manage.
    pub prefix: Vec<u8>,
    pub rules: Vec<Rule>,
    /// Whether Palladium created the local file or appended to existing administrator text.
    is_created: bool,
}

impl Source {
    pub fn parse(filename: &str, text: Vec<u8>) -> Result<Self, Refusal> {
        let header = find_header(&text)?;
        let is_complain = read_flags(&text[header.range.clone()])?;
        let mut includes = LOCAL_INCLUDE
            .captures_iter(&text)
            .filter(|found| found[2] == *filename.as_bytes());
        let include = match (includes.next(), includes.next()) {
            (Some(found), None) if found.get_match().start() >= header.range.end => found,
            _ => {
                return Err(Refusal::new(
                    "This profile needs a single matching local include. The original file will stay untouched.",
                ));
            }
        };
        if !PROFILE_END.is_match(&text[include.get_match().end()..]) {
            return Err(Refusal::new(
                "Only a final local include in a simple profile is supported.",
            ));
        }
        Ok(Self {
            name: header.name,
            start: header.range.start,
            is_complain,
            is_local_optional: include.get(1).is_some(),
            include: include.get_match().range(),
            text,
        })
    }

    /// The profile with `local` in place of its include.
    fn substitute(&self, local: &[u8]) -> Vec<u8> {
        let (head, tail) = self.split();
        [head, local, b"\n", tail].concat()
    }

    /// A profile of only `rules`, under the feature ABI and variables of this one.
    pub fn alone(&self, rules: &str) -> Vec<u8> {
        // On Linux 7.0 the AppArmor 4 parser silently rejects a profile whose only file rules are
        // `audit deny`, so there is always one that allows.
        let profile = format!("profile palladium-check {{\n\"/palladium-check\" r,\n{rules}\n}}\n");
        [&self.text[..self.start], profile.as_bytes()].concat()
    }

    /// The vendor text around the local include.
    pub fn split(&self) -> (&[u8], &[u8]) {
        (
            &self.text[..self.include.start],
            &self.text[self.include.end..],
        )
    }
}

struct Header {
    name: String,
    range: Range<usize>,
    end: usize,
}

/// Substitutes the matching local include for offline checks of an uneditable vendor file.
pub fn with_local(text: &[u8], filename: &str, local: &[u8]) -> Option<Vec<u8>> {
    let mut output = Vec::new();
    let mut offset = 0;
    for found in LOCAL_INCLUDE
        .captures_iter(text)
        .filter(|found| found[2] == *filename.as_bytes())
    {
        let range = found.get_match().range();
        output.extend_from_slice(&text[offset..range.start]);
        output.extend_from_slice(local);
        output.push(b'\n');
        offset = range.end;
    }
    if offset == 0 {
        return None;
    }
    output.extend_from_slice(&text[offset..]);
    Some(output)
}

/// Recognized top-level labels, including files with several declarations or unsupported modes.
pub fn declared_labels(text: &[u8]) -> Vec<String> {
    top_level_headers(text).map_or_else(Vec::new, |headers| {
        headers.into_iter().map(|header| header.name).collect()
    })
}

/// A top-level declaration for display. It is not a validated policy fragment.
pub struct Declaration<'a> {
    pub label: String,
    pub text: &'a [u8],
}

pub fn declarations(text: &[u8]) -> Vec<Declaration<'_>> {
    top_level_headers(text).map_or_else(Vec::new, |headers| {
        headers
            .into_iter()
            .map(|header| Declaration {
                label: header.name,
                text: &text[header.range.start..header.end],
            })
            .collect()
    })
}

fn find_header(text: &[u8]) -> Result<Header, Refusal> {
    let unsupported = || {
        Refusal::new(
            "Mode changes require one top-level profile per file. Choose a profile in Your Rules.",
        )
    };
    let headers = top_level_headers(text).ok_or_else(unsupported)?;
    let [header]: [Header; 1] = headers.try_into().map_err(|_| unsupported())?;
    Ok(header)
}

fn top_level_headers(text: &[u8]) -> Option<Vec<Header>> {
    let mut headers: Vec<Header> = Vec::new();
    let mut depth = 0_usize;
    let mut offset = 0;
    for line in text.split_inclusive(|byte| *byte == b'\n') {
        let start = offset;
        offset += line.len();
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        if line.trim_ascii_start().starts_with(b"#") {
            continue;
        }
        if BLOCK_END.is_match(line) {
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                headers.last_mut()?.end = offset;
            }
        } else if BLOCK_START.is_match(line) {
            if depth == 0 {
                let header = HEADER.captures(line)?;
                let name = header
                    .get(1)
                    .or_else(|| header.get(2))
                    .or_else(|| header.get(3))?;
                headers.push(Header {
                    name: String::from_utf8_lossy(name.as_bytes()).into_owned(),
                    range: start..start + line.len(),
                    end: 0,
                });
            }
            depth += 1;
        }
    }
    (depth == 0).then_some(headers)
}

/// Refuses modes that Palladium leaves alone. Returns whether the profile only logs.
fn read_flags(header: &[u8]) -> Result<bool, Refusal> {
    let header = String::from_utf8_lossy(header);
    // Flags come last. Quoted paths before them can hold parentheses too.
    let flags: Vec<&str> = header
        .rsplit_once('{')
        .and_then(|(header, _)| header.trim_end().strip_suffix(')'))
        .and_then(|header| header.rsplit_once('('))
        .map(|(_, flags)| flags.split([',', ' ', '\t']).collect())
        .unwrap_or_default();
    for flag in &flags {
        match *flag {
            "unconfined" | "default_allow" => {
                return Err(Refusal::new(
                    "This profile normally allows access by default. Ask your administrator for a maintained enforcing profile.",
                ));
            }
            "kill" | "prompt" => {
                return Err(Refusal::new(
                    "This profile can stop the application or ask for a decision. Choose a standard enforcing profile.",
                ));
            }
            _ => {}
        }
    }
    Ok(flags.contains(&"complain"))
}

impl Policy {
    pub fn parse(source: Source, local: Option<Vec<u8>>) -> Result<Self, Refusal> {
        if local.is_none() && !source.is_local_optional {
            return Err(Refusal::new("The required local file is missing."));
        }
        let Some(text) = local else {
            return Ok(Self {
                source,
                local: None,
                prefix: Vec::new(),
                rules: Vec::new(),
                is_created: true,
            });
        };
        let Some(start) = find(&text, MARKER) else {
            return Ok(Self {
                source,
                prefix: text.clone(),
                local: Some(text),
                rules: Vec::new(),
                is_created: false,
            });
        };
        let edited = || {
            Refusal::new(
                "The Palladium section has been edited outside this application. Ask an administrator to review it.",
            )
        };
        let (is_created, rules) = parse_tail(&text[start..]).ok_or_else(edited)?;
        let policy = Self {
            source,
            prefix: text[..start].to_vec(),
            local: Some(text),
            rules,
            is_created,
        };
        let is_intact = policy.local == policy.updated(&policy.rules)?;
        if !is_intact || (is_created && !policy.prefix.is_empty()) {
            return Err(edited());
        }
        Ok(policy)
    }

    /// Whether the existing local file contains only a section created by Palladium.
    pub fn owns_local(&self) -> bool {
        self.is_created && self.local.is_some()
    }

    /// The local file that holds `rules`. Keep an existing managed section, even when empty,
    /// so the startup loader can invalidate policy cached with the previous rules.
    pub fn updated(&self, rules: &[Rule]) -> Result<Option<Vec<u8>>, Refusal> {
        let policy = render(rules)?;
        if rules.is_empty() && self.local.as_deref().is_none_or(|text| text == self.prefix) {
            return Ok(self.local.clone());
        }
        let origin: &[u8] = if self.is_created {
            b"new "
        } else {
            b"existing "
        };
        let encoded = serde_json::to_vec(rules)
            .map_err(|error| Refusal::new(format!("Cannot store these rules: {error}")))?;
        let local = [
            &*self.prefix,
            MARKER,
            origin,
            &*encoded,
            b"\n",
            policy.as_bytes(),
        ]
        .concat();
        if local.len() > SIZE_LIMIT {
            return Err(Refusal::new(
                "This change would exceed the local file size limit.",
            ));
        }
        Ok(Some(local))
    }

    /// The whole profile with `local` in place, for the parser.
    pub fn preview(&self, local: Option<&[u8]>) -> Vec<u8> {
        self.source.substitute(local.unwrap_or_default())
    }

    /// Identifies the exact files this policy was read from.
    pub fn revision(&self) -> String {
        let local = self.local.as_deref().map_or_else(|| "-".to_owned(), digest);
        format!("{}:{local}", digest(&self.source.text))
    }
}

fn parse_tail(tail: &[u8]) -> Option<(bool, Vec<Rule>)> {
    let content = tail.strip_prefix(MARKER)?;
    let line = content.split(|byte| *byte == b'\n').next()?;
    let (is_created, encoded) = match line.strip_prefix(b"new ") {
        Some(encoded) => (true, encoded),
        None => (false, line.strip_prefix(b"existing ")?),
    };
    Some((is_created, serde_json::from_slice(encoded).ok()?))
}

fn find(text: &[u8], pattern: &[u8]) -> Option<usize> {
    text.windows(pattern.len())
        .position(|window| window == pattern)
}

pub fn digest(content: &[u8]) -> String {
    use std::fmt::Write;

    Sha256::digest(content)
        .iter()
        .fold(String::new(), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        })
}
