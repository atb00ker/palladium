//! Small, reversible changes to administrator-authored AppArmor files.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

mod statement;

pub use statement::{Statement, StatementVerification};

use crate::Refusal;
use crate::policy::{SIZE_LIMIT, Source, check_filename, declarations, digest};
use crate::rule::{
    Access, Capability, Family, Network, PathAccess, PathRule, Rule, Transport, Userns, check_path,
    render,
};

/// The complete file for disk and the one declaration to replace in the kernel.
#[derive(Debug)]
pub struct Scoped {
    pub local: String,
    pub installed: bool,
    pub updated: Vec<u8>,
    pub source: Source,
    pub original: Vec<u8>,
    pub body: Range<usize>,
}

fn unsupported() -> Refusal {
    Refusal::new(
        "Only simple, distinct profiles with no mode flags or nested blocks can be edited individually.",
    )
}

fn local_name(filename: &str, label: &str) -> String {
    let key = digest(format!("{filename}\0{label}").as_bytes());
    format!("palladium-{key}")
}

fn checked_size(size: usize) -> Result<(), Refusal> {
    if size > SIZE_LIMIT {
        return Err(Refusal::new(
            "This policy file is too large to edit safely.",
        ));
    }
    Ok(())
}

impl Scoped {
    pub fn parse(filename: &str, bytes: &[u8], label: &str) -> Result<Self, Refusal> {
        check_filename(filename)?;
        checked_size(bytes.len())?;
        let text = std::str::from_utf8(bytes).map_err(|_| unsupported())?;
        let preamble = gap(text, true);
        let mut offset = preamble.len();
        let mut labels = BTreeSet::new();
        let mut selected = None;
        for declaration in declarations(bytes) {
            let block = std::str::from_utf8(declaration.text).map_err(|_| unsupported())?;
            if !text[offset..].starts_with(block) || !labels.insert(declaration.label.clone()) {
                return Err(unsupported());
            }
            let local = local_name(filename, &declaration.label);
            let include = format!("    #include if exists <local/{local}>\n");
            let (end, managed) = check_block(block, &include)?;
            if declaration.label == label {
                let body = offset + first_line(block).len()..offset + managed.unwrap_or(end);
                selected = Some((
                    local,
                    block,
                    offset,
                    offset + end,
                    body,
                    include,
                    managed.is_some(),
                ));
            }
            offset += block.len();
            offset += gap(&text[offset..], false).len();
        }
        if offset != bytes.len() {
            return Err(unsupported());
        }
        let (local, block, start, end, body, include, installed) =
            selected.ok_or_else(unsupported)?;
        let insert = if installed { "" } else { &include };
        checked_size(bytes.len() + insert.len())?;
        let updated = [&bytes[..end], insert.as_bytes(), &bytes[end..]].concat();
        let original = [preamble.as_bytes(), block.as_bytes()].concat();
        let portion = &updated[start..start + block.len() + insert.len()];
        let source = Source::parse(&local, [preamble.as_bytes(), portion].concat())?;
        Ok(Self {
            local,
            installed,
            updated,
            source,
            original,
            body,
        })
    }
}

/// Between declarations only blank lines and comments may be skipped.
fn gap(text: &str, first: bool) -> &str {
    let mut end = 0;
    for raw in text.split_inclusive('\n') {
        let line = raw.trim_matches([' ', '\t', '\n']);
        let global = matches!(
            line,
            "#include <tunables/global>" | "include <tunables/global>"
        );
        if !(comment(line)
            || first && (global || matches!(line, "abi <abi/3.0>," | "abi <abi/4.0>,")))
        {
            break;
        }
        end += raw.len();
    }
    &text[..end]
}

fn comment(line: &str) -> bool {
    line.is_empty() || (line.starts_with('#') && !line.starts_with("#include"))
}

static HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:/[a-zA-Z0-9_./+-]+|profile[ \t]+[a-zA-Z0-9_./+-]+(?:[ \t]+/[a-zA-Z0-9_./+-]+\*?)?)[ \t]+\{[ \t]*(?:#.*)?$").unwrap()
});

static ABSTRACTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^#?include[ \t]+(?:if[ \t]+exists[ \t]+)?<abstractions/[a-zA-Z0-9_./+-]+>[ \t]*(?:#.*)?$",
    )
    .unwrap()
});

fn check_block(block: &str, include: &str) -> Result<(usize, Option<usize>), Refusal> {
    let mut lines = block.split_inclusive('\n');
    let header = lines.next().ok_or_else(unsupported)?;
    if !HEADER.is_match(header.trim_ascii()) {
        return Err(unsupported());
    }
    let close = lines.next_back().ok_or_else(unsupported)?;
    let mut managed = None;
    let mut offset = header.len();
    for raw in lines {
        let start = offset;
        offset += raw.len();
        let line = raw.trim_ascii();
        if comment(line) {
            continue;
        }
        if managed.is_some() {
            return Err(unsupported());
        }
        if raw == include {
            managed = Some(start);
        } else if !ABSTRACTION.is_match(line) && !plain_rule(line) {
            return Err(unsupported());
        }
    }
    Ok((block.len() - close.len(), managed))
}

fn plain_rule(line: &str) -> bool {
    static VARIABLE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"@\{[a-zA-Z_][a-zA-Z0-9_]*\}").unwrap());
    let code = line
        .split_once('#')
        .map_or(line, |(code, _)| code.trim_end());
    code.ends_with(',')
        && !code.starts_with("include")
        && !VARIABLE.replace_all(code, "").contains(['{', '}', '\\'])
}

/// A handwritten abstraction. Only complete, independently understood statements get slots.
#[derive(Debug)]
pub struct Shared {
    pub rules: Vec<Rule>,
    /// Existing paths stay on the host. Requests identify a slot and a fixed permission.
    pub paths: Vec<PathEntry>,
    pub capabilities: Vec<Capability>,
    pub statements: Vec<Statement>,
    pub can_append_rules: bool,
    profile_body: bool,
    crlf: bool,
    text: String,
    slots: Vec<Slot>,
}

#[derive(Serialize)]
pub struct SharedSources {
    pub rules: Vec<String>,
    pub paths: Vec<String>,
    pub capabilities: Vec<String>,
    pub statements: Vec<String>,
}

#[derive(Default)]
pub struct SourceChanges {
    pub capabilities: Vec<CapabilityChange>,
    pub paths: Vec<PathChange>,
    pub statements: Vec<StatementChange>,
    pub appended_rules: String,
}

#[derive(Default)]
struct AppendedRules {
    paths: Vec<PathEntry>,
    capabilities: Vec<Capability>,
    statements: Vec<Statement>,
    source: String,
}

pub struct AppendedVerification {
    pub source: String,
    pub typed_rules: Vec<Rule>,
    pub pivot_root: bool,
}

impl AppendedRules {
    fn parse(text: &str) -> Option<Self> {
        let mut additions = Self::default();
        for line in text.lines() {
            let line = line.trim_matches([' ', '\t']);
            if line.is_empty() {
                continue;
            }
            if line.chars().any(|c| c.is_control() && c != '\t') {
                return None;
            }
            if let Some(capability) = capability(line) {
                additions.capabilities.push(capability);
            } else if let Some(statement) = Statement::parse(line) {
                additions.statements.push(statement);
            } else {
                if !line.starts_with("allow ") && !line.starts_with("deny ") {
                    return None;
                }
                additions.paths.push(PathEntry::parse(line)?);
            }
            additions.source.push_str(line);
            additions.source.push('\n');
        }
        (text.is_empty() || !additions.source.is_empty()).then_some(additions)
    }
}

#[derive(Clone, Copy, Default)]
struct SourceState {
    count: usize,
    last: Option<usize>,
}

#[derive(Clone)]
enum SourceOperation {
    Capability(CapabilityChange),
    Path(PathChange),
    Statement(StatementChange),
}

struct SourceLink {
    previous: Option<usize>,
    operation: SourceOperation,
}

#[derive(Debug)]
struct Slot {
    statement: Range<usize>,
    code: Range<usize>,
    removal: Range<usize>,
    item: Item,
}

#[derive(Debug)]
enum Item {
    Rule(usize),
    Path(usize),
    Capability(usize),
    Statement(usize),
}

// Each generated rule is checked independently. This lets one handwritten statement expand to
// several lines without moving the comments and declarations on either side of it.
const MARKER: &str = "# Palladium shared rule v1 ";

fn damaged() -> Refusal {
    Refusal::new("A generated shared rule changed outside Palladium. Review the abstraction first.")
}

fn managed(rule: &Rule) -> Result<String, Refusal> {
    let json = serde_json::to_string(rule).map_err(|_| damaged())?;
    let policy = render(std::slice::from_ref(rule))?;
    Ok(format!("{MARKER}{json}\n{}", policy.trim_end_matches('\n')))
}

impl Shared {
    pub fn parse(bytes: &[u8]) -> Result<Self, Refusal> {
        Self::parse_statements(bytes, false)
    }

    /// The caller has already checked the declaration's profile-body boundaries.
    pub fn parse_profile_body(bytes: &[u8]) -> Result<Self, Refusal> {
        Self::parse_statements(bytes, true)
    }

    fn parse_statements(bytes: &[u8], profile_body: bool) -> Result<Self, Refusal> {
        checked_size(bytes.len())?;
        let text = std::str::from_utf8(bytes)
            .map_err(|_| Refusal::new("This abstraction is not UTF-8 text."))?;
        let mut shared = Self {
            rules: Vec::new(),
            paths: Vec::new(),
            capabilities: Vec::new(),
            statements: Vec::new(),
            can_append_rules: false,
            profile_body,
            crlf: text.contains("\r\n"),
            text: text.to_owned(),
            slots: Vec::new(),
        };
        let mut offset = 0;
        let mut standalone = true;
        while offset < text.len() {
            let rest = &text[offset..];
            let content = rest.trim_start_matches([' ', '\t']);
            let start = text.len() - content.len();
            let line = first_line(content);
            if !profile_body && let Some(json) = line.strip_prefix(MARKER) {
                let rule = serde_json::from_str(json).map_err(|_| damaged())?;
                let expected = managed(&rule)?;
                let tail = content.strip_prefix(&expected).ok_or_else(damaged)?;
                let end = start + expected.len();
                let suffix = first_line(tail);
                if !safe_suffix(suffix) {
                    return Err(damaged());
                }
                let item = shared.add(rule);
                offset = shared.record(item, offset, start..end, suffix);
            } else if standalone && let Some((code, item)) = shared.read_line(line) {
                let end = start + code;
                offset = shared.record(item, offset, start..end, &line[code..]);
            } else {
                // After an ambiguous statement or block, a line that looks like a grant may
                // belong to a preceding qualifier or conditional. Keep the rest verbatim.
                offset = start + line.len();
                let line = line.trim_ascii();
                standalone &= comment(line) || ABSTRACTION.is_match(line) || plain_rule(line);
            }
        }
        shared.can_append_rules = standalone;
        render(&shared.rules)?;
        Ok(shared)
    }

    /// Source excerpts in the same order as the editable rules and paths.
    pub fn sources(&self) -> SharedSources {
        let mut sources = SharedSources {
            rules: Vec::with_capacity(self.rules.len()),
            paths: Vec::with_capacity(self.paths.len()),
            capabilities: Vec::with_capacity(self.capabilities.len()),
            statements: Vec::with_capacity(self.statements.len()),
        };
        for slot in &self.slots {
            let text = self.text[slot.statement.clone()].to_owned();
            match slot.item {
                Item::Rule(_) => sources.rules.push(text),
                Item::Path(_) => sources.paths.push(text),
                Item::Capability(_) => sources.capabilities.push(text),
                Item::Statement(_) => sources.statements.push(text),
            }
        }
        sources
    }

    fn add(&mut self, rule: Rule) -> Item {
        let index = self.rules.len();
        self.rules.push(rule);
        Item::Rule(index)
    }

    fn record(&mut self, item: Item, start: usize, code: Range<usize>, suffix: &str) -> usize {
        let end = code.end + suffix.len();
        let removal = if suffix.trim_ascii().is_empty() {
            start..end
        } else {
            code.clone()
        };
        self.slots.push(Slot {
            statement: start..end,
            code,
            removal,
            item,
        });
        end
    }

    fn read_line(&mut self, line: &str) -> Option<(usize, Item)> {
        let code = line
            .split('#')
            .next()?
            .trim_end_matches([' ', '\t', '\r', '\n']);
        if !safe_suffix(&line[code.len()..]) {
            return None;
        }
        let item = if let Some(capability) = capability(code) {
            self.capabilities.push(capability);
            Item::Capability(self.capabilities.len() - 1)
        } else if let Some(statement) = Statement::parse(code) {
            self.statements.push(statement);
            Item::Statement(self.statements.len() - 1)
        } else if !self.profile_body
            && let Some(rule) = literal(code)
        {
            self.add(rule)
        } else {
            self.paths.push(PathEntry::parse(code)?);
            Item::Path(self.paths.len() - 1)
        };
        Some((code.len(), item))
    }

    /// Lower source edits to the exact operations the typed editor can reproduce.
    /// Unchanged spans are compared as bytes, including whitespace, comments and includes.
    pub fn source_changes(&self, draft: &str) -> Result<SourceChanges, Refusal> {
        checked_size(draft.len())?;
        let invalid =
            || Refusal::new("Edit a supported statement or add a supported rule at the end.");
        if draft == self.text {
            return Err(invalid());
        }
        let edits = if let Some(tail) = draft.strip_prefix(&self.text)
            && self.parse_appended_rules(tail).is_some()
        {
            SourceChanges {
                appended_rules: tail.to_owned(),
                ..SourceChanges::default()
            }
        } else {
            let mut limit = 1;
            let mut work = 0;
            loop {
                if let Some((edits, count)) = self.find_source_changes(draft, limit, &mut work)?
                    && (count <= limit || limit >= self.slots.len())
                {
                    break edits;
                }
                if limit >= self.slots.len() {
                    return Err(invalid());
                }
                limit = (2 * limit).min(self.slots.len());
            }
        };
        if self.updated_source(
            &self.rules,
            &edits.paths,
            &edits.capabilities,
            &edits.statements,
            &edits.appended_rules,
        )? != draft.as_bytes()
        {
            return Err(invalid());
        }
        Ok(edits)
    }

    fn find_source_changes(
        &self,
        draft: &str,
        limit: usize,
        work: &mut usize,
    ) -> Result<Option<(SourceChanges, usize)>, Refusal> {
        let mut offset = 0;
        let mut states = BTreeMap::from([(0, SourceState::default())]);
        let mut links = Vec::new();
        for slot in &self.slots {
            let Some(options) = self.source_alternatives(slot) else {
                continue;
            };
            *work += states.len() * (options.len() + 1);
            if *work > 4 * SIZE_LIMIT {
                return Err(Refusal::new(
                    "Review these source changes in smaller groups.",
                ));
            }
            let original = &self.text[slot.statement.clone()];
            let unchanged = &self.text[offset..slot.statement.start];
            let mut next = BTreeMap::<usize, SourceState>::new();
            for (position, state) in states {
                let Some(tail) = draft[position..].strip_prefix(unchanged) else {
                    continue;
                };
                if let Some(rest) = tail.strip_prefix(original) {
                    let key = draft.len() - rest.len();
                    if next.get(&key).is_none_or(|saved| saved.count > state.count) {
                        next.insert(key, state);
                    }
                }
                if state.count >= limit {
                    continue;
                }
                let count = state.count + 1;
                for (text, operation) in &options {
                    let Some(rest) = tail.strip_prefix(text) else {
                        continue;
                    };
                    let key = draft.len() - rest.len();
                    if next.get(&key).is_none_or(|saved| saved.count > count) {
                        let last = Some(links.len());
                        links.push(SourceLink {
                            previous: state.last,
                            operation: operation.clone(),
                        });
                        next.insert(key, SourceState { count, last });
                    }
                }
            }
            if next.is_empty() {
                return Ok(None);
            }
            offset = slot.statement.end;
            states = next;
        }

        // A newly appended rule counts as an edit. When the cost is equal, keep the
        // existing slots instead of expressing an access change as a deletion and append.
        let mut best: Option<(&SourceState, &str, usize)> = None;
        let unchanged = &self.text[offset..];
        for (position, state) in &states {
            let remaining = &draft[*position..];
            if remaining.len() < unchanged.len() {
                continue;
            }
            *work += unchanged.len();
            if *work > 4 * SIZE_LIMIT {
                return Err(Refusal::new(
                    "Review these source changes in smaller groups.",
                ));
            }
            let Some(tail) = remaining.strip_prefix(unchanged) else {
                continue;
            };
            if best.is_some_and(|(_, rest, count)| (count, rest.len()) <= (state.count, tail.len()))
            {
                continue;
            }
            let mut count = state.count;
            if !tail.is_empty() {
                if !self.can_append_rules {
                    continue;
                }
                *work += tail.len();
                if *work > 4 * SIZE_LIMIT {
                    return Err(Refusal::new(
                        "Review these source changes in smaller groups.",
                    ));
                }
                let Some(additions) = self.parse_appended_rules(tail) else {
                    continue;
                };
                count += additions.paths.len()
                    + additions.capabilities.len()
                    + additions.statements.len();
            }
            if best.is_none_or(|(_, rest, saved)| (count, tail.len()) < (saved, rest.len())) {
                best = Some((state, tail, count));
            }
        }
        let Some((state, appended_rules, count)) = best else {
            return Ok(None);
        };
        let mut last = state.last;
        let mut edits = SourceChanges {
            appended_rules: appended_rules.to_owned(),
            ..SourceChanges::default()
        };
        while let Some(index) = last {
            let link = &links[index];
            match &link.operation {
                SourceOperation::Capability(edit) => edits.capabilities.push(edit.clone()),
                SourceOperation::Path(edit) => edits.paths.push(edit.clone()),
                SourceOperation::Statement(edit) => edits.statements.push(edit.clone()),
            }
            last = link.previous;
        }
        edits.capabilities.reverse();
        edits.paths.reverse();
        edits.statements.reverse();
        Ok(Some((edits, count)))
    }

    fn source_alternatives(&self, slot: &Slot) -> Option<Vec<(String, SourceOperation)>> {
        let removed = || {
            [
                &self.text[slot.statement.start..slot.removal.start],
                &self.text[slot.removal.end..slot.statement.end],
            ]
            .concat()
        };
        match slot.item {
            Item::Capability(index) | Item::Statement(index) => {
                let (saved, kind): (_, fn(CapabilityChange) -> SourceOperation) = match slot.item {
                    Item::Capability(_) => {
                        (self.capabilities[index].access, SourceOperation::Capability)
                    }
                    _ => (self.statements[index].access, SourceOperation::Statement),
                };
                let access = match saved {
                    Access::Allow => Access::Block,
                    Access::Block => Access::Allow,
                };
                let replacement = self.with_statement_code(slot, &self.access_code(slot, access));
                Some(vec![
                    (
                        replacement,
                        kind(CapabilityChange {
                            index,
                            access: Some(access),
                        }),
                    ),
                    (
                        removed(),
                        kind(CapabilityChange {
                            index,
                            access: None,
                        }),
                    ),
                ])
            }
            Item::Path(index) => {
                let saved = &self.paths[index];
                let mut options = CHOICES
                    .iter()
                    .filter(|&&(access, ..)| access != saved.access)
                    .map(|&(access, ..)| {
                        let code = PathEntry {
                            access,
                            ..saved.clone()
                        }
                        .replace(&self.text[slot.code.clone()]);
                        (
                            self.with_statement_code(slot, &code),
                            SourceOperation::Path(PathChange {
                                index,
                                access: Some(access),
                            }),
                        )
                    })
                    .collect::<Vec<_>>();
                options.push((
                    removed(),
                    SourceOperation::Path(PathChange {
                        index,
                        access: None,
                    }),
                ));
                Some(options)
            }
            _ => None,
        }
    }

    fn with_statement_code(&self, slot: &Slot, code: &str) -> String {
        [
            &self.text[slot.statement.start..slot.code.start],
            code,
            &self.text[slot.code.end..slot.statement.end],
        ]
        .concat()
    }

    fn access_code(&self, slot: &Slot, access: Access) -> String {
        let code = &self.text[slot.code.clone()];
        let body = code.strip_prefix("audit deny ").unwrap_or(code);
        let prefix = if access == Access::Block {
            "audit deny "
        } else {
            ""
        };
        format!("{prefix}{body}")
    }

    /// Verify changes in isolation so unrelated vendor warnings never hide a downgrade.
    pub fn changed_lines(&self, edits: &[PathChange]) -> Result<String, Refusal> {
        let mut lines = String::new();
        for slot in &self.slots {
            if let Item::Path(index) = slot.item
                && let Some(access) = edits
                    .iter()
                    .find(|e| e.index == index)
                    .and_then(|e| e.access)
            {
                let path = PathEntry {
                    access,
                    ..self.paths[index].clone()
                };
                lines.push_str(&path.replace(&self.text[slot.code.clone()]));
                lines.push('\n');
                checked_size(lines.len())?;
            }
        }
        Ok(lines)
    }

    pub fn updated(
        &self,
        rules: &[Rule],
        edits: &[PathChange],
        capabilities: &[CapabilityChange],
    ) -> Result<Vec<u8>, Refusal> {
        self.updated_with_statements(rules, edits, capabilities, &[])
    }

    pub fn updated_with_statements(
        &self,
        rules: &[Rule],
        edits: &[PathChange],
        capabilities: &[CapabilityChange],
        statements: &[StatementChange],
    ) -> Result<Vec<u8>, Refusal> {
        self.updated_source(rules, edits, capabilities, statements, "")
    }

    pub fn appended_rule_verification(
        &self,
        appended: &str,
    ) -> Result<AppendedVerification, Refusal> {
        let additions = self
            .parse_appended_rules(appended)
            .ok_or_else(|| Refusal::new("Add supported rules at the end of the source."))?;
        let mut typed_rules: Vec<_> = additions
            .capabilities
            .into_iter()
            .map(Rule::Capability)
            .collect();
        let mut pivot_root = false;
        for statement in additions.statements {
            match statement.verification(statement.access) {
                StatementVerification::Typed(rule) => typed_rules.push(rule),
                StatementVerification::PivotRoot => pivot_root = true,
                StatementVerification::AllSockets => {}
            }
        }
        Ok(AppendedVerification {
            source: additions.source,
            typed_rules,
            pivot_root,
        })
    }

    fn parse_appended_rules(&self, appended: &str) -> Option<AppendedRules> {
        checked_size(appended.len()).ok()?;
        if !appended.is_empty()
            && (!self.can_append_rules
                || appended
                    .split_inclusive('\n')
                    .any(|line| line.ends_with('\n') && line.ends_with("\r\n") != self.crlf))
        {
            return None;
        }
        AppendedRules::parse(appended)
    }

    pub fn updated_source(
        &self,
        rules: &[Rule],
        edits: &[PathChange],
        capabilities: &[CapabilityChange],
        statements: &[StatementChange],
        appended: &str,
    ) -> Result<Vec<u8>, Refusal> {
        checked_size(appended.len())?;
        let additions = self
            .parse_appended_rules(appended)
            .ok_or_else(|| Refusal::new("Cannot add rules after this source."))?;
        render(rules)?;
        let mut indices = BTreeSet::new();
        let mut kept = self.paths.iter().cloned().map(Some).collect::<Vec<_>>();
        for edit in edits {
            if !indices.insert(edit.index) || edit.index >= kept.len() {
                return Err(Refusal::new("Review the selected shared path rules again."));
            }
            kept[edit.index] = edit.access.map(|access| PathEntry {
                access,
                ..self.paths[edit.index].clone()
            });
        }
        let mut capability_edits = BTreeMap::new();
        for edit in capabilities {
            if edit.index >= self.capabilities.len()
                || capability_edits.insert(edit.index, edit.access).is_some()
            {
                return Err(Refusal::new(
                    "Review the selected shared capability statements again.",
                ));
            }
        }
        let mut statement_edits = BTreeMap::new();
        for edit in statements {
            if edit.index >= self.statements.len()
                || statement_edits.insert(edit.index, edit.access).is_some()
            {
                return Err(Refusal::new(
                    "Review the selected AppArmor statements again.",
                ));
            }
        }
        let mut text = String::new();
        let mut offset = 0;
        let mut pending = rules;
        for slot in &self.slots {
            let replacement = match slot.item {
                Item::Path(index) if !indices.contains(&index) => continue,
                Item::Path(index) => kept[index]
                    .as_ref()
                    .map(|path| path.replace(&self.text[slot.code.clone()])),
                Item::Rule(index) => self.replacement(slot, index, &mut pending)?,
                Item::Statement(index) => {
                    let Some(&access) = statement_edits.get(&index) else {
                        continue;
                    };
                    if access == Some(self.statements[index].access) {
                        continue;
                    }
                    access.map(|access| self.access_code(slot, access))
                }
                Item::Capability(index) => {
                    let Some(&access) = capability_edits.get(&index) else {
                        continue;
                    };
                    let original = &self.capabilities[index];
                    if access == Some(original.access) {
                        continue;
                    }
                    access.map(|access| self.access_code(slot, access))
                }
            };
            let range = if replacement.is_some() {
                &slot.code
            } else {
                &slot.removal
            };
            text.push_str(&self.text[offset..range.start]);
            if let Some(code) = replacement {
                text.push_str(&code);
            }
            offset = range.end;
        }
        text.push_str(&self.text[offset..]);
        for rule in pending {
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            text.push_str(&managed(rule)?);
            text.push('\n');
        }
        if !appended.is_empty()
            && !text.is_empty()
            && !text.ends_with('\n')
            && !appended.starts_with(['\n', '\r'])
        {
            return Err(Refusal::new("Start new rules on a separate line."));
        }
        checked_size(text.len() + appended.len())?;
        text.push_str(appended);
        let result = Self::parse_statements(text.as_bytes(), self.profile_body)?;
        let expected_capabilities =
            self.capabilities
                .iter()
                .enumerate()
                .filter_map(|(index, original)| {
                    capability_edits
                        .get(&index)
                        .copied()
                        .unwrap_or(Some(original.access))
                        .map(|access| Capability {
                            name: original.name,
                            access,
                        })
                });
        let expected_statements =
            self.statements
                .iter()
                .enumerate()
                .filter_map(|(index, original)| {
                    statement_edits
                        .get(&index)
                        .copied()
                        .unwrap_or(Some(original.access))
                        .map(|access| original.with_access(access))
                });
        if result.rules != rules
            || !kept
                .iter()
                .flatten()
                .chain(&additions.paths)
                .eq(&result.paths)
            || !expected_capabilities
                .chain(additions.capabilities)
                .eq(result.capabilities)
            || !expected_statements
                .chain(additions.statements)
                .eq(result.statements)
        {
            return Err(Refusal::new(
                "Cannot preserve the other shared rules in this file.",
            ));
        }
        Ok(text.into_bytes())
    }

    /// Unchanged rules anchor a run of edits, so removing the first rule does not reformat
    /// every rule after it or detach them from their comments.
    fn replacement(
        &self,
        slot: &Slot,
        index: usize,
        pending: &mut &[Rule],
    ) -> Result<Option<String>, Refusal> {
        let Some(first) = pending.first() else {
            return Ok(None);
        };
        if self.rules[index + 1..].contains(first) {
            return Ok(None);
        }
        if let Some(count) = pending.iter().position(|rule| *rule == self.rules[index]) {
            let mut code = String::new();
            for added in &pending[..count] {
                code.push_str(&managed(added)?);
                code.push('\n');
            }
            code.push_str(&self.text[slot.code.clone()]);
            *pending = &pending[count + 1..];
            return Ok(Some(code));
        }
        *pending = &pending[1..];
        let code = render(std::slice::from_ref(first))?;
        let code = code.trim_end_matches('\n');
        if !self.text[slot.code.clone()].starts_with(MARKER)
            && !code.contains('#')
            && literal(code).as_ref() == Some(first)
        {
            return Ok(Some(code.to_owned()));
        }
        managed(first).map(Some)
    }
}

// Removing a rule must never turn its trailing comment into a live include or metadata.
fn safe_suffix(suffix: &str) -> bool {
    let suffix = suffix.trim_ascii();
    comment(suffix) && !suffix.starts_with("# Palladium shared rule")
}

fn first_line(text: &str) -> &str {
    text.split_inclusive('\n').next().unwrap_or("")
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    Read,
    Write,
    Lock,
    Map,
    Run,
    MapRun,
    WriteRun,
    DenyRead,
    DenyWrite,
    DenyBoth,
}

#[derive(Serialize)]
pub struct Choice {
    access: Permission,
    title: &'static str,
}

// These are the only tokens that may replace a permission in an existing statement.
const CHOICES: [(Permission, &str, &str, &str); 10] = [
    (Permission::Read, "allow", "r", "Read"),
    (Permission::Write, "allow", "rw", "Read and write"),
    (Permission::Lock, "allow", "rwk", "Read, write and lock"),
    (
        Permission::Map,
        "allow",
        "rm",
        "Read and map executable code",
    ),
    (Permission::Run, "allow", "ix", "Run under this profile"),
    (
        Permission::MapRun,
        "allow",
        "mix",
        "Map and run under this profile",
    ),
    (
        Permission::WriteRun,
        "allow",
        "rwixk",
        "Read, write, lock and run under this profile",
    ),
    (Permission::DenyRead, "deny", "r", "Block reading"),
    (Permission::DenyWrite, "deny", "w", "Block writing"),
    (
        Permission::DenyBoth,
        "deny",
        "rw",
        "Block reading and writing",
    ),
];

impl Permission {
    pub fn choices() -> Vec<Choice> {
        CHOICES
            .iter()
            .map(|&(access, _, _, title)| Choice { access, title })
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathChange {
    pub index: usize,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub access: Option<Permission>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityChange {
    pub index: usize,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub access: Option<Access>,
}

/// Access edits for existing non-capability statements use a separate indexed list.
pub type StatementChange = CapabilityChange;

fn capability(code: &str) -> Option<Capability> {
    use serde::de::value::{Error, StrDeserializer};

    let (access, code) = code
        .strip_prefix("audit deny ")
        .map_or((Access::Allow, code), |body| (Access::Block, body));
    let name = code.strip_prefix("capability ")?.strip_suffix(',')?;
    let name = Deserialize::deserialize(StrDeserializer::<Error>::new(name.trim_ascii())).ok()?;
    Some(Capability { name, access })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PathEntry {
    pub path: String,
    pub owner: bool,
    pub access: Permission,
}

static PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^(?:(allow|deny)[ \t]+)?((?:owner[ \t]+)?(?:"(/[^"\\]+)"|(/[a-zA-Z0-9_./+*-]+))[ \t]+)([rwmixk]+),$"#).unwrap()
});

impl PathEntry {
    fn parse(code: &str) -> Option<Self> {
        let parts = PATH.captures(code)?;
        let path = parts.get(3).or_else(|| parts.get(4))?.as_str();
        let stem = path
            .strip_suffix("/**")
            .or_else(|| path.strip_suffix("/*"))
            .or_else(|| path.strip_suffix('/'))
            .or_else(|| path.strip_suffix('*'))
            .unwrap_or(path);
        check_path(stem).ok()?;
        let kind = parts.get(1).map_or("allow", |p| p.as_str());
        let &(access, _, _, _) = CHOICES
            .iter()
            .find(|(_, k, bits, _)| *k == kind && *bits == &parts[5])?;
        Some(Self {
            path: path.to_owned(),
            owner: parts[2].starts_with("owner"),
            access,
        })
    }

    fn replace(&self, code: &str) -> String {
        let parts = PATH.captures(code).expect("a parsed path slot");
        let &(_, kind, bits, _) = CHOICES
            .iter()
            .find(|(access, ..)| *access == self.access)
            .expect("known permission");
        let space = parts.get(1).map_or(" ", |prefix| {
            &code[prefix.end()..parts.get(2).unwrap().start()]
        });
        format!("{kind}{space}{}{bits},", &parts[2])
    }

    pub fn requires_confirmation(&self, next: Option<Permission>) -> bool {
        use crate::fragment::Permission::{DenyBoth, DenyRead, DenyWrite};
        match next {
            Some(DenyBoth) => false,
            Some(DenyRead) => matches!(self.access, DenyBoth | DenyWrite),
            Some(DenyWrite) => matches!(self.access, DenyBoth | DenyRead),
            None => matches!(self.access, DenyBoth | DenyRead | DenyWrite),
            Some(_) => true,
        }
    }
}

fn literal(code: &str) -> Option<Rule> {
    if let Some(network) = network(code) {
        return Some(network);
    }
    match code {
        "userns," | "userns create," => {
            return Some(Rule::Userns(Userns {
                access: Access::Allow,
            }));
        }
        "audit deny userns create," | "deny userns create," => {
            return Some(Rule::Userns(Userns {
                access: Access::Block,
            }));
        }
        _ => {}
    }
    if code.starts_with("allow") || code.starts_with("deny") {
        return None;
    }
    let entry = PathEntry::parse(code)?;
    let access = match entry.access {
        Permission::Read => PathAccess::Read,
        Permission::Lock => PathAccess::Write,
        _ => return None,
    };
    let path = entry.path.strip_suffix('/').unwrap_or(&entry.path);
    check_path(path).ok()?;
    let rule = PathRule {
        path: path.to_owned(),
        access,
        owner: entry.owner,
        protect_location: false,
    };
    Some(if entry.path.ends_with('/') {
        Rule::Directory(rule)
    } else {
        Rule::File(rule)
    })
}

fn network(code: &str) -> Option<Rule> {
    let code = code.strip_suffix(',')?;
    let (access, code) = code
        .strip_prefix("audit deny ")
        .map_or((Access::Allow, code), |body| (Access::Block, body));
    let mut parts = code.strip_prefix("network ")?.split_ascii_whitespace();
    let family = match parts.next()? {
        "inet" => Family::Ipv4,
        "inet6" => Family::Ipv6,
        _ => return None,
    };
    let transport = match parts.next() {
        Some("stream") => Some(Transport::Stream),
        Some("dgram") => Some(Transport::Datagram),
        Some("raw") => Some(Transport::Raw),
        None => None,
        _ => return None,
    };
    parts.next().is_none().then_some(Rule::Network(Network {
        access,
        family: Some(family),
        transport,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Policy, declared_labels};

    const PREAMBLE: &str = "# vim:syntax=apparmor\n#include <tunables/global>\n\n";
    const CLAUDE: &str = "/usr/bin/claude-desktop {
    #include <abstractions/cursor>
}

/usr/lib/claude-desktop/claude-desktop {
    #include <abstractions/cursor>
}

/home/example/.local/bin/claude {
    #include <abstractions/cursor>
}

profile claude-versions /home/example/.local/share/claude/versions/* {
    #include <abstractions/cursor>
}";

    #[test]
    fn each_declaration_has_its_own_persistent_include_and_isolated_reload() {
        let mut bytes = format!("{PREAMBLE}{CLAUDE}").into_bytes();
        let labels = declared_labels(&bytes);
        assert_eq!(labels.len(), 4);
        let mut names = BTreeSet::new();
        for (label, original) in labels.iter().zip(CLAUDE.split("\n\n")) {
            let scoped = Scoped::parse("claude", &bytes, label).unwrap();
            assert!(!scoped.installed);
            assert!(names.insert(scoped.local.clone()));
            assert_eq!(declared_labels(&scoped.updated), labels);
            assert_eq!(
                declared_labels(&scoped.source.text),
                std::slice::from_ref(label)
            );
            assert!(scoped.source.text.starts_with(PREAMBLE.as_bytes()));
            assert_eq!(
                scoped.original.trim_ascii_end(),
                format!("{PREAMBLE}{original}").as_bytes()
            );
            let include = format!("    #include if exists <local/{}>\n", scoped.local);
            assert_eq!(
                String::from_utf8_lossy(&scoped.updated)
                    .replace(&include, "")
                    .as_bytes(),
                bytes
            );
            let reopened = Scoped::parse("claude", &scoped.updated, label).unwrap();
            assert!(reopened.installed);
            assert_eq!(reopened.updated, scoped.updated);
            assert_eq!(reopened.original, scoped.source.text);
            let policy = Policy::parse(reopened.source, None).unwrap();
            let preview = policy.preview(Some(b"/tmp/per-profile r,"));
            assert_eq!(declared_labels(&preview), std::slice::from_ref(label));
            assert!(String::from_utf8_lossy(&preview).contains("/tmp/per-profile r,"));
            bytes = scoped.updated;
        }
    }

    #[test]
    fn scoped_edits_decline_ambiguous_shapes_and_unrelated_includes() {
        for text in [
            "/bin/a {\n}\n/bin/a {\n}\n",
            "/bin/a flags=(complain) {\n}\n",
            "/bin/a {\n  profile child {\n  }\n}\n",
            "/bin/a {\n  if $foo {\n  }\n}\n",
            "/bin/a {\n  #include <local/foo>\n}\n",
            "/bin/a {\n}\n#include <other>\n",
            "/bin/a {\n}\nprofile other flags=(kill) {\n}\n",
            "/bin/b {\n}\n",
        ] {
            assert!(
                Scoped::parse("sample", text.as_bytes(), "/bin/a").is_err(),
                "{text}"
            );
        }
        let text = b"/bin/a {\n /tmp/example r,\n}\n";
        let first = Scoped::parse("sample", text, "/bin/a").unwrap();
        let other = Scoped::parse("other", text, "/bin/a").unwrap();
        assert_ne!(first.local, other.local);
        let edited = String::from_utf8(first.updated)
            .unwrap()
            .replace("\n}", "\n /tmp/extra r,\n}");
        assert!(Scoped::parse("sample", edited.as_bytes(), "/bin/a").is_err());
    }

    #[test]
    fn handwritten_edits_preserve_unrelated_bytes_and_comments() {
        let text = b"#include <abstractions/base>\n  /tmp/a r,  # first\n  owner \"/tmp/space here/\" rwk,\ncapability chown,\nnetwork inet6 stream, # net\nnetwork,\n";
        let original = Shared::parse(text).unwrap();
        assert_eq!(original.updated(&original.rules, &[], &[]).unwrap(), text);
        let [
            Rule::File(_),
            Rule::Directory(directory),
            Rule::Network(net),
        ] = original.rules.as_slice()
        else {
            panic!()
        };
        assert!(directory.owner);
        assert_eq!(original.capabilities.len(), 1);
        assert_eq!(net.family, Some(Family::Ipv6));
        let mut changed = original.rules.clone();
        let Rule::File(file) = &mut changed[0] else {
            panic!()
        };
        file.access = PathAccess::Write;
        let updated = original.updated(&changed, &[], &[]).unwrap();
        assert_eq!(
            updated,
            String::from_utf8_lossy(text)
                .replace("/tmp/a r,", "\"/tmp/a\" rwk,")
                .as_bytes()
        );
        assert_eq!(Shared::parse(&updated).unwrap().rules, changed);
        let removed = original.updated(&changed[1..], &[], &[]).unwrap();
        assert_eq!(
            removed,
            String::from_utf8_lossy(text)
                .replace("/tmp/a r,", "")
                .as_bytes()
        );
    }

    #[test]
    fn multiline_replacement_keeps_other_rules_and_preserves_order() {
        let text = b"/tmp/a r, # before\n# note\nnetwork inet,\n/tmp/b r,";
        let source = Shared::parse(text).unwrap();
        let mut rules = source.rules.clone();
        let Rule::File(file) = &mut rules[0] else {
            panic!()
        };
        file.access = PathAccess::Readonly;
        let edited = source.updated(&rules, &[], &[]).unwrap();
        assert!(edited.ends_with(b" # before\n# note\nnetwork inet,\n/tmp/b r,"));
        let reopened = Shared::parse(&edited).unwrap();
        assert_eq!(reopened.rules, rules);
        assert_eq!(
            reopened.updated(&rules[1..], &[], &[]).unwrap(),
            b" # before\n# note\nnetwork inet,\n/tmp/b r,"
        );
    }

    #[test]
    fn paths_with_different_scope_require_an_explicit_removal() {
        let text = b"# keep\n/usr/share/example/** r,\nowner /tmp/b/* rw, # keep this\n/tmp/a rw,\n/tmp/c* rw,\n";
        let original = Shared::parse(text).unwrap();
        assert!(original.rules.is_empty());
        assert_eq!(original.paths.len(), 4);
        let remove = |index| PathChange {
            index,
            access: None,
        };
        assert!(original.updated(&[], &[remove(4)], &[]).is_err());
        assert!(original.updated(&[], &[remove(0), remove(0)], &[]).is_err());
        assert_eq!(original.updated(&[], &[], &[]).unwrap(), text);
        assert_eq!(
            original.updated(&[], &[remove(1), remove(0)], &[]).unwrap(),
            b"# keep\n # keep this\n/tmp/a rw,\n/tmp/c* rw,\n"
        );
    }

    #[test]
    fn long_shared_policy_keeps_wildcards_qualifiers_and_unknown_rules() {
        let mut text = String::from(
            "  abi <abi/3.0>,\n  include if exists <abstractions/base>\n  deny /home/example/private/** rw, # keep\n  allow  owner \"/tmp/My files/*\"  rwixk,\n",
        );
        for i in 0..143 {
            text.push_str(&format!("  allow /opt/tool{i}* ix,\n"));
        }
        text.push_str("  ptrace (trace) peer=@{profile_name},\n  network,\n");
        let shared = Shared::parse(text.as_bytes()).unwrap();
        assert_eq!(shared.paths.len(), 145);
        assert!(shared.paths[0].requires_confirmation(None));
        assert_eq!(shared.updated(&[], &[], &[]).unwrap(), text.as_bytes());
        for choice in Permission::choices() {
            let changes = [PathChange {
                index: 1,
                access: Some(choice.access),
            }];
            let updated = shared.updated(&[], &changes, &[]).unwrap();
            let parsed = Shared::parse(&updated).unwrap();
            assert_eq!(parsed.paths[1].access, choice.access);
            assert!(parsed.paths[1].owner);
            assert_eq!(
                parsed
                    .updated(
                        &[],
                        &[PathChange {
                            index: 1,
                            access: Some(Permission::WriteRun)
                        }],
                        &[],
                    )
                    .unwrap(),
                text.as_bytes()
            );
        }
        let changed = shared
            .updated(
                &[],
                &[
                    PathChange {
                        index: 0,
                        access: None,
                    },
                    PathChange {
                        index: 144,
                        access: Some(Permission::Read),
                    },
                ],
                &[],
            )
            .unwrap();
        assert_eq!(
            changed,
            text.replace("deny /home/example/private/** rw,", "")
                .replace("tool142* ix,", "tool142* r,")
                .as_bytes()
        );
    }

    #[test]
    fn scoped_body_capabilities_ignore_other_rule_limits_and_preserve_sibling_profiles() {
        let repeated = "  /tmp/read r,\n".repeat(66);
        let text = format!(
            "# leading comment\n/usr/bin/selected {{\n{repeated}  capability chown, # kept\n}}\n\n/usr/bin/sibling {{\n  capability chown,\n}}\n"
        );
        let scoped = Scoped::parse("profiles", text.as_bytes(), "/usr/bin/selected").unwrap();
        let body = Shared::parse_profile_body(&text.as_bytes()[scoped.body.clone()]).unwrap();
        assert_eq!(body.capabilities.len(), 1);
        assert!(body.rules.is_empty());
        assert_eq!(body.paths.len(), 66);
        let next = body
            .updated(
                &[],
                &[],
                &[CapabilityChange {
                    index: 0,
                    access: Some(Access::Block),
                }],
            )
            .unwrap();
        let original = text.as_bytes();
        let changed = [
            &original[..scoped.body.start],
            &next,
            &original[scoped.body.end..],
        ]
        .concat();
        assert_eq!(
            changed,
            text.replace(
                "capability chown, # kept",
                "audit deny capability chown, # kept"
            )
            .into_bytes()
        );
    }

    #[test]
    fn indexed_statement_removal_requires_explicit_null() {
        let missing = r#"{"index":0}"#;
        let removal = r#"{"index":0,"access":null}"#;
        assert!(serde_json::from_str::<CapabilityChange>(missing).is_err());
        assert!(serde_json::from_str::<PathChange>(missing).is_err());
        assert!(
            serde_json::from_str::<CapabilityChange>(removal)
                .unwrap()
                .access
                .is_none()
        );
        assert!(
            serde_json::from_str::<PathChange>(removal)
                .unwrap()
                .access
                .is_none()
        );
    }

    #[test]
    fn handwritten_statement_edits_preserve_operands_and_other_source() {
        let saved = "# rules\n  network, # all sockets\n  network inet,\n  signal send set=(cont) peer=\"worker\",\n  audit deny ptrace read peer=\"worker\", # note\n  mount fstype=tmpfs \"none\" -> \"/srv/test/\",\n  umount \"/srv/test/\",\n  pivot_root, # root filesystem\n  pivot_root oldroot=/srv/old/ /srv/new/,\n";
        let shared = Shared::parse(saved.as_bytes()).unwrap();
        assert_eq!(shared.statements.len(), 6);
        assert_eq!(
            shared.statements[0].verification(Access::Block),
            StatementVerification::AllSockets
        );
        assert_eq!(
            shared.statements[5].verification(Access::Block),
            StatementVerification::PivotRoot
        );
        assert_eq!(shared.sources().statements[0], "  network, # all sockets\n");
        assert!(matches!(shared.rules.as_slice(), [Rule::Network(_)]));
        let body = Shared::parse_profile_body(saved.as_bytes()).unwrap();
        assert_eq!(body.statements, shared.statements);
        assert!(body.rules.is_empty());
        let edits = [
            StatementChange {
                index: 0,
                access: Some(Access::Block),
            },
            StatementChange {
                index: 2,
                access: None,
            },
            StatementChange {
                index: 3,
                access: Some(Access::Block),
            },
            StatementChange {
                index: 5,
                access: Some(Access::Block),
            },
        ];
        let expected = saved
            .replace("  network,", "  audit deny network,")
            .replace("audit deny ptrace read peer=\"worker\",", "")
            .replace("  mount fstype=", "  audit deny mount fstype=")
            .replace("  pivot_root,", "  audit deny pivot_root,");
        for policy in [&shared, &body] {
            assert_eq!(
                policy
                    .updated_with_statements(&policy.rules, &[], &[], &edits)
                    .unwrap(),
                expected.as_bytes()
            );
            assert!(
                policy
                    .updated_with_statements(
                        &policy.rules,
                        &[],
                        &[],
                        &[edits[0].clone(), edits[0].clone()]
                    )
                    .is_err()
            );
        }
    }

    #[test]
    fn pivot_root_changes_preserve_the_rest_of_each_scope() {
        let saved = b"# prior\r\n\taudit deny pivot_root, # reason\r\n  pivot_root oldroot=/old/ /new/,\r\n";
        for policy in [
            Shared::parse(saved).unwrap(),
            Shared::parse_profile_body(saved).unwrap(),
        ] {
            assert_eq!(policy.statements.len(), 1);
            for (access, expected) in [
                (
                    Some(Access::Allow),
                    &b"# prior\r\n\tpivot_root, # reason\r\n  pivot_root oldroot=/old/ /new/,\r\n"
                        [..],
                ),
                (
                    None,
                    &b"# prior\r\n\t # reason\r\n  pivot_root oldroot=/old/ /new/,\r\n"[..],
                ),
            ] {
                let edit = StatementChange { index: 0, access };
                assert_eq!(
                    policy
                        .updated_with_statements(&[], &[], &[], &[edit])
                        .unwrap(),
                    expected,
                );
            }
        }
    }

    #[test]
    fn handwritten_signal_labels_use_the_linux_signal_name() {
        let saved = b"signal send set=(stp) peer=\"worker\",\n";
        let shared = Shared::parse(saved).unwrap();
        assert_eq!(shared.statements[0].title, "Send SIGTSTP to worker");
        assert_eq!(shared.sources().statements[0].as_bytes(), saved);
    }

    #[test]
    fn source_appends_editable_path_rules_with_other_changes() {
        let saved = b"# Keep this comment\r\n    allow /srv/config r,\r\n";
        let draft = "# Keep this comment\r\n    allow /srv/config rw,\r\n    deny owner /srv/private/** r,\r\n";
        for shared in [
            Shared::parse(saved).unwrap(),
            Shared::parse_profile_body(saved).unwrap(),
        ] {
            let changes = shared.source_changes(draft).unwrap();
            assert_eq!(changes.paths.len(), 1);
            assert_eq!(
                changes.appended_rules,
                "    deny owner /srv/private/** r,\r\n"
            );
            assert_eq!(
                shared
                    .appended_rule_verification(&changes.appended_rules)
                    .unwrap()
                    .source,
                "deny owner /srv/private/** r,\n"
            );
            let updated = shared
                .updated_source(&[], &changes.paths, &[], &[], &changes.appended_rules)
                .unwrap();
            assert_eq!(updated, draft.as_bytes());
            let parsed = Shared::parse_statements(&updated, shared.profile_body).unwrap();
            assert_eq!(parsed.paths[1].path, "/srv/private/**");
            assert!(parsed.paths[1].owner);
        }
    }

    #[test]
    fn source_appends_named_capabilities_alongside_paths() {
        let saved = b"    capability chown, # preserve\r\n";
        let appended =
            "    audit deny capability net_raw,\r\n    allow /srv/app r,\r\n    capability mknod,";
        let draft = format!("{}{appended}", std::str::from_utf8(saved).unwrap());
        for shared in [
            Shared::parse(saved).unwrap(),
            Shared::parse_profile_body(saved).unwrap(),
        ] {
            let changes = shared.source_changes(&draft).unwrap();
            assert_eq!(changes.appended_rules, appended);
            let verification = shared.appended_rule_verification(appended).unwrap();
            assert_eq!(
                verification.source,
                "audit deny capability net_raw,\nallow /srv/app r,\ncapability mknod,\n",
            );
            assert_eq!(
                verification.typed_rules,
                ["audit deny capability net_raw,", "capability mknod,"]
                    .map(|line| Rule::Capability(capability(line).unwrap())),
            );
            let updated = shared.updated_source(&[], &[], &[], &[], appended).unwrap();
            assert_eq!(updated, draft.as_bytes());
            let parsed = Shared::parse_statements(&updated, shared.profile_body).unwrap();
            assert_eq!(parsed.capabilities.len(), 3);
            assert_eq!(parsed.capabilities[1].access, Access::Block);
            assert_eq!(parsed.capabilities[2].access, Access::Allow);
        }
    }

    #[test]
    fn source_appends_supported_statements_and_verifies_their_features() {
        let saved = b"    network, # preserve\n";
        let appended = concat!(
            "    audit deny network,\n",
            "    audit deny signal send set=(cont) peer=\"worker\",\n",
            "    audit deny pivot_root,",
        );
        let draft = format!("{}{appended}", std::str::from_utf8(saved).unwrap());
        for shared in [
            Shared::parse(saved).unwrap(),
            Shared::parse_profile_body(saved).unwrap(),
        ] {
            let changes = shared.source_changes(&draft).unwrap();
            assert_eq!(changes.appended_rules, appended);
            let verification = shared.appended_rule_verification(appended).unwrap();
            assert!(verification.pivot_root);
            assert!(
                matches!(verification.typed_rules.as_slice(), [Rule::Signal(rule)] if rule.access == Access::Block)
            );
            assert!(verification.source.starts_with("audit deny network,\n"));
            let updated = shared.updated_source(&[], &[], &[], &[], appended).unwrap();
            assert_eq!(updated, draft.as_bytes());
            let parsed = Shared::parse_statements(&updated, shared.profile_body).unwrap();
            assert_eq!(parsed.statements.len(), 4);
            assert!(
                parsed.statements[1..]
                    .iter()
                    .all(|rule| rule.access == Access::Block)
            );
        }
    }

    #[test]
    fn source_appends_only_supported_rules_in_a_known_statement_context() {
        let source = "# local rules";
        let shared = Shared::parse(source.as_bytes()).unwrap();
        assert!(
            shared
                .source_changes("# local rules\nallow /srv/app r,")
                .is_ok()
        );
        for addition in [
            " allow /srv/app r,",
            "\n#include <abstractions/base>",
            "\naudit deny capability,",
            "\ncapability sys_admin net_raw,",
            "\ncapability sys_admin, # extra",
            "\nnetwork inet stream,",
            "\nallow /srv/app r,\n}\n",
            "\nallow /srv/app r, # comment containing \\",
            "\nallow /srv/app r,\rallow /srv/other r,",
        ] {
            assert!(
                shared
                    .source_changes(&format!("{source}{addition}"))
                    .is_err(),
                "{addition:?}"
            );
        }
        let ambiguous = "if ${foo} {\n    allow /srv/app r,\n}\n";
        let shared = Shared::parse(ambiguous.as_bytes()).unwrap();
        assert!(!shared.can_append_rules);
        let draft = format!("{ambiguous}deny /srv/private r,\n");
        assert!(shared.source_changes(&draft).is_err());
        assert!(
            shared
                .updated_source(&[], &[], &[], &[], "deny /srv/private r,\n")
                .is_err()
        );
    }

    #[test]
    fn source_yields_only_exact_typed_statement_edits() {
        let saved = "# leave this\n  capability   chown, # keep this\naudit deny capability fowner,\n  /etc/** r,\n";
        let changed = "# leave this\n  audit deny capability   chown, # keep this\n  /etc/** r,\n";
        let shared = Shared::parse(saved.as_bytes()).unwrap();
        let edits = shared.source_changes(changed).unwrap().capabilities;
        assert_eq!(edits.len(), 2);
        assert_eq!(edits[0].index, 0);
        assert_eq!(edits[0].access, Some(Access::Block));
        assert_eq!(edits[1].index, 1);
        assert_eq!(edits[1].access, None);
        for unexpected in [
            changed.replace("keep this", "changed"),
            changed.replace("/etc/**", "/home/**"),
            changed.replace("capability   chown", "capability   sys_admin"),
            changed.replace("capability   chown", "capability   chown fowner"),
            changed.replace("# leave this", "#include <abstractions/app>"),
            changed.replace("  audit", "   audit"),
            saved.to_owned(),
        ] {
            assert!(shared.source_changes(&unexpected).is_err());
        }
    }

    #[test]
    fn source_typed_statements_keep_the_exact_operands_and_scope() {
        let original = "# unchanged\r\n  signal send set=(cont) peer=\"worker\", # note\r\n  audit deny pivot_root,\r\n";
        let draft =
            "# unchanged\r\n  audit deny signal send set=(cont) peer=\"worker\", # note\r\n";
        for source in [
            Shared::parse(original.as_bytes()).unwrap(),
            Shared::parse_profile_body(original.as_bytes()).unwrap(),
        ] {
            let edits = source.source_changes(draft).unwrap();
            assert_eq!(
                edits
                    .statements
                    .iter()
                    .map(|edit| (edit.index, edit.access))
                    .collect::<Vec<_>>(),
                [(0, Some(Access::Block)), (1, None)]
            );
            assert!(edits.capabilities.is_empty() && edits.paths.is_empty());
            assert!(
                source
                    .source_changes(&draft.replace("worker", "other"))
                    .is_err()
            );
        }
    }

    #[test]
    fn source_removal_preserves_an_adjacent_opposite_statement() {
        let allow = "  pivot_root,\n";
        let block = "  audit deny pivot_root,\n";
        let source = Shared::parse(format!("{allow}{block}").as_bytes()).unwrap();
        let removed = source.source_changes(block).unwrap();
        assert_eq!(
            removed
                .statements
                .iter()
                .map(|edit| (edit.index, edit.access))
                .collect::<Vec<_>>(),
            [(0, None)]
        );
        let flipped = source.source_changes(&format!("{block}{block}")).unwrap();
        assert_eq!(
            flipped
                .statements
                .iter()
                .map(|edit| (edit.index, edit.access))
                .collect::<Vec<_>>(),
            [(0, Some(Access::Block))]
        );
        let flipped_both = source.source_changes(&format!("{block}{allow}")).unwrap();
        assert_eq!(
            flipped_both
                .statements
                .iter()
                .map(|edit| (edit.index, edit.access))
                .collect::<Vec<_>>(),
            [(0, Some(Access::Block)), (1, Some(Access::Allow))]
        );

        let additions =
            "  allow /srv/shared r,\n  audit deny capability chown,\n  audit deny network,\n";
        let mixed = source
            .source_changes(&format!("{block}{allow}{additions}"))
            .unwrap();
        assert_eq!(mixed.appended_rules, additions);
        assert_eq!(
            mixed
                .statements
                .iter()
                .map(|edit| (edit.index, edit.access))
                .collect::<Vec<_>>(),
            [(0, Some(Access::Block)), (1, Some(Access::Allow))]
        );
    }

    #[test]
    fn source_edit_at_end_of_many_distinct_statements_stays_within_the_budget() {
        use std::fmt::Write as _;

        let mut original = String::new();
        for index in 0..2000 {
            writeln!(
                original,
                "  signal send set=(cont) peer=\"worker-{index}\","
            )
            .unwrap();
        }
        let draft = original.replace(
            "  signal send set=(cont) peer=\"worker-1999\",",
            "  audit deny signal send set=(cont) peer=\"worker-1999\",",
        );
        let source = Shared::parse_profile_body(original.as_bytes()).unwrap();
        let changes = source.source_changes(&draft).unwrap();
        let [statement] = changes.statements.as_slice() else {
            panic!("expected one statement change");
        };
        assert_eq!(
            (statement.index, statement.access),
            (1999, Some(Access::Block))
        );
    }

    #[test]
    fn source_paths_preserve_the_operands_and_can_change_with_capabilities() {
        let text = "# keep\n  owner /srv/example/** r, # hers\n  deny /srv/other/** rw, # keep this too\n  capability chown,\n";
        let changed = "# keep\n  deny owner /srv/example/** w, # hers\n   # keep this too\n  audit deny capability chown,\n";
        let shared = Shared::parse(text.as_bytes()).unwrap();
        let edits = shared.source_changes(changed).unwrap();
        assert_eq!(edits.paths.len(), 2);
        assert_eq!(edits.paths[0].access, Some(Permission::DenyWrite));
        assert_eq!(edits.paths[1].access, None);
        assert_eq!(edits.capabilities[0].access, Some(Access::Block));
        for rejected in [
            changed.replace("/srv/example/**", "/srv/something-else/**"),
            changed.replace("deny owner", "deny"),
            changed.replace("w, # hers", "mix, # hers"),
            text.replace("  owner", "  allow owner"),
        ] {
            assert!(shared.source_changes(&rejected).is_err());
        }
        let profile = Shared::parse_profile_body(text.as_bytes()).unwrap();
        let profile_edits = profile.source_changes(changed).unwrap();
        assert_eq!(profile_edits.paths.len(), 2);
        assert_eq!(profile_edits.paths[0].access, Some(Permission::DenyWrite));
        assert_eq!(profile_edits.paths[1].access, None);
        assert_eq!(profile_edits.capabilities[0].access, Some(Access::Block));
    }

    #[test]
    fn profile_body_path_draft_preserves_operands_and_comments() {
        let saved =
            "  owner \"/home/alice/Some Folder/**\" rw, # personal files\n  capability net_raw,\n";
        let draft = saved.replace("owner", "allow owner").replace(" rw,", " r,");
        let body = Shared::parse_profile_body(saved.as_bytes()).unwrap();
        assert_eq!(body.paths.len(), 1);
        assert!(body.rules.is_empty());
        let edits = body.source_changes(&draft).unwrap();
        assert_eq!(edits.paths.len(), 1);
        assert_eq!(
            body.updated_with_statements(&[], &edits.paths, &edits.capabilities, &edits.statements)
                .unwrap(),
            draft.as_bytes()
        );
        assert!(
            body.source_changes(&draft.replace("Some Folder", "Another Folder"))
                .is_err()
        );
        assert!(
            body.source_changes(&format!("{draft}  /extra/** r,\n"))
                .is_err()
        );
    }

    #[test]
    fn source_changes_preserve_crlf_and_untouched_lines() {
        let saved = "# leave this\r\n  capability chown, # keep this\r\n";
        let changed = saved.replace("capability chown", "audit deny capability chown");
        let shared = Shared::parse(saved.as_bytes()).unwrap();
        let edits = shared.source_changes(&changed).unwrap().capabilities;
        assert_eq!(edits.len(), 1);
        assert_eq!(
            shared.updated(&[], &[], &edits).unwrap(),
            changed.as_bytes()
        );
        assert!(
            shared
                .source_changes(&changed.replace("\r\n", "\n"))
                .is_err()
        );
    }

    #[test]
    fn handwritten_capabilities_keep_statement_indices_and_spelling() {
        let text = b"  capability  chown, # first\r\n  capability,\r\n  capability chown sys_admin,\r\n\taudit deny capability chown, # second\r\n  capability unknown_value,";
        let shared = Shared::parse(text).unwrap();
        assert_eq!(shared.capabilities.len(), 2);
        assert!(shared.rules.is_empty());
        assert_eq!(shared.updated(&[], &[], &[]).unwrap(), text);
        assert_eq!(
            shared.sources().capabilities,
            [
                "  capability  chown, # first\r\n",
                "\taudit deny capability chown, # second\r\n",
            ]
        );
        let edit = CapabilityChange {
            index: 1,
            access: Some(Access::Allow),
        };
        let updated = shared
            .updated(&[], &[], std::slice::from_ref(&edit))
            .unwrap();
        assert_eq!(
            updated,
            String::from_utf8_lossy(text)
                .replace("\taudit deny capability chown,", "\tcapability chown,")
                .as_bytes()
        );
        assert!(shared.updated(&[], &[], &[edit.clone(), edit]).is_err());
        let remove = CapabilityChange {
            index: 1,
            access: None,
        };
        assert_eq!(
            shared.updated(&[], &[], &[remove]).unwrap(),
            String::from_utf8_lossy(text)
                .replace("audit deny capability chown,", "")
                .as_bytes()
        );
        assert!(
            shared
                .updated(
                    &[],
                    &[],
                    &[CapabilityChange {
                        index: 2,
                        access: None
                    }]
                )
                .is_err()
        );
    }

    #[test]
    fn handwritten_user_namespace_rule_can_be_changed_in_place() {
        let text =
            b"  ptrace (trace) peer=@{profile_name},\n  userns, # Sandbox startup\n  network,\n  capability,\n";
        let shared = Shared::parse(text).unwrap();
        assert_eq!(
            shared.rules,
            vec![Rule::Userns(Userns {
                access: Access::Allow
            })]
        );
        assert_eq!(shared.updated(&shared.rules, &[], &[]).unwrap(), text);
        let block = Rule::Userns(Userns {
            access: Access::Block,
        });
        assert_eq!(
            shared.updated(&[block], &[], &[]).unwrap(),
            b"  ptrace (trace) peer=@{profile_name},\n  audit deny userns create, # Sandbox startup\n  network,\n  capability,\n"
        );
    }

    #[test]
    fn standalone_only_and_integrity_checked_managed_rules() {
        let text = b"/tmp/b r, #include <abstractions/stray>\naudit deny\n/tmp/a r,\nif $flag {\n /tmp/c/** rw,\n}";
        let original = Shared::parse(text).unwrap();
        assert!(original.rules.is_empty() && original.paths.is_empty());
        let rules = [Rule::Folder(PathRule {
            path: "/tmp/example".into(),
            access: PathAccess::Readonly,
            owner: false,
            protect_location: false,
        })];
        let updated = original.updated(&rules, &[], &[]).unwrap();
        assert!(updated.starts_with(text));
        let parsed = Shared::parse(&updated).unwrap();
        assert_eq!(parsed.rules, rules);
        assert_eq!(parsed.updated(&rules, &[], &[]).unwrap(), updated);
        let edited = String::from_utf8(updated).unwrap().replace(" r,", " rwk,");
        assert!(Shared::parse(edited.as_bytes()).is_err());
    }
}
