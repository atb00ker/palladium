//! Which programs a profile file is for.

use std::sync::LazyLock;

use regex::Regex;

/// More alternatives than any distribution profile spells out.
const EXPANSION_LIMIT: usize = 256;

static HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^(?:profile\s+)?("[^"]+"|\S+)(?:\s+("[^"]+"|[/@]\S*))?(?:\s+(?:flags=|xattrs=)?\(([^)]*)\))*\s*\{\s*(?:#.*)?$"#,
    )
    .expect("the pattern is a valid constant")
});

/// The programs of one profile.
#[derive(Debug, Clone)]
pub struct Attachment {
    /// The name the kernel lists the profile under.
    pub name: String,
    /// Each path it names. Wildcards and variables stay in them.
    pub paths: Vec<String>,
    /// Whether the profile only labels the program and limits nothing.
    pub is_unconfined: bool,
}

impl Attachment {
    /// The top-level profiles in `text` that start with a program.
    pub fn read(text: &str) -> Vec<Self> {
        text.lines()
            .filter(|line| !line.starts_with([' ', '\t', '#']))
            .filter_map(|line| {
                let header = HEADER.captures(line)?;
                let pattern = header.get(2).or_else(|| header.get(1))?.as_str();
                let pattern = pattern.trim_matches('"');
                pattern.starts_with(['/', '@', '{']).then(|| Self {
                    name: header[1].trim_matches('"').to_owned(),
                    paths: expand(pattern),
                    is_unconfined: header
                        .get(3)
                        .is_some_and(|flags| flags.as_str().contains("unconfined")),
                })
            })
            .collect()
    }

    /// The paths without wildcards or variables.
    pub fn programs(&self) -> impl Iterator<Item = &str> {
        self.paths
            .iter()
            .map(String::as_str)
            .filter(|path| !path.contains(['*', '?', '[', '@']))
    }

    /// Whether the profile starts with `program`. An unknown variable may stand for anything.
    pub fn covers(&self, program: &str) -> bool {
        self.paths.iter().any(|path| {
            path == program || glob(path).is_some_and(|pattern| pattern.is_match(program))
        })
    }
}

/// Spells out `{a,b}`. An empty choice, as in `/{,usr/}bin`, is one too.
fn expand(pattern: &str) -> Vec<String> {
    let mut done = Vec::new();
    let mut pending = vec![pattern.to_owned()];
    while let Some(text) = pending.pop() {
        if done.len() + pending.len() > EXPANSION_LIMIT {
            return Vec::new();
        }
        // The innermost group: the first closing brace and the last opening one before it.
        let group = text.match_indices('}').find_map(|(end, _)| {
            let start = text[..end].rfind('{')?;
            (!text[..start].ends_with('@')).then_some((start, end))
        });
        match group {
            Some((start, end)) => pending.extend(
                text[start + 1..end]
                    .split(',')
                    .map(|choice| format!("{}{choice}{}", &text[..start], &text[end + 1..])),
            ),
            None => done.push(text),
        }
    }
    done.sort();
    done.dedup();
    done
}

fn glob(pattern: &str) -> Option<Regex> {
    static WILDCARD: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"@\{\w+\}|\*\*|\*|\?|\[[^\]]+\]").expect("the pattern is a valid constant")
    });
    if !WILDCARD.is_match(pattern) {
        return None;
    }
    let mut expression = "^".to_owned();
    let mut rest = 0;
    for wildcard in WILDCARD.find_iter(pattern) {
        expression.push_str(&regex::escape(&pattern[rest..wildcard.start()]));
        expression.push_str(match wildcard.as_str() {
            "*" => "[^/]*",
            "?" => "[^/]",
            class if class.starts_with('[') => class,
            _ => ".*",
        });
        rest = wildcard.end();
    }
    expression.push_str(&regex::escape(&pattern[rest..]));
    expression.push('$');
    Regex::new(&expression).ok()
}
