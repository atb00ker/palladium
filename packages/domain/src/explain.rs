//! Read-only explanations of common on-disk declarations. Never used to apply policy.

use std::sync::LazyLock;

use regex::Regex;

use crate::policy::Policy;

const DECLARATION_LIMIT: usize = 100;

static INCLUDE: LazyLock<Regex> =
    LazyLock::new(|| compile(r#"^#?include( if exists)?\s+[<"]([^>"]+)[>"]$"#));
static RULE: LazyLock<Regex> =
    LazyLock::new(|| compile(r"^(?:(audit)\s+)?(?:(allow|deny)\s+)?(?:(owner)\s+)?(.+),$"));
static FILE: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        r#"^(?:file\s+)?(?:"((?:/|@\{\w+\})[^"]*)"|((?:/|@\{\w+\})\S*))\s+([rwalkmxipPuUcC]+)(?:\s+->\s+(\S+))?$"#,
    )
});
static PERMISSION: LazyLock<Regex> =
    LazyLock::new(|| compile(r"(?:PU|CU|[pPcC][iu]|[pPcCuUi])?x|."));
static NETWORK: LazyLock<Regex> =
    LazyLock::new(|| compile(r"^network(?: (inet6|inet|unix))?(?: (stream|dgram|raw))?$"));

fn compile(pattern: &str) -> Regex {
    Regex::new(pattern).expect("the pattern is a valid constant")
}

/// What the files say outside Palladium's own rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Explanation {
    pub rules: Vec<String>,
    pub text: String,
}

impl Policy {
    pub fn explain(&self, filename: &str) -> Explanation {
        let (head, tail) = self.source.split();
        let body = [head, tail, b"\n", &self.prefix].concat();
        let mut text = format!(
            "# {filename}\n{}",
            String::from_utf8_lossy(&self.source.text)
        );
        if !self.prefix.is_empty() {
            text.push_str(&format!(
                "\n# local/{filename}\n{}",
                String::from_utf8_lossy(&self.prefix)
            ));
        }
        Explanation {
            rules: explain_text(&String::from_utf8_lossy(&body)),
            text,
        }
    }
}

fn explain_text(text: &str) -> Vec<String> {
    let mut rules = Vec::new();
    let mut has_unknown = false;
    let mut depth = 0_usize;
    for declaration in declarations(text) {
        if rules.len() == DECLARATION_LIMIT {
            rules.push("More declarations are available in the source.".to_owned());
            break;
        }
        if let Some(header) = declaration.strip_suffix(" {") {
            depth += 1;
            if depth == 2 {
                let name = header.split(" flags=").next().unwrap_or(header);
                rules.push(format!(
                    "Contains separate rules for {name}. See the source."
                ));
            }
            continue;
        }
        if declaration == "}" {
            depth = depth.saturating_sub(1);
            continue;
        }
        let is_preamble = declaration.starts_with("abi ")
            || declaration.starts_with("include <tunables/")
            || declaration.starts_with("#include <tunables/");
        if depth > 1 || is_preamble {
            continue;
        }
        match explain(&declaration) {
            Some(explanation) => rules.push(explanation),
            None => has_unknown = true,
        }
    }
    if has_unknown {
        rules.push("Some declarations need expert review. See the source for details.".to_owned());
    }
    if rules.is_empty() {
        rules.push("No additional direct rules found in these files.".to_owned());
    }
    rules
}

/// Splits policy text into whole statements: rules can continue over several lines.
fn declarations(text: &str) -> Vec<String> {
    let mut statements = Vec::new();
    let mut pending = String::new();
    for line in text.lines().map(str::trim) {
        let is_include = line.starts_with("#include") || line.starts_with("include ");
        if line.is_empty() || (line.starts_with('#') && !is_include) {
            continue;
        }
        let line = line.split(" #").next().unwrap_or(line).trim_end();
        if !pending.is_empty() {
            pending.push(' ');
        }
        pending.push_str(line);
        if is_include || line.ends_with([',', '{', '}']) {
            statements.push(std::mem::take(&mut pending));
        }
    }
    if !pending.is_empty() {
        statements.push(pending);
    }
    statements
}

/// One declaration in plain language, or nothing when it needs an expert.
pub fn explain(declaration: &str) -> Option<String> {
    if let Some(include) = INCLUDE.captures(declaration) {
        let label = if include.get(1).is_some() {
            "Optional include"
        } else {
            "Includes"
        };
        return Some(format!("{label} {}", describe_include(&include[2])));
    }
    if let Some(limit) = declaration
        .strip_prefix("set rlimit ")
        .and_then(|limit| limit.strip_suffix(','))
    {
        return Some(format!("Limits {}", limit.replace(" <=", " to")));
    }
    let rule = RULE.captures(declaration)?;
    let action = if rule.get(2).is_some_and(|word| word.as_str() == "deny") {
        "Block"
    } else {
        "Allow"
    };
    let owner = if rule.get(3).is_some() {
        " (owner only)"
    } else {
        ""
    };
    let audit = if rule.get(1).is_some() {
        " (audited)"
    } else {
        ""
    };
    let body = &rule[4];
    let content = explain_file(body)
        .or_else(|| explain_network(body))
        .or_else(|| explain_class(body))?;
    Some(format!("{action} {content}{owner}{audit}"))
}

fn explain_file(body: &str) -> Option<String> {
    let file = FILE.captures(body)?;
    let permissions = PERMISSION
        .find_iter(&file[3])
        .map(|token| describe_permission(token.as_str()))
        .collect::<Option<Vec<_>>>()?
        .join(", ");
    let path = file.get(1).or_else(|| file.get(2))?.as_str();
    let profile = file
        .get(4)
        .map(|profile| format!(" using {}", profile.as_str()))
        .unwrap_or_default();
    Some(format!(
        "{permissions} · {}{profile}",
        describe_target(path)
    ))
}

fn explain_network(body: &str) -> Option<String> {
    let network = NETWORK.captures(body)?;
    let family = match network.get(1).map(|family| family.as_str()) {
        Some("inet") => "IPv4",
        Some("inet6") => "IPv6",
        Some(_) => "Unix",
        None => "network",
    };
    let transport = network
        .get(2)
        .map(|transport| format!(" {}", transport.as_str()))
        .unwrap_or_default();
    Some(format!("{family}{transport} sockets"))
}

/// Names the kind of access and keeps the conditions as written.
fn explain_class(body: &str) -> Option<String> {
    let (class, conditions) = body.split_once(char::is_whitespace).unwrap_or((body, ""));
    let label = match class {
        "capability" => "Linux capability",
        "network" => "network sockets",
        "unix" => "Unix sockets",
        "dbus" => "D-Bus messages",
        "signal" => "signals",
        "ptrace" => "process inspection and control",
        "mount" => "mounting",
        "remount" => "remounting",
        "umount" => "unmounting",
        "pivot_root" => "replacing the root folder",
        "userns" => "user namespaces",
        "io_uring" => "I/O ring options",
        "mqueue" => "message queues",
        "change_profile" => "switching to another profile",
        "file" if conditions.is_empty() => return Some("all file access".to_owned()),
        "all" if conditions.is_empty() => return Some("everything".to_owned()),
        _ => return None,
    };
    let conditions = conditions.trim();
    Some(if conditions.is_empty() {
        label.to_owned()
    } else {
        format!("{label} · {conditions}")
    })
}

fn describe_target(path: &str) -> String {
    for (suffix, scope) in [
        ("/**", "all descendants"),
        ("/*", "direct files"),
        ("/", "folder itself"),
    ] {
        if let Some(folder) = path.strip_suffix(suffix) {
            let folder = if folder.is_empty() { "/" } else { folder };
            return format!("{folder} ({scope})");
        }
    }
    path.to_owned()
}

fn describe_permission(token: &str) -> Option<&'static str> {
    Some(match token {
        "r" => "read",
        "w" => "write",
        "a" => "append",
        "l" => "link",
        "k" => "lock",
        "m" => "map executable code",
        "x" => "execute",
        "ix" => "run under this profile",
        "px" => "run under a separate profile",
        "Px" => "run under a separate profile with a cleaned environment",
        "cx" => "run under a child profile",
        "Cx" => "run under a child profile with a cleaned environment",
        "ux" => "run unconfined",
        "Ux" => "run unconfined with a cleaned environment",
        "pix" | "Pix" | "cix" | "Cix" => "run under another profile or else this one",
        "pux" | "PUx" | "cux" | "CUx" => "run under another profile or else unconfined",
        _ => return None,
    })
}

fn describe_include(name: &str) -> &str {
    match name {
        "abstractions/base" => "common libraries, devices and basic system services",
        "abstractions/nameservice" => "name resolution and user lookups",
        "abstractions/fonts" => "system and user fonts",
        "abstractions/audio" => "audio services",
        "abstractions/openssl" => "OpenSSL configuration and certificates",
        "abstractions/dbus" => "desktop message bus",
        _ => name,
    }
}
