//! A named list of rules that several programs share, stored as an AppArmor abstraction.

use serde::{Deserialize, Serialize};

use crate::Refusal;
use crate::rule::{Rule, render, set_file};

const MARKER: &str = "# Palladium rule set v1 ";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSet {
    pub name: String,
    /// Whether programs added from now on start with it.
    #[serde(default)]
    pub is_default: bool,
    pub rules: Vec<Rule>,
}

impl RuleSet {
    /// The file name under `abstractions/palladium`.
    pub fn file(&self) -> Result<String, Refusal> {
        set_file(&self.name)
    }

    pub fn text(&self) -> Result<String, Refusal> {
        self.file()?;
        if self.rules.iter().any(|rule| matches!(rule, Rule::Set(_))) {
            return Err(Refusal::new("A rule set cannot contain another rule set."));
        }
        let encoded = serde_json::to_string(self)
            .map_err(|error| Refusal::new(format!("Cannot store these rules: {error}")))?;
        Ok(format!("{MARKER}{encoded}\n{}", render(&self.rules)?))
    }

    pub fn parse(file: &str, text: &[u8]) -> Result<Self, Refusal> {
        let edited = || {
            Refusal::new(format!(
                "The rule set {file} has been edited outside this application. Ask an administrator to review it."
            ))
        };
        let text = std::str::from_utf8(text).map_err(|_| edited())?;
        let encoded = text
            .strip_prefix(MARKER)
            .and_then(|text| text.lines().next())
            .ok_or_else(edited)?;
        let set: Self = serde_json::from_str(encoded).map_err(|_| edited())?;
        if set.file()? != file || set.text()? != text {
            return Err(edited());
        }
        Ok(set)
    }
}
