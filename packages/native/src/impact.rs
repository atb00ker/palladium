//! What rules mean on this machine. A rule set is as risky as the rules in it.

use palladium_domain::Refusal;
use palladium_domain::rule::{self, Impact, Preview, Review, Rule, set_file};
use serde::Serialize;

use crate::files::Trust;
use crate::{Error, System};

/// A rule with its meaning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Line {
    pub rule: Rule,
    pub review: Review,
}

impl System {
    pub fn line(&self, rule: &Rule) -> Line {
        Line {
            rule: rule.clone(),
            review: self.review(rule),
        }
    }

    pub fn preview(&self, rules: &[Rule]) -> Result<Preview, Refusal> {
        Ok(Preview {
            rules: rules.iter().map(|rule| self.review(rule)).collect(),
            ..rule::preview(rules)?
        })
    }

    pub fn review(&self, rule: &Rule) -> Review {
        Review {
            impact: self.impact(rule, Trust::Any),
            ..rule.review()
        }
    }

    /// Rules already in place were confirmed when they were added.
    pub(crate) fn check_impact(
        &self,
        current: &[Rule],
        rules: &[Rule],
        is_accepted: bool,
    ) -> Result<(), Error> {
        let is_new_risk = |rule: &&Rule| {
            !current.contains(rule) && self.impact(rule, Trust::Administrator) == Impact::High
        };
        match rules.iter().find(is_new_risk) {
            Some(rule) if !is_accepted => Err(Refusal::new(format!(
                "Confirm the high-impact change first. {}.",
                rule.review().title
            ))
            .into()),
            _ => Ok(()),
        }
    }

    fn impact(&self, rule: &Rule, trust: Trust) -> Impact {
        let Rule::Set(set) = rule else {
            return rule.impact();
        };
        let is_high = set_file(&set.name)
            .map_err(Error::from)
            .and_then(|file| self.read_set(&file, trust))
            .is_ok_and(|stored| {
                stored
                    .set
                    .rules
                    .iter()
                    .any(|rule| rule.impact() == Impact::High)
            });
        if is_high {
            Impact::High
        } else {
            Impact::Standard
        }
    }
}
