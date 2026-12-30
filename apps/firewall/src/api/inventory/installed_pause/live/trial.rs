//! Exercise the regular versioned trial in process while the public socket stays closed.
use std::collections::BTreeSet;
use std::io;
use std::time::Instant;

use palladium_firewall::contract::v2::{Backup, Error, ErrorCode, Grant, Operation, Request, Rule};
use palladium_firewall::rules::Mode;
use rustix::process::{geteuid, getuid};
use serde_json::Value;

use crate::api::inventory::Binding;
use crate::api::inventory::installed_pause::{refused, remaining};
use crate::api::{Caller, serve};
use crate::sessions::{Principal, Sessions};
use crate::state::{Enforcer, State};

pub(super) struct Trial {
    sessions: Sessions,
    token: String,
    owner: Principal,
    revision: String,
    deadline: Instant,
    rules_revision: String,
    confirmed: Backup,
}

fn call<E: Enforcer>(
    state: &mut State<E>,
    sessions: &mut Sessions,
    owner: Principal,
    session: Option<&str>,
    operation: Operation,
) -> Result<Value, Error> {
    let mut request = Request::from(operation);
    request.session = session.map(str::to_owned);
    let caller = Caller {
        owner,
        generation: 0,
        local: false,
        scopes: &BTreeSet::from([Grant::PolicyManage]),
        reauthorize: &|| getuid().as_raw() == owner.uid && geteuid() == getuid(),
    };
    serve(state, caller, sessions, request).into_result()
}

impl Trial {
    pub(super) fn stage<E: Enforcer>(state: &mut State<E>, binding: &Binding) -> io::Result<Self> {
        let confirmed = state.api_export();
        if state.fixture_has_pending_change()
            || !confirmed.containers.is_empty()
            || !confirmed.policy.apps.is_empty()
            || state.api_status()["on"] != true
        {
            return Err(refused("trial requires fresh, empty firewall State"));
        }
        let owner = Principal {
            uid: getuid().as_raw(),
            grant_generation: None,
        };
        let mut sessions = Sessions::default();
        let open = Operation::OpenScopedSession {
            grants: vec![Grant::PolicyManage],
        };
        let opened = call(state, &mut sessions, owner, None, open)
            .map_err(|_| refused("failed to open the private trial session"))?;
        let token = opened["session"]
            .as_str()
            .ok_or_else(|| refused("missing trial session"))?;
        let rules_revision = state.rules_revision();
        let apply = Operation::Apply {
            target: binding.target.clone(),
            expected_revision: rules_revision.clone(),
            expected_incarnation: binding.incarnation.clone(),
            rule: Rule {
                mode: Mode::Allow,
                sites: vec![],
            },
        };
        let result = call(state, &mut sessions, owner, Some(token), apply)
            .map_err(|_| refused("failed to stage the live container intent"))?;
        let trial = Self {
            sessions,
            owner,
            token: token.to_owned(),
            revision: result["pending"]["revision"]
                .as_str()
                .ok_or_else(|| refused("missing trial revision"))?
                .to_owned(),
            deadline: state
                .fixture_trial_deadline()
                .ok_or_else(|| refused("missing trial deadline"))?,
            rules_revision,
            confirmed,
        };
        // The same expiry check must leave the trial intact while its live binding is current.
        state.expire();
        trial.check(state, binding, true)?;
        Ok(trial)
    }

    pub(super) fn check<E: Enforcer>(
        &self,
        state: &State<E>,
        binding: &Binding,
        live: bool,
    ) -> io::Result<()> {
        let status = state.api_status();
        let pending = &status["pending"];
        if state.trial_session() != Some((self.token.as_str(), self.owner))
            || !self
                .sessions
                .permits(&self.token, self.owner, Instant::now(), Grant::PolicyManage)
            || state.fixture_trial_deadline() != Some(self.deadline)
            || status["reason"] != "confirmation_pending"
            || status["enforcing"] != true
            || status["status_revision"] != self.revision
            || status["rules_revision"] != self.rules_revision
            || pending["revision"] != self.revision
            || pending["confirmable"] != live
            || pending["effective"] != false
            || state.api_export() != self.confirmed
        {
            return Err(refused("the expected live trial or its ownership changed"));
        }
        let rules = state.api_rules(false);
        let row = &rules["rules"][0];
        let coverage = if live { "unsupported" } else { "offline" };
        if rules["rules"].as_array().is_none_or(|rows| rows.len() != 1)
            || row["target"] != serde_json::to_value(&binding.target)?
            || row["pending"] != true
            || row["coverage"] != coverage
            || row.get("saved_mode") != Some(&Value::Null)
            || row.get("effective_mode") != Some(&Value::Null)
        {
            return Err(refused(
                "expected one pending container intent without active coverage",
            ));
        }
        remaining(self.deadline).map(|_| ())
    }

    pub(super) fn restored<E: Enforcer>(&self, state: &State<E>) -> io::Result<()> {
        let status = state.api_status();
        if state.fixture_has_pending_change()
            || status.get("reason").is_some()
            || status.get("pending").is_some()
            || status["enforcing"] != true
            || status["on"] != true
            || status["status_revision"] == self.revision
            || status["rules_revision"] == self.rules_revision
            || state.api_rules(false)["rules"]
                .as_array()
                .is_none_or(|rows| !rows.is_empty())
            || state.api_export() != self.confirmed
        {
            return Err(refused("offline expiry failed to restore confirmed State"));
        }
        Ok(())
    }

    pub(super) fn verify_rollback<E: Enforcer>(&mut self, state: &mut State<E>) -> io::Result<()> {
        self.restored(state)?;
        let status = state.api_status();
        let confirm = Operation::Confirm {
            pending_revision: self.revision.clone(),
        };
        if !call(
            state,
            &mut self.sessions,
            self.owner,
            Some(&self.token),
            confirm,
        )
        .is_err_and(|error| error.code == ErrorCode::ConfirmationExpired)
            || state.api_status() != status
            || state.api_export() != self.confirmed
        {
            return Err(refused(
                "late confirmation did not leave the rollback intact",
            ));
        }
        remaining(self.deadline).map(|_| ())
    }
}
