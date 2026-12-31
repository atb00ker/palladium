//! Verify opted-in assignments against the active daemon before launch.
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use palladium_firewall::contract::MAX_REQUEST;
use palladium_firewall::contract::v2::{Operation, Reply, Request, Rule};
use palladium_firewall::image_repository::ImageRepository;
use serde_json::{Value, json};

use crate::linux::{Engine, Error, Plan, runtime};

const SOCKET: &str = "/run/palladium/firewall.sock";
const TIMEOUT: Option<Duration> = Some(Duration::from_secs(2));

fn request(operation: Operation) -> Result<Value, Error> {
    let mut stream = UnixStream::connect(SOCKET)?;
    if !rustix::net::sockopt::socket_peercred(&stream)
        .map_err(|_| Error::ImagePolicy)?
        .uid
        .is_root()
    {
        return Err(Error::ImagePolicy);
    }
    stream.set_read_timeout(TIMEOUT)?;
    stream.set_write_timeout(TIMEOUT)?;
    let mut payload =
        serde_json::to_vec(&Request::from(operation)).map_err(|_| Error::ImagePolicy)?;
    payload.push(b'\n');
    stream.write_all(&payload)?;
    let mut reply = Vec::new();
    BufReader::new(stream)
        .take(2 * MAX_REQUEST)
        .read_until(b'\n', &mut reply)?;
    if reply.last() != Some(&b'\n') {
        return Err(Error::ImagePolicy);
    }
    serde_json::from_slice::<Reply<Value>>(&reply)
        .map_err(|_| Error::ImagePolicy)?
        .into_result()
        .map_err(|_| Error::ImagePolicy)
}

fn confirms(status: &Value, rules: &Value, repository: &ImageRepository, rule: &Rule) -> bool {
    if status["on"] != true
        || status["enforcing"] != true
        || !status["reason"].is_null()
        || !status["pending"].is_null()
        || ["rules_revision", "status_revision"].iter().any(|key| {
            status[*key].as_str().is_none_or(str::is_empty) || status[*key] != rules[*key]
        })
    {
        return false;
    }
    let Some(rows) = rules["image_rules"].as_array() else {
        return false;
    };
    let mut matching = rows
        .iter()
        .filter(|row| row["repository"] == repository.as_str());
    matching.next().is_some_and(|row| {
        row["saved_mode"] == json!(rule.mode)
            && row["sites"] == json!(rule.sites)
            && row["pending"] == false
    }) && matching.next().is_none()
}

impl Plan {
    // Engines can hold internal locks during OCI callbacks. Query repository
    // evidence only in the supervisor, before asking the engine to start.
    pub(super) fn verify_image_repository(&self) -> Result<(), Error> {
        let Some(repository) = &self.image_repository else {
            return Ok(());
        };
        let evidence = runtime::inspect(
            "/usr/bin/palladium-inventory",
            &[
                "--image-repository",
                self.instance()?,
                &self.container_id,
                &self.target.id,
            ],
        )
        .map_err(|_| Error::ImagePolicy)?;
        if evidence["image_repository"] != repository.as_str() {
            return Err(Error::ImagePolicy);
        }
        self.verify_confirmed_image_rule()
    }

    pub(super) fn verify_confirmed_image_rule(&self) -> Result<(), Error> {
        let Some(repository) = &self.image_repository else {
            return Ok(());
        };
        let status = request(Operation::Status {}).map_err(|_| Error::ImagePolicy)?;
        let rules = request(Operation::Rules {}).map_err(|_| Error::ImagePolicy)?;
        if !confirms(&status, &rules, repository, &self.rule) {
            return Err(Error::ImagePolicy);
        }
        Ok(())
    }

    pub(super) fn verify_docker_image_rule(&self, supervised: bool) -> Result<(), Error> {
        if self.image_repository.is_some() && (self.engine != Engine::Docker || !supervised) {
            return Err(Error::ImagePolicy);
        }
        self.verify_confirmed_image_rule()
    }
}

#[cfg(test)]
mod tests {
    use palladium_firewall::rules::Mode;

    use super::*;

    #[test]
    fn ordinary_docker_callbacks_cannot_use_repository_assignments() {
        let mut plan = crate::linux::fixture(Engine::Docker);
        assert!(plan.verify_docker_image_rule(false).is_ok());
        plan.image_repository =
            Some(ImageRepository::try_from("docker.io/atb00ker/palladium".to_owned()).unwrap());
        assert!(matches!(
            plan.verify_docker_image_rule(false),
            Err(Error::ImagePolicy)
        ));
    }

    #[test]
    fn requires_one_confirmed_rule_with_the_exact_repository_mode_and_sites() {
        let repository =
            ImageRepository::try_from("docker.io/atb00ker/palladium".to_owned()).unwrap();
        let rule = Rule {
            mode: Mode::Limit,
            sites: vec!["192.0.2.1".to_owned()],
        };
        let status =
            json!({"on": true, "enforcing": true, "rules_revision": "r", "status_revision": "s"});
        let row = json!({"repository": repository.as_str(), "saved_mode": "limit",
            "sites": ["192.0.2.1"], "pending": false});
        let rules = json!({"rules_revision": "r", "status_revision": "s", "image_rules": [row]});
        assert!(confirms(&status, &rules, &repository, &rule));
        for (pointer, value) in [
            ("/rules_revision", json!("new")),
            ("/status_revision", json!("new")),
            (
                "/image_rules/0/repository",
                json!("quay.io/atb00ker/palladium"),
            ),
            ("/image_rules/0/saved_mode", json!("allow")),
            ("/image_rules/0/sites", Value::Null),
            ("/image_rules/0/pending", json!(true)),
            ("/image_rules", json!([row, row])),
        ] {
            let mut changed = rules.clone();
            *changed.pointer_mut(pointer).unwrap() = value;
            assert!(
                !confirms(&status, &changed, &repository, &rule),
                "{pointer}"
            );
        }
        for (key, value) in [
            ("on", json!(false)),
            ("enforcing", json!(false)),
            ("reason", json!("confirmation_pending")),
        ] {
            let mut changed = status.clone();
            changed[key] = value;
            assert!(!confirms(&changed, &rules, &repository, &rule), "{key}");
        }
    }
}
