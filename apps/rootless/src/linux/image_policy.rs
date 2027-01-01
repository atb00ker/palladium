use std::io::Read;
use std::process::{Command, Stdio};

use palladium_firewall::image_repository::ImageRepository;
use palladium_firewall_guard::verify_confirmed_image_rule;
use serde::{Deserialize, Serialize};

use crate::linux::broker::INVENTORY;
use crate::linux::peer;
use crate::linux::store::Plan;
use crate::linux::{Engine, Error};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ImageAssignment {
    instance: String,
    repository: ImageRepository,
}

impl Plan {
    fn image_policy_for_start(&self) -> Result<Option<&ImageAssignment>, Error> {
        if self.engine == Engine::Podman && self.image_policy.is_some() {
            return Err(Error::ImageProvenance);
        }
        Ok(self.image_policy.as_ref())
    }

    pub(super) fn verify_image_repository(&self) -> Result<(), Error> {
        let Some(image) = self.image_policy_for_start()? else {
            return Ok(());
        };
        if !peer::trusted(INVENTORY)?.is_file() {
            return Err(Error::RecoveryBinding);
        }
        let engine = match self.engine {
            Engine::Docker => "docker",
            Engine::Podman => "podman",
        };
        let mut child = Command::new(INVENTORY)
            .env_clear()
            .current_dir("/")
            .args([
                "--verify-rootless-image-repository",
                engine,
                &self.owner_uid.to_string(),
                &image.instance,
                &self.target.id,
                &self.container_id,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut body = Vec::new();
        let result = child
            .stdout
            .take()
            .ok_or(Error::RecoveryBinding)?
            .take(4097)
            .read_to_end(&mut body);
        if !child.wait()?.success() || result? > 4096 {
            return Err(Error::RecoveryBinding);
        }
        let evidence: serde_json::Value =
            serde_json::from_slice(&body).map_err(|_| Error::RecoveryBinding)?;
        if evidence["image_repository"] != image.repository.as_str() {
            return Err(Error::RecoveryBinding);
        }
        self.verify_confirmed_image_rule()
    }

    pub(super) fn verify_confirmed_image_rule(&self) -> Result<(), Error> {
        if let Some(image) = self.image_policy_for_start()? {
            verify_confirmed_image_rule(&image.repository, &self.rule)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn podman_repository_assignment_cannot_authorize_an_armed_start() {
        let mut plan: Plan = serde_json::from_value(json!({
            "engine": "podman", "owner_uid": 1141, "home": "/home/fixture",
            "target": {"kind": "container", "id": "a".repeat(64)},
            "container_id": "b".repeat(64), "nonce": vec![1; 16], "generation": 1,
            "rule": {"mode": "block", "sites": []}
        }))
        .unwrap();
        assert!(plan.verify_image_repository().is_ok());
        assert!(plan.verify_confirmed_image_rule().is_ok());
        plan.image_policy = Some(ImageAssignment {
            instance: "owner".into(),
            repository: "example.org/team/image".to_owned().try_into().unwrap(),
        });
        assert!(matches!(
            plan.verify_image_repository(),
            Err(Error::ImageProvenance)
        ));
        assert!(matches!(
            plan.verify_confirmed_image_rule(),
            Err(Error::ImageProvenance)
        ));
        assert!(plan.guard().is_ok());
    }
}
