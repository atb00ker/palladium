//! Verify opted-in assignments against the active daemon before launch.
use palladium_firewall::image_repository::ImageRepository;

use crate::linux::{Engine, Error, Plan, runtime};

impl Plan {
    fn image_repository_for_start(&self) -> Result<Option<&ImageRepository>, Error> {
        if self.engine == Engine::Podman && self.image_repository.is_some() {
            return Err(Error::ImageProvenance);
        }
        Ok(self.image_repository.as_ref())
    }

    // Engines can hold internal locks during OCI callbacks. Query repository
    // evidence only in the supervisor, before asking the engine to start.
    pub(super) fn verify_image_repository(&self) -> Result<(), Error> {
        let Some(repository) = self.image_repository_for_start()? else {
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
        let Some(repository) = self.image_repository_for_start()? else {
            return Ok(());
        };
        palladium_firewall_guard::verify_confirmed_image_rule(repository, &self.rule)
            .map_err(|_| Error::ImagePolicy)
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
    use super::*;

    #[test]
    fn podman_repository_assignment_cannot_authorize_start() {
        let mut plan = crate::linux::fixture(Engine::Podman);
        assert!(plan.verify_image_repository().is_ok());
        assert!(plan.verify_confirmed_image_rule().is_ok());
        plan.image_repository = Some("example.org/team/image".to_owned().try_into().unwrap());
        assert!(matches!(
            plan.verify_image_repository(),
            Err(Error::ImageProvenance)
        ));
        assert!(matches!(
            plan.verify_confirmed_image_rule(),
            Err(Error::ImageProvenance)
        ));
    }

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
}
