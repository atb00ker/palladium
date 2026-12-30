use std::process::{Command, Stdio};

use palladium_firewall::contract::v2::WorkloadKind;

use crate::linux::{Engine, Error, Plan, full_id, runtime};

pub(super) fn valid_instance(instance: &str) -> bool {
    (1..=128).contains(&instance.len())
        && instance
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

impl Plan {
    pub(super) fn instance(&self) -> Result<&str, Error> {
        self.instance
            .as_deref()
            .filter(|name| valid_instance(name))
            .ok_or(Error::Restore)
    }

    fn inventory_command(&self) -> Result<Command, Error> {
        if self.target.kind != WorkloadKind::Container
            || !full_id(&self.target.id)
            || !full_id(&self.container_id)
        {
            return Err(Error::Restore);
        }
        let mut command = runtime::command("/usr/bin/timeout");
        command
            .args([
                "--kill-after=1",
                "15",
                "/usr/bin/palladium-inventory",
                "--verify-rootful-stopped-binding",
                match self.engine {
                    Engine::Docker => "docker",
                    Engine::Podman => "podman",
                },
                self.instance()?,
                &self.target.id,
                &self.container_id,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        Ok(command)
    }

    pub(super) fn verify_stopped(&self) -> Result<(), Error> {
        if !self.inventory_command()?.status()?.success() {
            return Err(Error::Engine);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::fixture;

    #[test]
    fn checks_exact_rootful_docker_binding() {
        let mut plan = fixture(Engine::Docker);
        let command = plan.inventory_command().unwrap();
        assert_eq!(command.get_program(), "/usr/bin/timeout");
        assert!(command.get_args().eq([
            "--kill-after=1",
            "15",
            "/usr/bin/palladium-inventory",
            "--verify-rootful-stopped-binding",
            "docker",
            "docker-main",
            &plan.target.id,
            &plan.container_id
        ]));
        for instance in [
            None,
            Some("".into()),
            Some("other/path".into()),
            Some("a".repeat(129)),
        ] {
            plan.instance = instance;
            assert!(plan.inventory_command().is_err());
        }
    }

    #[test]
    fn checks_exact_rootful_podman_binding() {
        let mut plan = fixture(Engine::Podman);
        plan.instance = Some("podman-main".into());
        let command = plan.inventory_command().unwrap();
        assert!(command.get_args().eq([
            "--kill-after=1",
            "15",
            "/usr/bin/palladium-inventory",
            "--verify-rootful-stopped-binding",
            "podman",
            "podman-main",
            &plan.target.id,
            &plan.container_id
        ]));
        plan.instance = None;
        assert!(plan.inventory_command().is_err());
    }
}
