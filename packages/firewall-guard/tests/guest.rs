//! Driver for scripts/tests/container-guard.py in a disposable QEMU guest.
#![cfg(target_os = "linux")]

use std::io::{BufRead, Write};
use std::process::Command;

use palladium_firewall::contract::v2::{Rule, Target, WorkloadKind};
use palladium_firewall::rules::Mode;
use palladium_firewall_guard::{Binding, Engine, Error, Guard};

fn field(name: &str) -> String {
    std::env::var(format!("PD_GUARD_{name}")).unwrap()
}

#[test]
#[ignore = "requires a disposable guest with a trusted test runtime"]
fn host_guard() {
    run(false);
}

#[test]
#[ignore = "requires a disposable QEMU guest with both guard objects"]
fn redundant_host_guard() {
    run(true);
}

fn role(
    engine: Engine,
    owner_uid: u32,
    redundant: bool,
) -> (&'static str, Mode, &'static [&'static str]) {
    match std::env::var("PD_GUARD_PUBLISHED_ROLE").as_deref() {
        Ok(role) => {
            assert!(!redundant && owner_uid == 0 && matches!(engine, Engine::Podman));
            match role {
                "edge-permit" => ("a", Mode::Limit, &["172.27.0.80", "10.211.0.2"][..]),
                "edge-exclude" => ("b", Mode::Limit, &["172.27.0.80"][..]),
                "app" => ("c", Mode::Limit, &["172.27.0.70", "198.51.100.2"][..]),
                _ => panic!("unknown published fixture role"),
            }
        }
        Err(std::env::VarError::NotPresent) => {
            let sites = &["10.211.0.0/24", "fdab::2"][..];
            match field("SIDE").as_str() {
                "0" => ("0", Mode::Limit, sites),
                "1" => ("1", Mode::Except, sites),
                _ => panic!("unknown side"),
            }
        }
        Err(error) => panic!("invalid published fixture role: {error}"),
    }
}

fn run(redundant: bool) {
    assert!(
        Command::new("/usr/bin/systemd-detect-virt")
            .arg("--vm")
            .output()
            .is_ok_and(|result| result.stdout == b"qemu\n")
    );
    assert!(std::path::Path::new("/run/pd131").is_dir());
    let owner_uid: u32 = field("OWNER").parse().unwrap();
    let engine = match field("ENGINE").as_str() {
        "docker" => Engine::Docker,
        "podman" => Engine::Podman,
        _ => panic!("unknown engine"),
    };
    let (target, mode, sites) = role(engine, owner_uid, redundant);
    let rule = Rule {
        mode,
        sites: sites.iter().map(|site| (*site).into()).collect(),
    };
    let binding = Binding {
        engine,
        owner_uid,
        target: Target {
            kind: WorkloadKind::Container,
            id: target.repeat(64),
        },
        container_id: field("CONTAINER"),
        nonce: u128::from_str_radix(&field("NONCE"), 16)
            .unwrap()
            .to_be_bytes(),
        generation: 1,
    };
    let create = if redundant {
        Guard::new_redundant
    } else {
        Guard::new
    };
    let guard = create(binding.clone(), &rule).unwrap();
    match field("STEP").as_str() {
        "install" => {
            assert!(guard.admit().is_err());
            guard.install().unwrap();
            assert!(guard.install().is_err());
            if redundant {
                let single = Guard::new(binding, &rule).unwrap();
                assert!(single.admit().is_err());
                assert!(single.retire().is_err());
            }
        }
        "admit" => {
            let stale = create(
                Binding {
                    generation: 2,
                    ..binding
                },
                &rule,
            )
            .unwrap();
            assert!(stale.admit().is_err());
            let _admission = guard.admit().unwrap();
            assert!(matches!(guard.retire(), Err(Error::Occupied)));
            writeln!(std::io::stdout().lock(), "READY").unwrap();
            let mut answer = String::new();
            std::io::stdin().lock().read_line(&mut answer).unwrap();
            assert_eq!(answer, "DONE\n");
        }
        "verify" => guard.verify().unwrap(),
        "reject" if redundant => {
            assert!(guard.verify().is_err());
            assert!(guard.admit().is_err());
            assert!(guard.retire().is_err());
        }
        "reject-retire" if redundant => {
            assert!(matches!(guard.retire(), Err(Error::Occupied)));
            guard.verify().unwrap();
        }
        "retire" => {
            guard.retire().unwrap();
            assert!(guard.admit().is_err());
        }
        _ => panic!("unknown step"),
    }
}
