use serde_json::{Value, json};

use super::*;
use crate::linux::managed::identity::Evidence;
use crate::linux::managed::{Approval, MANAGED};

const ORIGINAL: &str = "de8f8b30-5dc8-4efb-8620-f9ded415de77";
const CURRENT: &str = "f20698f3-9354-412c-b316-b65f043c7fea";

fn approval() -> Approval {
    let request: Value = serde_json::from_str(include_str!(
        "../../../../../inventory/tests/fixtures/docker-snapshot.json"
    ))
    .unwrap();
    let value = json!({
        "version": 2, "ipam": request["ipam"], "instance": "managed",
        "image_id": "a".repeat(64), "network": "dedicated",
        "plan": {
            "engine":"docker", "owner_uid":1000, "home":"/home/managed",
            "target":{"kind":"container", "id":"b".repeat(64)},
            "container_id":"c".repeat(64), "nonce":vec![1_u8;16], "generation":17,
            "rule":{"mode":"limit","sites":["192.0.2.1"]}
        }
    });
    Approval::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
}

fn record(approval: &Approval) -> Record<'_> {
    Record {
        version: 2,
        inhibited: true,
        boot_id: CURRENT.into(),
        approval,
        owner_gid: 1001,
        wrapper: MANAGED,
        wrapper_digest: [1; 32],
        inventory_digest: [2; 32],
        parent: [33, 44],
        identity: Some(Evidence::new(
            17,
            &serde_json::to_vec(approval).unwrap(),
            ([5, 6], "a".repeat(64)),
        )),
    }
}

fn original(approval: &Approval) -> Vec<u8> {
    Record {
        boot_id: ORIGINAL.into(),
        parent: [9, 10],
        ..record(approval)
    }
    .encode()
    .unwrap()
}

#[test]
fn current_guard_uses_only_exact_prior_v2_inputs() {
    let approval = approval();
    let bytes = original(&approval);
    let origin = Origin::parse(&bytes, CURRENT).unwrap();
    let attempt = origin.authenticate(&bytes, record(&approval)).unwrap();
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    assert_eq!(
        serde_json::from_slice::<Value>(&attempt).unwrap(),
        json!({
            "version":1,"boot_id":CURRENT,"owner_uid":1000,"generation":17,
            "parent":[33,44],"barrier_digest":digest
        })
    );
    let mut reused = record(&approval);
    // The kernel may recycle numbers. Only the current pinned handle is used.
    reused.parent = [9, 10];
    assert!(origin.authenticate(&bytes, reused).is_ok());
}

#[test]
fn same_boot_unknown_boot_and_old_or_incomplete_barriers_refuse() {
    let approval = approval();
    let bytes = original(&approval);
    for invalid in [
        ORIGINAL,
        "",
        "00000000-0000-0000-0000-000000000000",
        "f20698f3-9354-512c-b316-b65f043c7fea",
        "f20698f3-9354-412c-c316-b65f043c7fea",
    ] {
        assert!(Origin::parse(&bytes, invalid).is_err());
    }
    for (field, invalid) in [
        ("version", json!(1)),
        ("version", json!(3)),
        ("inhibited", json!(false)),
        ("boot_id", json!("invalid")),
        ("boot_id", json!(CURRENT)),
        ("parent", json!([4, 0])),
        ("parent", json!([0, 5])),
    ] {
        let mut value: Value = serde_json::from_slice(&bytes).unwrap();
        value[field] = invalid;
        assert!(
            Origin::parse(&serde_json::to_vec(&value).unwrap(), CURRENT).is_err(),
            "{field}"
        );
    }
    assert!(Origin::parse(&bytes[..bytes.len() - 1], CURRENT).is_err());
    let origin = Origin::parse(&bytes, CURRENT).unwrap();
    let mut missing = record(&approval);
    missing.identity = None;
    assert!(origin.authenticate(&bytes, missing).is_err());
}

#[test]
fn authentication_rejects_drift_in_approval_store_engine_and_policy() {
    let mut approval = approval();
    let bytes = original(&approval);
    let origin = Origin::parse(&bytes, CURRENT).unwrap();
    let baseline = serde_json::to_vec(&approval).unwrap();
    let mut changed = baseline.clone();
    changed.push(b'\n');
    for field in [
        Evidence::new(17, &changed, ([5, 6], "a".repeat(64))),
        Evidence::new(18, &baseline, ([5, 6], "a".repeat(64))),
        Evidence::new(17, &baseline, ([6, 6], "a".repeat(64))),
        Evidence::new(17, &baseline, ([5, 7], "a".repeat(64))),
        Evidence::new(17, &baseline, ([5, 6], "b".repeat(64))),
    ] {
        let mut value = record(&approval);
        value.identity = Some(field);
        assert!(origin.authenticate(&bytes, value).is_err());
    }
    for value in [
        Record {
            owner_gid: 1002,
            ..record(&approval)
        },
        Record {
            wrapper_digest: [9; 32],
            ..record(&approval)
        },
        Record {
            inventory_digest: [4; 32],
            ..record(&approval)
        },
        Record {
            version: 1,
            ..record(&approval)
        },
    ] {
        assert!(origin.authenticate(&bytes, value).is_err());
    }
    approval.plan.rule.sites.push("192.0.2.5".into());
    assert!(origin.authenticate(&bytes, record(&approval)).is_err());
}

#[test]
fn exact_reconstruction_rejects_duplicate_unknown_and_noncanonical_records() {
    let approval = approval();
    let bytes = original(&approval);
    let text = std::str::from_utf8(&bytes).unwrap();
    for changed in [
        text.replace(
            r#""owner_gid":1001"#,
            r#""owner_gid":1001,"owner_gid":1001"#,
        ),
        text.replace(r#""owner_gid":1001"#, r#""owner_gid":1001,"extra":0"#),
        format!("{text}\n"),
    ] {
        let origin = Origin::parse(changed.as_bytes(), CURRENT).unwrap();
        assert!(
            origin
                .authenticate(changed.as_bytes(), record(&approval))
                .is_err()
        );
    }
}
