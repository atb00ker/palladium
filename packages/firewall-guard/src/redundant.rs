use std::collections::BTreeSet;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;

use serde_json::Value;

use crate::group::{self, Group};
use crate::kernel::{self, Pins};
use crate::policy::{self, Policy};
use crate::{Error, ProgramIdentity, Programs};

const DISPATCHER: &str = "/usr/lib/palladium/dispatcher.o";

pub(crate) struct Redundant {
    directory: String,
    direct: Pins,
    routed: Pins,
    dispatcher_directory: String,
    dispatcher: String,
    slot: String,
}

struct Ids {
    direct: u64,
    dispatcher: u64,
    routed: u64,
}

fn id(value: &Value) -> Result<u64, Error> {
    value
        .as_u64()
        .filter(|&id| id > 0 && u32::try_from(id).is_ok())
        .ok_or(Error::Mismatch)
}

fn verify_programs(
    direct: &Value,
    routed: &Value,
    dispatcher: &Value,
    slot: &Value,
    entry: &Value,
) -> Result<Ids, Error> {
    let direct_id = id(&direct["id"])?;
    let routed_id = id(&routed["id"])?;
    let dispatcher_id = id(&dispatcher["id"])?;
    let slot_id = id(&slot["id"])?;
    if BTreeSet::from([direct_id, routed_id, dispatcher_id]).len() != 3
        || dispatcher["type"] != "cgroup_skb"
        || dispatcher["name"] != "pd_dispatch"
        || dispatcher["map_ids"] != serde_json::json!([slot_id])
        || slot["name"] != "policy_slot"
        || slot["type"] != "prog_array"
        || slot["flags"] != 0
        || slot["max_entries"] != 1
        || slot["bytes_key"] != 4
        || slot["bytes_value"] != 4
    {
        return Err(Error::Mismatch);
    }
    let mut maps = BTreeSet::from([slot_id]);
    for program in [direct, routed] {
        let [prefixes, counts] = program["map_ids"]
            .as_array()
            .map(Vec::as_slice)
            .ok_or(Error::Mismatch)?
        else {
            return Err(Error::Mismatch);
        };
        if !maps.insert(id(prefixes)?) || !maps.insert(id(counts)?) {
            return Err(Error::Mismatch);
        }
    }
    let key = u32::from_ne_bytes(policy::bytes(&entry["key"])?);
    let value = u32::from_ne_bytes(policy::bytes(&entry["value"])?);
    if key != 0 || u64::from(value) != routed_id {
        return Err(Error::Mismatch);
    }
    Ok(Ids {
        direct: direct_id,
        dispatcher: dispatcher_id,
        routed: routed_id,
    })
}

fn retire_hooks(
    require_empty: impl Fn() -> Result<(), Error>,
    remove_dispatcher: impl FnOnce() -> Result<(), Error>,
    remove_direct: impl FnOnce() -> Result<(), Error>,
) -> Result<(), Error> {
    require_empty()?;
    remove_dispatcher()?;
    require_empty()?;
    remove_direct()?;
    require_empty()
}

impl Redundant {
    pub(crate) fn new(pins: &Pins) -> Self {
        let name = pins.program.rsplit('/').next().unwrap_or_default();
        let policy_pins = |role: &str| {
            let directory = format!("{}/{role}", pins.directory);
            Pins {
                program: format!("{directory}/{name}"),
                prefixes: format!("{directory}/prefixes"),
                directory,
            }
        };
        let dispatcher_directory = format!("{}/dispatcher", pins.directory);
        Self {
            direct: policy_pins("direct"),
            routed: policy_pins("routed"),
            dispatcher: format!("{dispatcher_directory}/{name}"),
            slot: format!("{dispatcher_directory}/policy_slot"),
            dispatcher_directory,
            directory: pins.directory.clone(),
        }
    }

    fn program_ids(&self, policy: &Policy) -> Result<Ids, Error> {
        for directory in [
            &self.direct.directory,
            &self.routed.directory,
            &self.dispatcher_directory,
        ] {
            group::private_directory(directory)?;
        }
        let direct = self.direct.program(policy)?;
        let routed = self.routed.program(policy)?;
        let dispatcher = kernel::run(None, &["prog", "show", "pinned", &self.dispatcher])?;
        let slot = kernel::run(None, &["map", "show", "pinned", &self.slot])?;
        let entry = kernel::run(
            None,
            &[
                "map", "lookup", "pinned", &self.slot, "key", "0", "0", "0", "0",
            ],
        )?;
        verify_programs(&direct, &routed, &dispatcher, &slot, &entry)
    }

    pub(crate) fn install(&self, group: &Group, policy: &Policy) -> Result<(), Error> {
        group::trusted_object(DISPATCHER)?;
        let mut builder = DirBuilder::new();
        builder.mode(0o700).create(&self.directory)?;
        for directory in [
            &self.direct.directory,
            &self.routed.directory,
            &self.dispatcher_directory,
        ] {
            builder.create(directory)?;
        }
        self.direct.load(policy)?;
        self.routed.load(policy)?;
        kernel::run(
            None,
            &[
                "prog",
                "load",
                DISPATCHER,
                &self.dispatcher,
                "pinmaps",
                &self.dispatcher_directory,
            ],
        )?;
        kernel::run(
            None,
            &[
                "map",
                "update",
                "pinned",
                &self.slot,
                "key",
                "0",
                "0",
                "0",
                "0",
                "value",
                "pinned",
                &self.routed.program,
                "any",
            ],
        )?;
        self.program_ids(policy)?;
        group.require_empty()?;
        kernel::require_unclaimed(&group.file)?;
        kernel::attach(&group.file, &self.direct.program)?;
        kernel::attach(&group.file, &self.dispatcher)?;
        self.verify(group, policy)?;
        group.require_empty()
    }

    pub(crate) fn verify(&self, group: &Group, policy: &Policy) -> Result<ProgramIdentity, Error> {
        let ids = self.program_ids(policy)?;
        let attached = [ids.direct, ids.dispatcher];
        kernel::verify_hooks(&kernel::hooks(&group.file)?, attached.to_vec())?;
        Ok(ProgramIdentity(Programs::Redundant {
            attached,
            routed: ids.routed,
        }))
    }

    pub(crate) fn retire(&self, group: &Group, policy: &Policy) -> Result<(), Error> {
        let ids = self.program_ids(policy)?;
        kernel::verify_hooks(
            &kernel::hooks(&group.file)?,
            vec![ids.direct, ids.dispatcher],
        )?;
        retire_hooks(
            || group.require_empty(),
            || {
                kernel::detach(&group.file, &self.dispatcher)?;
                kernel::verify_hooks(&kernel::hooks(&group.file)?, vec![ids.direct])
            },
            || {
                kernel::detach(&group.file, &self.direct.program)?;
                kernel::require_unclaimed(&group.file)
            },
        )?;
        for pins in [&self.direct, &self.routed] {
            fs::remove_file(&pins.program)?;
            fs::remove_file(&pins.prefixes)?;
            fs::remove_file(format!("{}/counts", pins.directory))?;
            fs::remove_dir(&pins.directory)?;
        }
        fs::remove_file(&self.dispatcher)?;
        fs::remove_file(&self.slot)?;
        fs::remove_dir(&self.dispatcher_directory)?;
        fs::remove_dir(&self.directory)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use serde_json::json;

    use super::*;

    fn program_array_entry(key: u32, program: u32) -> Value {
        let bytes = |number: u32| number.to_ne_bytes().map(|byte| format!("0x{byte:02x}"));
        json!({"key": bytes(key), "value": bytes(program)})
    }

    #[test]
    fn rejects_wrong_slot_program_or_map_readback() {
        let direct = json!({"id":4,"map_ids":[30,31]});
        let routed = json!({"id":256,"map_ids":[32,33]});
        let dispatcher = json!({"id":6,"type":"cgroup_skb","name":"pd_dispatch","map_ids":[34]});
        let slot = json!({
            "id":34,"flags":0,"type":"prog_array","name":"policy_slot",
            "bytes_key":4,"bytes_value":4,"max_entries":1
        });
        let entry = program_array_entry(0, 256);
        verify_programs(&direct, &routed, &dispatcher, &slot, &entry).unwrap();
        for bad in [
            Value::Null,
            program_array_entry(1, 256),
            program_array_entry(0, 4),
            program_array_entry(0, 6),
            program_array_entry(0, 0),
            json!({"key":["0x00","0x00","0x00","0x00"],"value":[256]}),
        ] {
            assert!(verify_programs(&direct, &routed, &dispatcher, &slot, &bad).is_err());
        }
        for bad in [
            json!({"id":4,"map_ids":[32,33]}),
            json!({"id":6,"map_ids":[32,33]}),
            json!({"id":256,"map_ids":[30,33]}),
            json!({"id":256,"map_ids":[32,31]}),
            json!({"id":256,"map_ids":[32,34]}),
            json!({"id":256,"map_ids":[32,32]}),
        ] {
            assert!(verify_programs(&direct, &bad, &dispatcher, &slot, &entry).is_err());
        }
        let mut bad = dispatcher.clone();
        bad["map_ids"] = json!([33]);
        assert!(verify_programs(&direct, &routed, &bad, &slot, &entry).is_err());
        let mut bad = slot.clone();
        bad["max_entries"] = json!(2);
        assert!(verify_programs(&direct, &routed, &dispatcher, &bad, &entry).is_err());
    }

    #[test]
    fn requires_both_exact_multi_hooks() {
        let direct = json!({"id":4,"attach_type":kernel::EGRESS,"attach_flags":"multi"});
        let dispatcher = json!({"id":6,"attach_type":kernel::EGRESS,"attach_flags":"multi"});
        kernel::verify_hooks(&json!([dispatcher, direct]), vec![4, 6]).unwrap();
        let other = json!({"id":8,"attach_type":kernel::EGRESS,"attach_flags":"multi"});
        let mut wrong_flag = dispatcher.clone();
        wrong_flag["attach_flags"] = json!("override");
        for bad in [
            json!([direct]),
            json!([dispatcher]),
            json!([direct, direct]),
            json!([direct, other]),
            json!([direct, wrong_flag]),
            json!([direct, dispatcher, other]),
        ] {
            assert!(kernel::verify_hooks(&bad, vec![4, 6]).is_err());
        }
    }

    #[test]
    fn retirement_keeps_direct_hook_until_dispatcher_is_removed_and_parent_drained() {
        for (blocked_check, dispatcher_error, expect_removed) in [
            (1, false, &[][..]),
            (0, true, &["dispatcher"][..]),
            (2, false, &["dispatcher"][..]),
            (0, false, &["dispatcher", "direct"][..]),
        ] {
            let removed = RefCell::new(Vec::new());
            let checks = Cell::new(0);
            let result = retire_hooks(
                || {
                    checks.set(checks.get() + 1);
                    if checks.get() == blocked_check {
                        return Err(Error::Occupied);
                    }
                    Ok(())
                },
                || {
                    removed.borrow_mut().push("dispatcher");
                    if dispatcher_error {
                        return Err(Error::Kernel);
                    }
                    Ok(())
                },
                || {
                    removed.borrow_mut().push("direct");
                    Ok(())
                },
            );
            assert_eq!(removed.into_inner(), expect_removed);
            assert_eq!(result.is_ok(), blocked_check == 0 && !dispatcher_error);
        }
    }
}
