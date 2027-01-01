use std::fs::File;
use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::Value;

use crate::Error;
use crate::policy::Policy;

// Inherit an already checked directory rather than resolving a second cgroup path.
const CGROUP: &str = "/proc/self/fd/0";
pub(crate) const EGRESS: &str = "cgroup_inet_egress";
pub(crate) const OBJECT: &str = "/usr/lib/palladium/egress.o";

fn tool() -> Command {
    let mut command = Command::new("/usr/bin/timeout");
    command
        .env_clear()
        .args(["--kill-after=1", "10", "/usr/sbin/bpftool"])
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    command
}

pub(crate) fn run(group: Option<&File>, args: &[&str]) -> Result<Value, Error> {
    let mut command = tool();
    if let Some(directory) = group {
        command.stdin(directory.try_clone()?);
    }
    let output = command.arg("-j").args(args).output()?;
    if !output.status.success() {
        return Err(Error::Kernel);
    }
    if output.stdout.iter().all(u8::is_ascii_whitespace) {
        return Ok(Value::Null);
    }
    serde_json::from_slice(&output.stdout).map_err(|_| Error::Kernel)
}

fn populate(batch: String) -> Result<(), Error> {
    // All keys are fixed-length numeric fields. Keep destinations out of argv and logs.
    let mut child = tool()
        .args(["batch", "file", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()?;
    let result = child
        .stdin
        .take()
        .ok_or(Error::Kernel)
        .and_then(|mut pipe| pipe.write_all(batch.as_bytes()).map_err(Error::Io));
    let status = child.wait()?;
    result?;
    if !status.success() {
        return Err(Error::Kernel);
    }
    Ok(())
}

pub(crate) fn require_unclaimed(group: &File) -> Result<(), Error> {
    let hooks = run(Some(group), &["cgroup", "show", CGROUP])?;
    if !hooks.is_null() && hooks.as_array().is_none_or(|hooks| !hooks.is_empty()) {
        return Err(Error::Occupied);
    }
    Ok(())
}

fn verify_maps(program: &Value, prefixes: &Value, counts: &Value) -> Result<(), Error> {
    let map = prefixes["id"].as_u64().ok_or(Error::Kernel)?;
    let stats = counts["id"].as_u64().ok_or(Error::Kernel)?;
    if counts["type"] != "array"
        || counts["max_entries"] != 8
        || counts["name"] != "counts"
        || stats == map
    {
        return Err(Error::Mismatch);
    }
    if program["name"] != "pd_egress"
        || program["type"] != "cgroup_skb"
        || program["id"].as_u64().is_none_or(|id| id == 0)
        || prefixes["type"] != "lpm_trie"
        || prefixes["frozen"] != 1
        || prefixes["flags"] != 129 // BPF_F_NO_PREALLOC | BPF_F_RDONLY_PROG
        || prefixes["max_entries"] != 258
        || prefixes["bytes_key"] != 24
        || prefixes["bytes_value"] != 1
        || !program["map_ids"]
            .as_array()
            .is_some_and(|ids| ids.len() == 2 && ids.contains(&Value::from(map)) && ids.contains(&Value::from(stats)))
    {
        return Err(Error::Mismatch);
    }
    Ok(())
}

pub(crate) fn verify_hooks(hooks: &Value, mut expected: Vec<u64>) -> Result<(), Error> {
    let hooks = hooks.as_array().ok_or(Error::Mismatch)?;
    if hooks.len() != expected.len() {
        return Err(Error::Mismatch);
    }
    for hook in hooks {
        if hook["attach_type"] != EGRESS || hook["attach_flags"] != "multi" {
            return Err(Error::Mismatch);
        }
        let id = hook["id"].as_u64().ok_or(Error::Mismatch)?;
        let index = expected
            .iter()
            .position(|&expected| expected == id)
            .ok_or(Error::Mismatch)?;
        expected.swap_remove(index);
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Egress {
    Sole,
    Required,
}

// Effective queries include inherited hooks and may omit attach_flags.
// Check the direct parent flags separately with verify_hooks.
fn effective_egress(hooks: &Value, expected: &[u64], mode: Egress) -> Result<(), Error> {
    let mut remaining = expected.to_vec();
    for hook in hooks.as_array().ok_or(Error::Mismatch)? {
        let kind = hook["attach_type"]
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or(Error::Mismatch)?;
        let id = hook["id"]
            .as_u64()
            .filter(|id| *id != 0)
            .ok_or(Error::Mismatch)?;
        if kind == EGRESS && expected.contains(&id) {
            let index = remaining
                .iter()
                .position(|wanted| *wanted == id)
                .ok_or(Error::Mismatch)?;
            remaining.swap_remove(index);
        } else if kind == EGRESS && mode == Egress::Sole {
            return Err(Error::Mismatch);
        }
    }
    if !remaining.is_empty() {
        return Err(Error::Mismatch);
    }
    Ok(())
}

pub(crate) fn verify_effective(child: &File, expected: &[u64], mode: Egress) -> Result<(), Error> {
    effective_egress(
        &run(Some(child), &["cgroup", "show", CGROUP, "effective"])?,
        expected,
        mode,
    )
}

pub(crate) fn hooks(group: &File) -> Result<Value, Error> {
    run(Some(group), &["cgroup", "show", CGROUP])
}

pub(crate) fn attach(group: &File, program: &str) -> Result<(), Error> {
    run(
        Some(group),
        &[
            "cgroup", "attach", CGROUP, EGRESS, "pinned", program, "multi",
        ],
    )?;
    Ok(())
}

pub(crate) fn detach(group: &File, program: &str) -> Result<(), Error> {
    run(
        Some(group),
        &["cgroup", "detach", CGROUP, EGRESS, "pinned", program],
    )?;
    Ok(())
}

pub(crate) struct Pins {
    pub(crate) directory: String,
    pub(crate) program: String,
    pub(crate) prefixes: String,
}

impl Pins {
    pub(crate) fn program(&self, policy: &Policy) -> Result<Value, Error> {
        let program = run(None, &["prog", "show", "pinned", &self.program])?;
        let prefixes = run(None, &["map", "show", "pinned", &self.prefixes])?;
        let counts = run(
            None,
            &[
                "map",
                "show",
                "pinned",
                &format!("{}/counts", self.directory),
            ],
        )?;
        verify_maps(&program, &prefixes, &counts)?;
        policy.verify(&run(None, &["map", "dump", "pinned", &self.prefixes])?)?;
        Ok(program)
    }

    pub(crate) fn load(&self, policy: &Policy) -> Result<(), Error> {
        run(
            None,
            &[
                "prog",
                "load",
                OBJECT,
                &self.program,
                "pinmaps",
                &self.directory,
            ],
        )?;
        populate(policy.batch(&self.prefixes))
    }

    pub(crate) fn install(&self, group: &File, policy: &Policy) -> Result<(), Error> {
        self.load(policy)?;
        self.program(policy)?;
        attach(group, &self.program)?;
        self.verify(group, policy)
    }

    pub(crate) fn verify(&self, group: &File, policy: &Policy) -> Result<(), Error> {
        self.verified_id(group, policy).map(|_| ())
    }

    pub(crate) fn verified_id(&self, group: &File, policy: &Policy) -> Result<u64, Error> {
        let program = self.program(policy)?;
        let id = program["id"].as_u64().ok_or(Error::Mismatch)?;
        verify_hooks(&hooks(group)?, vec![id])?;
        Ok(id)
    }

    pub(crate) fn detach(&self, group: &File) -> Result<(), Error> {
        detach(group, &self.program)?;
        require_unclaimed(group)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn effective_child_requires_one_matching_egress() {
        let hook = json!({"id":4,"attach_type":EGRESS});
        let ingress = json!({"id":9,"attach_type":"cgroup_inet_ingress"});
        effective_egress(&json!([ingress, hook]), &[4], Egress::Sole).unwrap();
        for bad in [
            Value::Null,
            json!([]),
            json!([ingress]),
            json!([hook, hook]),
            json!([hook,{"id":7,"attach_type":EGRESS}]),
            json!([hook,{"id":3}]),
            json!([{"id":7,"attach_type":EGRESS}]),
            json!([{"attach_type":EGRESS}]),
        ] {
            assert!(effective_egress(&bad, &[4], Egress::Sole).is_err());
        }
    }

    #[test]
    fn redundant_child_requires_both_exact_egress_hooks() {
        let direct = json!({"id":4,"attach_type":EGRESS});
        let dispatcher = json!({"id":5,"attach_type":EGRESS});
        let unrelated = json!({"id":7,"attach_type":EGRESS});
        effective_egress(&json!([dispatcher, direct]), &[4, 5], Egress::Sole).unwrap();
        for bad in [
            json!([direct]),
            json!([dispatcher]),
            json!([direct, direct]),
            json!([direct, unrelated]),
            json!([direct, dispatcher, unrelated]),
        ] {
            assert!(effective_egress(&bad, &[4, 5], Egress::Sole).is_err());
        }
    }

    #[test]
    fn delegated_child_requires_the_guard_among_inherited_filters() {
        let guard = json!({"id":4,"attach_type":EGRESS});
        let other = json!({"id":7,"attach_type":EGRESS});
        for hooks in [json!([guard]), json!([guard, other]), json!([other, guard])] {
            effective_egress(&hooks, &[4], Egress::Required).unwrap();
        }
        for bad in [
            Value::Null,
            json!([]),
            json!([other]),
            json!([other, {"id":4,"attach_type":"cgroup_inet_ingress"}]),
            json!([guard, guard]),
            json!([guard, {"id":0,"attach_type":EGRESS}]),
            json!([guard, {"id":7}]),
        ] {
            assert!(effective_egress(&bad, &[4], Egress::Required).is_err());
        }
    }

    #[test]
    fn rejects_detached_or_mismatched_program() {
        let program = json!({"id":4,"name":"pd_egress","type":"cgroup_skb","map_ids":[30,31]});
        let mut map = json!({"id":30,"type":"lpm_trie","bytes_key":24,"bytes_value":1,"frozen":1,"max_entries":258,"flags":129});
        let counts = json!({"id":31,"type":"array","max_entries":8,"name":"counts"});
        assert!(verify_maps(&Value::Null, &map, &counts).is_err());
        assert!(verify_maps(&program, &Value::Null, &counts).is_err());
        assert!(verify_maps(&program, &map, &Value::Null).is_err());
        let hook = json!({"id":4,"attach_type":"cgroup_inet_egress","attach_flags":"multi"});
        verify_maps(&program, &map, &counts).unwrap();
        verify_hooks(&json!([hook]), vec![4]).unwrap();
        map["frozen"] = json!(0);
        assert!(verify_maps(&program, &map, &counts).is_err());
        map["frozen"] = json!(1);
        map["id"] = json!(32);
        assert!(verify_maps(&program, &map, &counts).is_err());
        for hooks in [
            json!([]),
            json!([hook, hook]),
            json!([{"id":5,"attach_type":"cgroup_inet_egress","attach_flags":"multi"}]),
            json!([{"id":4,"attach_type":"cgroup_inet_ingress","attach_flags":"multi"}]),
        ] {
            assert!(verify_hooks(&hooks, vec![4]).is_err());
        }
    }
}
