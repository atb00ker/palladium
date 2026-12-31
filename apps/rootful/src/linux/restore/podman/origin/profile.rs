use std::io::Read;
use std::process::Stdio;

use rustix::process::Signal;
use serde::Deserialize;
use serde_json::{Deserializer, Value, json};

use crate::linux::Error;
use crate::linux::restore::podman::origin::{scope, trusted, valid_invocation};
use crate::linux::restore::podman::{OWNER_START, OWNER_STOP};
use crate::linux::runtime::{self, ADAPTER_RUNTIME};

const BUSCTL: &str = "/usr/bin/busctl";
const SYSTEMD: &str = "org.freedesktop.systemd1";
const EXEC: &str = "a(sasasttttuii)";
const MAX_REPLY: u64 = 8192;
const CLD_EXITED: i32 = 1;
const CLD_KILLED: i32 = 2;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::linux::restore::podman) enum StopCause {
    Clean,
    Killed,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Property {
    #[serde(rename = "type")]
    signature: String,
    data: Value,
}

fn path(unit: &str) -> String {
    format!(
        "/org/freedesktop/systemd1/unit/{}",
        unit.replace('-', "_2d").replace('.', "_2e")
    )
}

fn query(unit: &str, interface: &str, names: &[&str]) -> Result<Vec<Property>, Error> {
    trusted(BUSCTL)?;
    trusted("/usr/bin/timeout")?;
    let mut child = runtime::command("/usr/bin/timeout")
        .args([
            "--kill-after=1",
            "5",
            BUSCTL,
            "--system",
            "--json=short",
            "--no-pager",
            "--allow-interactive-authorization=no",
            "get-property",
            SYSTEMD,
            &path(unit),
            interface,
        ])
        .args(names)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut bytes = Vec::new();
    let read = child
        .stdout
        .take()
        .ok_or(Error::Approval)?
        .take(MAX_REPLY + 1)
        .read_to_end(&mut bytes);
    if !child.wait()?.success() || read? as u64 > MAX_REPLY {
        return Err(Error::Approval);
    }
    parse_reply(&bytes, names.len())
}

fn parse_reply(bytes: &[u8], expected_count: usize) -> Result<Vec<Property>, Error> {
    let fields = Deserializer::from_slice(bytes)
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Error::Approval)?;
    if fields.len() != expected_count {
        return Err(Error::Approval);
    }
    Ok(fields)
}

fn command(field: &Property, verb: &str, boot: &str, id: &str) -> bool {
    let Some(commands) = field.data.as_array() else {
        return false;
    };
    let [entry] = commands.as_slice() else {
        return false;
    };
    let Some(fields) = entry.as_array() else {
        return false;
    };
    field.signature == EXEC
        && fields.len() == 10
        && fields[0] == ADAPTER_RUNTIME
        && fields[1] == json!([ADAPTER_RUNTIME, verb, boot, id])
        && fields[2] == json!([])
}

fn fixed(field: &Property, signature: &str, value: &Value) -> Result<(), Error> {
    if field.signature != signature || &field.data != value {
        return Err(Error::Approval);
    }
    Ok(())
}

fn invocation(field: &Property) -> Result<String, Error> {
    let bytes: [u8; 16] =
        serde_json::from_value(field.data.clone()).map_err(|_| Error::Approval)?;
    let value = bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    if field.signature != "ay" || !valid_invocation(&value) {
        return Err(Error::Approval);
    }
    Ok(value)
}

enum Phase {
    Running(u32),
    Stopping { main: u32, control: u32 },
}

fn observe(id: &str, boot: &str, phase: Phase) -> Result<(String, Option<StopCause>), Error> {
    let unit = format!("palladium-podman-{id}.service");
    let (active, sub, main, control, stop) = match phase {
        Phase::Running(pid) => ("active", "running", pid, 0, None),
        Phase::Stopping { main, control } => ("deactivating", "stop-post", 0, control, Some(main)),
    };
    let unit_fields = query(
        &unit,
        "org.freedesktop.systemd1.Unit",
        &["Id", "ActiveState", "SubState", "InvocationID"],
    )?;
    fixed(&unit_fields[0], "s", &json!(unit))?;
    fixed(&unit_fields[1], "s", &json!(active))?;
    fixed(&unit_fields[2], "s", &json!(sub))?;
    let invocation = invocation(&unit_fields[3])?;
    let expected = [
        ("Type", "s", json!("exec")),
        ("ExitType", "s", json!("main")),
        ("ControlGroup", "s", json!(scope(id))),
        ("Delegate", "b", json!(false)),
        ("RemainAfterExit", "b", json!(false)),
        ("Restart", "s", json!("no")),
        ("KillMode", "s", json!("control-group")),
        ("KillSignal", "i", json!(Signal::TERM.as_raw())),
        ("FinalKillSignal", "i", json!(Signal::KILL.as_raw())),
        ("SendSIGKILL", "b", json!(true)),
        ("SendSIGHUP", "b", json!(false)),
        ("TimeoutStopUSec", "t", json!(30_000_000)),
        ("SuccessExitStatus", "(aiai)", json!([[], []])),
        ("RestartForceExitStatus", "(aiai)", json!([[], []])),
        ("ExecConditionEx", EXEC, json!([])),
        ("ExecStartPreEx", EXEC, json!([])),
        ("ExecStartPostEx", EXEC, json!([])),
        ("ExecReloadEx", EXEC, json!([])),
        ("ExecStopEx", EXEC, json!([])),
        ("MainPID", "u", json!(main)),
        ("ControlPID", "u", json!(control)),
    ];
    let mut names: Vec<_> = expected.iter().map(|(name, _, _)| *name).collect();
    names.extend([
        "ExecStartEx",
        "ExecStopPostEx",
        "ExecMainPID",
        "ExecMainCode",
        "ExecMainStatus",
        "Result",
    ]);
    let service = query(&unit, "org.freedesktop.systemd1.Service", &names)?;
    for (field, (_, signature, value)) in service.iter().zip(&expected) {
        fixed(field, signature, value)?;
    }
    let [start, stop_post, pid, code, status, result] = &service[expected.len()..] else {
        return Err(Error::Approval);
    };
    if !command(start, OWNER_START, boot, id) || !command(stop_post, OWNER_STOP, boot, id) {
        return Err(Error::Approval);
    }
    let Some(prior_pid) = stop else {
        return Ok((invocation, None));
    };
    fixed(pid, "u", &json!(prior_pid))?;
    Ok((invocation, Some(stop_cause(code, status, result)?)))
}

fn stop_cause(code: &Property, status: &Property, result: &Property) -> Result<StopCause, Error> {
    if fixed(code, "i", &json!(CLD_EXITED)).is_ok()
        && fixed(status, "i", &json!(0)).is_ok()
        && fixed(result, "s", &json!("success")).is_ok()
    {
        return Ok(StopCause::Clean);
    }
    fixed(code, "i", &json!(CLD_KILLED))?;
    fixed(status, "i", &json!(Signal::KILL.as_raw()))?;
    fixed(result, "s", &json!("signal"))?;
    Ok(StopCause::Killed)
}

pub(super) fn running(id: &str, boot: &str, pid: u32) -> Result<String, Error> {
    observe(id, boot, Phase::Running(pid)).map(|(invocation, _)| invocation)
}

pub(super) fn stopping(
    id: &str,
    boot: &str,
    main: u32,
    control: u32,
) -> Result<(String, StopCause), Error> {
    let (invocation, cause) = observe(id, boot, Phase::Stopping { main, control })?;
    Ok((invocation, cause.ok_or(Error::Approval)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_only_the_ordered_typed_property_stream() {
        let reply = br#"{"type":"s","data":"signal"}{"type":"i","data":9}"#;
        let fields = parse_reply(reply, 2).unwrap();
        assert!(fixed(&fields[0], "s", &json!("signal")).is_ok());
        assert!(fixed(&fields[1], "i", &json!(9)).is_ok());
        assert!(fixed(&fields[1], "u", &json!(9)).is_err());
        assert!(parse_reply(reply, 1).is_err());
        assert!(parse_reply(b"MainPID=1", 1).is_err());
    }

    #[test]
    fn requires_exact_paths_arguments_and_absent_exec_flags() {
        let mut stop = Property {
            signature: EXEC.into(),
            data: json!([[
                ADAPTER_RUNTIME,
                [ADAPTER_RUNTIME, OWNER_STOP, "boot", "id"],
                [],
                0,
                0,
                0,
                0,
                0,
                0,
                0
            ]]),
        };
        assert!(command(&stop, OWNER_STOP, "boot", "id"));
        assert!(!command(&stop, OWNER_STOP, "boot", "other"));
        assert!(!command(&stop, OWNER_START, "boot", "id"));
        stop.data[0][2] = json!(["ignore-failure"]);
        assert!(!command(&stop, OWNER_STOP, "boot", "id"));
    }

    #[test]
    fn distinguishes_clean_exit_from_original_owner_sigkill() {
        let property = |signature: &str, data: Value| Property {
            signature: signature.into(),
            data,
        };
        let exited = property("i", json!(CLD_EXITED));
        let killed = property("i", json!(CLD_KILLED));
        let zero = property("i", json!(0));
        let sigkill = property("i", json!(Signal::KILL.as_raw()));
        let success = property("s", json!("success"));
        let signal = property("s", json!("signal"));
        let timeout = property("s", json!("timeout"));
        assert!(matches!(
            stop_cause(&exited, &zero, &success),
            Ok(StopCause::Clean)
        ));
        assert!(matches!(
            stop_cause(&killed, &sigkill, &signal),
            Ok(StopCause::Killed)
        ));
        assert!(stop_cause(&killed, &sigkill, &timeout).is_err());
        assert!(stop_cause(&exited, &sigkill, &signal).is_err());
    }
}
