//! Normalize the Docker 26.1.5 forms measured around an ordinary container exit.
use serde_json::{Value, json};

use crate::linux::{Error, Plan};

pub(super) fn docker_26(
    plan: &Plan,
    container: &Value,
    info: &Value,
    endpoint: &Value,
    network_id: &str,
) -> Result<(Value, Value), Error> {
    if info["ServerVersion"] != "26.1.5+dfsg1"
        || info["CgroupVersion"] != "2"
        || info["OomKillDisable"] != false
    {
        return Err(Error::Engine);
    }
    let mut host = container["HostConfig"].clone();
    let oom = host.get("OomKillDisable").ok_or(Error::Engine)?;
    let mut endpoint = endpoint.clone();
    let bridge = endpoint["NetworkID"].as_str().ok_or(Error::Engine)?;
    if !endpoint["Aliases"].is_null() && endpoint["Aliases"] != json!([]) {
        return Err(Error::Engine);
    }
    let name = container["Name"]
        .as_str()
        .and_then(|name| name.strip_prefix('/'))
        .filter(|name| !name.is_empty())
        .ok_or(Error::Engine)?;
    let short_id = plan.container_id.get(..12).ok_or(Error::Engine)?;
    let hostname = container["Config"]["Hostname"]
        .as_str()
        .filter(|hostname| hostname.is_empty() || *hostname == name || *hostname == short_id)
        .ok_or(Error::Engine)?;
    let mut names = vec![name];
    for value in [short_id, hostname] {
        if !value.is_empty() && !names.contains(&value) {
            names.push(value);
        }
    }
    let dns = endpoint.get("DNSNames").ok_or(Error::Engine)?;
    let measured = match container["State"]["Status"].as_str() {
        Some("created") => oom == false && bridge.is_empty() && dns.is_null(),
        Some("exited") => oom.is_null() && bridge == network_id && dns == &json!(names),
        _ => false,
    };
    if !measured {
        return Err(Error::Engine);
    }
    host["OomKillDisable"] = json!(false);
    endpoint["NetworkID"] = json!(network_id);
    endpoint["DNSNames"] = json!(names);
    Ok((host, endpoint))
}
