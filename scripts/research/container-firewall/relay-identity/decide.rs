//! Test-only adapter. The caller attests the workload and owns the TCP stream.
use std::io::{self, Read};
use std::net::IpAddr;

use palladium_firewall::policy::{PolicyDocument, PolicyVersion};
use palladium_firewall::rules::{AppRule, Mode};
use palladium_firewall::tls::{self, Hostname, MAX_HELLO};
use palladium_firewall::verdict::{Connection, Scope};

const ADDRESSES: [&str; 4] = [
    "192.0.2.139",
    "2001:db8:139::2",
    "10.139.0.2/31",
    "fdab:139::2/127",
];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let first = match args.next().as_deref() {
        Some("a") => true,
        Some("b") => false,
        _ => return Err("unbound side".into()),
    };
    let address: IpAddr = args.next().ok_or("missing address")?.parse()?;
    let profile = args.next();
    if args.next().is_some() {
        return Err("unexpected option".into());
    }
    let path = match address.to_string().as_str() {
        "192.0.2.139" | "192.0.2.140" | "2001:db8:139::2" | "2001:db8:139::3" => Scope::Internet,
        "10.139.0.3" | "10.139.0.4" | "fdab:139::3" | "fdab:139::4" => Scope::Lan,
        _ => return Err("address outside fixture".into()),
    };
    let (mode, sites) = match profile.as_deref() {
        None => (
            Mode::Limit,
            vec![if first { "alpha.test" } else { "beta.test" }],
        ),
        Some(profile @ ("precedence" | "addresses")) => {
            let mut sites = ADDRESSES.to_vec();
            if profile == "precedence" {
                sites.insert(0, "alpha.test");
            }
            (if first { Mode::Limit } else { Mode::Except }, sites)
        }
        Some("modes") => (if first { Mode::Allow } else { Mode::Block }, Vec::new()),
        _ => return Err("unbound profile".into()),
    };
    let rules = PolicyDocument {
        version: PolicyVersion::V2,
        apps: vec![AppRule {
            app: "/fixture/workload".into(),
            mode,
            sites: sites.into_iter().map(str::to_owned).collect(),
            networks: None,
            skip_exit: false,
        }],
    }
    .validate()?;
    let [app] = rules.policy().apps.as_slice() else {
        return Err("invalid rule".into());
    };

    let mut data = Vec::new();
    io::stdin()
        .take(MAX_HELLO as u64 + 1)
        .read_to_end(&mut data)?;
    if data.len() > MAX_HELLO {
        return Err("outside fixture".into());
    }
    let domain = if app.needs_flow_name(address) {
        match tls::hostname(&data) {
            Hostname::Incomplete if data.len() < MAX_HELLO => {
                println!("waiting");
                return Ok(());
            }
            Hostname::Visible(name) => Some(name),
            Hostname::Incomplete | Hostname::Unknown => None,
        }
    } else {
        None
    };
    let flow = Connection {
        app: None,
        destination: address,
        domain,
        path,
        network: None,
    };
    let allowed = rules.verdict_for(Some(app), &flow).verdict.allow;
    println!("{}", if allowed { "allow" } else { "deny" });
    Ok(())
}
