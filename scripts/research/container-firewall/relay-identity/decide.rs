//! Test-only adapter. The caller attests the workload and owns the TCP stream.
use std::io::{self, Read};
use std::net::IpAddr;

use palladium_firewall::rules::{AppRule, Mode, Rules};
use palladium_firewall::tls::{self, Hostname, MAX_HELLO};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let allowed = match args.next().as_deref() {
        Some("a") => "alpha.test",
        Some("b") => "beta.test",
        _ => return Err("unbound side".into()),
    };
    let address: IpAddr = args.next().ok_or("missing address")?.parse()?;
    if args.next().is_some() {
        return Err("unexpected option".into());
    }
    let rules = Rules {
        apps: vec![AppRule {
            app: "/fixture/workload".into(),
            mode: Mode::Limit,
            sites: vec![allowed.into()],
            networks: None,
            skip_exit: false,
        }],
    }
    .validate()?;
    let [app] = rules.apps.as_slice() else {
        return Err("invalid rule".into());
    };

    let mut data = Vec::new();
    io::stdin()
        .take(MAX_HELLO as u64 + 1)
        .read_to_end(&mut data)?;
    if data.len() > MAX_HELLO || !app.needs_flow_name(address) {
        return Err("outside fixture".into());
    }
    let name = match tls::hostname(&data) {
        Hostname::Incomplete if data.len() < MAX_HELLO => {
            println!("waiting");
            return Ok(());
        }
        Hostname::Visible(name) => Some(name),
        Hostname::Incomplete | Hostname::Unknown => None,
    };
    println!(
        "{}",
        if app.block_reason(address, name.as_deref()).is_none() {
            "allow"
        } else {
            "deny"
        }
    );
    Ok(())
}
