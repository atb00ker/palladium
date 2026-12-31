//! The `palladium-firewalld` command and what the commands share.

use std::io::{Read, Write};

use serde_json::Value;

use palladium_firewall::contract::{
    Activity, ActivityEntry as Entry, ActivityFilter, ActivityKind, ActivitySettings, Changed,
    Damage, MAX_REQUEST, Request, RuleBackup, Status,
};
use palladium_firewall::rules::{AppRule, Mode};

#[cfg(not(windows))]
const USAGE: &str = "\
Usage: palladium-firewalld <command>

Per-app firewall rules on this machine. Apps without a rule are allowed.

  status                         Whether the rules are enforced, and a change waiting for confirmation
  enable | disable               Start or stop the system service (administrator)
  on | off                       Change enforcement while the service is running
  list                           The installed rules as JSON
  export                         A versioned rules backup as JSON
  import <file|->                Restore a versioned rules backup
  preview-image-policy <file|->   Preview legacy container rules by image repository
  allow <app> [--skip-exit]      Allow Everything for the app
  block <app>                    Block Everything for the app
  limit <app> <site>... [--skip-exit]
                                 Only These Sites: domain names (subdomains included) and CIDRs
  except <app> <site>... [--skip-exit]
                                 Everything Except These Sites
  reset <app>                    Remove the app's rule, so it is allowed again
  set <file|->                   Replace all rules with a rule document
  confirm                        Keep a change made from a remote session (SSH); without it the
                                 previous rules come back after 60 seconds
  activity [--json|--blocked]     Connection and network activity, most recent first
  activity-clear                 Clear the activity history
  activity-settings <days> <on|off>  Set retention and allowed-connection recording
  run <app> -- <command>...      Start a command as <app>, so the app's rule applies to it

<app> is a desktop application ID (the .desktop file name without the suffix, such as
org.mozilla.firefox) or an absolute executable path. --skip-exit sends the app's internet
traffic outside the exit node.

Only root and members of the palladium group can change rules.";

#[cfg(windows)]
const USAGE: &str = "\
Usage: palladium-firewalld <command>

Per-app firewall rules on this computer. Apps without a rule are allowed.

  status [--json]                Whether the rules are enforced, and a change waiting for confirmation
  on | off                       Change enforcement while the service is running
  list                           The installed rules as JSON
  export                         A versioned rules backup as JSON
  import <file|->                Restore a versioned rules backup
  allow <app>                    Allow Everything for the app
  block <app>                    Block Everything for the app
  limit <app> <site>...          Only These Sites: domain names (subdomains included) and CIDRs
  reset <app>                    Remove the app's rule, so it is allowed again
  set <file|->                   Replace all rules with a rule document
  confirm                        Apply a change requested from a remote session within 60 seconds
  activity [--json|--blocked]     Connection and network activity, most recent first
  activity-clear                 Clear the activity history
  activity-settings <days> <on|off>  Set retention and allowed-connection recording

<app> is the full path of a program (C:\\...\\name.exe) or the package family name of a Store
app, such as SpotifyAB.SpotifyMusic_zpdnekdrzrea0.";

pub fn say(text: &str) {
    let _ = writeln!(std::io::stdout(), "{text}");
}

pub fn complain(text: &str) {
    let _ = writeln!(std::io::stderr(), "{text}");
}

/// Runs `palladium-firewalld <command>`. `call` hands a request to the service.
pub fn firewall(
    arguments: &[String],
    call: impl FnOnce(&Request) -> Result<Value, String>,
) -> Result<(), String> {
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let skip_exit = words.contains(&"--skip-exit");
    let plain: Vec<&str> = words
        .iter()
        .copied()
        .filter(|word| *word != "--skip-exit")
        .collect();
    let rule = |app: &str, mode, sites: &[&str]| AppRule {
        app: app.to_string(),
        mode,
        sites: sites.iter().map(ToString::to_string).collect(),
        networks: None,
        skip_exit,
    };
    let request = match plain.as_slice() {
        [] | ["help" | "--help" | "-h"] => {
            say(USAGE);
            return Ok(());
        }
        ["status"] | ["status", "--json"] => Request::Status,
        ["on"] => Request::Switch { on: true },
        ["off"] => Request::Switch { on: false },
        ["list" | "export"] => Request::Rules,
        ["activity" | "activity-json"] | ["activity", "--json"] => Request::Activity {
            filter: ActivityFilter::default(),
        },
        ["activity", "--blocked"] => Request::Activity {
            filter: ActivityFilter {
                kind: Some(ActivityKind::Blocked),
                search: None,
            },
        },
        ["activity-clear"] => Request::ClearActivity,
        ["activity-settings", days, "on" | "off"] => Request::SetActivity {
            settings: ActivitySettings {
                retention_days: days
                    .parse()
                    .map_err(|_| "Enter a retention period in days.")?,
                allowed: plain[2] == "on",
            },
        },
        ["confirm"] => Request::Confirm,
        ["allow", app] => Request::Put {
            rule: rule(app, Mode::Allow, &[]),
        },
        ["block", app] => Request::Put {
            rule: rule(app, Mode::Block, &[]),
        },
        ["limit", app, sites @ ..] if !sites.is_empty() => Request::Put {
            rule: rule(app, Mode::Limit, sites),
        },
        ["except", app, sites @ ..] if !sites.is_empty() => Request::Put {
            rule: rule(app, Mode::Except, sites),
        },
        ["reset", app] => Request::Remove {
            app: app.to_string(),
        },
        ["set", source] => Request::Replace {
            rules: read_document(source)?,
        },
        ["import", source] => Request::Replace {
            rules: read_document::<RuleBackup>(source)?.restore()?,
        },
        _ => return Err(format!("unknown command: {}\n\n{USAGE}", words.join(" "))),
    };
    let result = call(&request)?;
    match request {
        Request::Status if plain == ["status", "--json"] => {
            say(&serde_json::to_string(&result).map_err(|error| error.to_string())?);
        }
        Request::Status => {
            show_status(serde_json::from_value(result).map_err(|error| error.to_string())?)
        }
        Request::Rules => {
            let result = if plain == ["export"] {
                let rules = serde_json::from_value(result).map_err(|error| error.to_string())?;
                serde_json::to_string_pretty(&RuleBackup {
                    version: RuleBackup::VERSION,
                    rules,
                })
            } else {
                serde_json::to_string_pretty(&result)
            };
            say(&result.map_err(|error| error.to_string())?);
        }
        Request::Activity { .. } => {
            if plain == ["activity", "--json"] || plain == ["activity-json"] {
                say(&serde_json::to_string_pretty(&result).map_err(|error| error.to_string())?);
            } else {
                let activity: Activity =
                    serde_json::from_value(result).map_err(|error| error.to_string())?;
                show_activity(&activity.entries);
                if activity.recovered {
                    say("A damaged activity file was set aside.");
                }
            }
        }
        Request::ClearActivity | Request::SetActivity { .. } => say("Applied."),
        _ => {
            let changed: Changed =
                serde_json::from_value(result).map_err(|error| error.to_string())?;
            match changed.pending {
                Some(seconds) => pending_change(seconds),
                None => say("Applied."),
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn pending_change(seconds: u64) {
    say(&format!(
        "Run `palladium-firewalld confirm` within {seconds} seconds to apply this change."
    ));
}

#[cfg(target_os = "linux")]
fn pending_change(seconds: u64) {
    say(&format!(
        "Applied from a remote session. Run `palladium-firewalld confirm` within {seconds} seconds, or the previous rules come back."
    ));
}

pub(crate) fn read_document<T: serde::de::DeserializeOwned>(source: &str) -> Result<T, String> {
    let mut reader: Box<dyn Read> = if source == "-" {
        Box::new(std::io::stdin().lock())
    } else {
        Box::new(std::fs::File::open(source).map_err(|error| format!("{source}: {error}"))?)
    };
    let mut content = Vec::new();
    reader
        .by_ref()
        .take(MAX_REQUEST + 1)
        .read_to_end(&mut content)
        .map_err(|error| format!("{source}: {error}"))?;
    if content.len() as u64 > MAX_REQUEST {
        return Err("The rules file exceeds 1 MiB.".into());
    }
    serde_json::from_slice(&content).map_err(|error| format!("{source}: {error}"))
}

fn show_status(status: Status) {
    say(match (status.on, status.enforcing) {
        (false, _) => "Firewall: off",
        (true, true) => "Firewall: enforcing",
        (true, false) => "Firewall: not loaded",
    });
    match status.damaged {
        Some(Damage::Copy) => say("The rules file is damaged: the last good rules hold"),
        None => {}
    }
    say(&format!("Apps with rules: {}", status.apps));
    if let Some(seconds) = status.pending {
        say(&format!(
            "A remote change waits for `palladium-firewalld confirm`: {seconds} seconds left"
        ));
    }
}

fn show_activity(entries: &[Entry]) {
    if entries.is_empty() {
        say("No firewall activity matches.");
    }
    for entry in entries {
        let (connection, outcome) = match entry {
            Entry::Allowed { connection } => (connection, "allowed by Palladium"),
            Entry::Blocked { connection, reason } => (connection, reason.describe()),
            Entry::Change {
                change,
                last,
                count,
                ..
            } => {
                let change = match change {
                    palladium_firewall::contract::ActivityChange::Network => "Network changed",
                    palladium_firewall::contract::ActivityChange::VpnUp => "VPN connected",
                    palladium_firewall::contract::ActivityChange::VpnDown => "VPN disconnected",
                    palladium_firewall::contract::ActivityChange::Rules => "Rules changed",
                    palladium_firewall::contract::ActivityChange::FirewallOn => {
                        "Firewall turned on"
                    }
                    palladium_firewall::contract::ActivityChange::FirewallOff => {
                        "Firewall turned off"
                    }
                };
                say(&format!(
                    "{}  {change}{}",
                    timestamp(*last),
                    repeats(*count)
                ));
                continue;
            }
        };
        let destination = match &connection.domain {
            Some(domain) => format!("{} ({domain})", connection.destination),
            None => connection.destination.to_string(),
        };
        say(&format!(
            "{}  {}  {destination}  {outcome}{}",
            timestamp(connection.last),
            connection.app,
            repeats(connection.count)
        ));
    }
}

fn repeats(count: u64) -> String {
    if count > 1 {
        format!("  x{count}")
    } else {
        String::new()
    }
}

/// Unix seconds as `YYYY-MM-DD HH:MM:SS UTC`.
pub fn timestamp(seconds: u64) -> String {
    utc_timestamp(seconds, ' ', " UTC")
}

#[cfg(target_os = "linux")]
pub fn rfc3339_timestamp(seconds: u64) -> String {
    utc_timestamp(seconds, 'T', "Z")
}

fn utc_timestamp(seconds: u64, separator: char, suffix: &str) -> String {
    let days = i64::try_from(seconds / 86_400).unwrap_or(0);
    let time = seconds % 86_400;
    // Howard Hinnant's civil-from-days.
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}{separator}{:02}:{:02}:{:02}{suffix}",
        time / 3600,
        time % 3600 / 60,
        time % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_timestamps() {
        assert_eq!(timestamp(0), "1970-01-01 00:00:00 UTC");
        #[cfg(target_os = "linux")]
        assert_eq!(rfc3339_timestamp(0), "1970-01-01T00:00:00Z");

        assert_eq!(timestamp(1_798_675_200 + 3_661), "2026-12-31 01:01:01 UTC");
        assert_eq!(timestamp(951_782_400), "2000-02-29 00:00:00 UTC");
    }
}
